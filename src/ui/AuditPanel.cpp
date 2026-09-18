#include "ui/AuditPanel.h"

#include "audit/AuditPipeline.h"
#include "core/AppPaths.h"
#include "core/Kernel.h"
#include "rag/RagClient.h"
#include "tools/ToolRegistry.h"

#include <QCheckBox>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>

#include <algorithm>

namespace pts {

namespace {

constexpr int kStageTool = 0;
constexpr int kStageRun = 1;
constexpr int kStageParser = 2;
constexpr int kStageNote = 3;

QColor severityColor(const QString& severity)
{
    const int rank = audit::severityRank(severity);
    if (rank >= 5) return QColor(200, 60, 60);
    if (rank == 4) return QColor(210, 110, 60);
    if (rank == 3) return QColor(200, 170, 60);
    if (rank == 2) return QColor(120, 160, 120);
    return QColor(140, 150, 160);
}

} // namespace

AuditPanel::AuditPanel(Kernel* kernel, ToolRegistry* registry, ProcessRunner* runner,
                       RagClient* rag, QWidget* parent)
    : QWidget(parent)
    , m_kernel(kernel)
    , m_registry(registry)
    , m_rag(rag)
    , m_pipeline(new audit::Pipeline(kernel, registry, runner, this))
{
    buildUi();

    connect(m_pipeline, &audit::Pipeline::stageStarted, this,
            [this](const QString& toolId, int index, int total) {
        m_status->setStyleSheet(QStringLiteral("color:#c0a030;"));
        m_status->setText(QStringLiteral("正在运行 %1（%2/%3）…")
                              .arg(toolId).arg(index).arg(total));
    });

    connect(m_pipeline, &audit::Pipeline::stageFinished, this,
            [this](const QString& toolId, int count, const QString& note) {
        for (int i = 0; i < m_stageTable->rowCount(); ++i) {
            if (m_stageTable->item(i, kStageTool)
                && m_stageTable->item(i, kStageTool)->text() == toolId) {
                m_stageTable->item(i, kStageNote)->setText(
                    QStringLiteral("%1 条 · %2").arg(count).arg(note));
                break;
            }
        }
        refreshFindings();
    });

    connect(m_pipeline, &audit::Pipeline::stageSkipped, this,
            [this](const QString& toolId, const QString& reason) {
        for (int i = 0; i < m_stageTable->rowCount(); ++i) {
            if (m_stageTable->item(i, kStageTool)
                && m_stageTable->item(i, kStageTool)->text() == toolId) {
                if (auto* cb = qobject_cast<QCheckBox*>(m_stageTable->cellWidget(i, kStageRun))) {
                    cb->setChecked(false);
                    cb->setEnabled(false);
                }
                m_stageTable->item(i, kStageNote)->setText(reason);
                break;
            }
        }
    });

    connect(m_pipeline, &audit::Pipeline::finished, this,
            [this](int total, int stagesRun) {
        m_status->setStyleSheet(QStringLiteral("color:#50b070;"));
        m_status->setText(QStringLiteral("完成：%1 个阶段，%2 条线索（已去重）")
                              .arg(stagesRun).arg(total));
        m_startButton->setEnabled(true);
        m_stopButton->setEnabled(false);
        refreshFindings();
    });
}

void AuditPanel::buildUi()
{
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(8, 8, 8, 8);

    auto* targetRow = new QHBoxLayout();
    targetRow->addWidget(new QLabel(QStringLiteral("审计目标（本地路径）"), this));

    m_target = new QLineEdit(this);
    m_target->setPlaceholderText(
        QStringLiteral("源码目录 / 仓库 / IaC 模板目录 / requirements.txt"));
    targetRow->addWidget(m_target, 1);

    auto* browse = new QPushButton(QStringLiteral("浏览…"), this);
    targetRow->addWidget(browse);

    m_startButton = new QPushButton(QStringLiteral("开始审计"), this);
    targetRow->addWidget(m_startButton);

    m_stopButton = new QPushButton(QStringLiteral("停止"), this);
    m_stopButton->setEnabled(false);
    targetRow->addWidget(m_stopButton);

    layout->addLayout(targetRow);

    auto* note = new QLabel(this);
    note->setWordWrap(true);
    note->setText(QStringLiteral(
        "这些工具作用于本地文件，不向任何网络目标发包。"
        "结果默认是「线索」而非「已验证漏洞」—— 工具报出来的东西处在证据分层 L1–L2，"
        "需要人工复核后才能升级置信度。"));
    note->setStyleSheet(QStringLiteral("color:#7a8590;"));
    layout->addWidget(note);

    m_stageTable = new QTableWidget(0, 4, this);
    m_stageTable->setHorizontalHeaderLabels({
        QStringLiteral("阶段"), QStringLiteral("执行"),
        QStringLiteral("解析器"), QStringLiteral("结果") });
    m_stageTable->horizontalHeader()->setSectionResizeMode(kStageNote, QHeaderView::Stretch);
    m_stageTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_stageTable->setSelectionMode(QAbstractItemView::NoSelection);
    m_stageTable->setMaximumHeight(190);
    m_stageTable->setColumnWidth(kStageTool, 120);
    m_stageTable->setColumnWidth(kStageRun, 50);
    m_stageTable->setColumnWidth(kStageParser, 110);
    layout->addWidget(m_stageTable);

    m_findingTable = new QTableWidget(0, 6, this);
    m_findingTable->setHorizontalHeaderLabels({
        QStringLiteral("严重度"), QStringLiteral("来源"), QStringLiteral("规则"),
        QStringLiteral("位置"), QStringLiteral("标题"), QStringLiteral("置信度") });
    m_findingTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Stretch);
    m_findingTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_findingTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_findingTable->setColumnWidth(0, 80);
    m_findingTable->setColumnWidth(1, 90);
    m_findingTable->setColumnWidth(2, 170);
    m_findingTable->setColumnWidth(3, 220);
    m_findingTable->setColumnWidth(5, 70);
    layout->addWidget(m_findingTable, 1);

    m_detail = new QLabel(this);
    m_detail->setWordWrap(true);
    m_detail->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_detail->setStyleSheet(QStringLiteral("color:#9aa4b0; padding:4px;"));
    m_detail->setMinimumHeight(70);
    layout->addWidget(m_detail);

    auto* bottom = new QHBoxLayout();
    auto* exportButton = new QPushButton(QStringLiteral("导出 Markdown"), this);
    auto* ragButton = new QPushButton(QStringLiteral("存入知识库（仅高置信度）"), this);
    bottom->addWidget(exportButton);
    bottom->addWidget(ragButton);
    bottom->addStretch(1);

    m_status = new QLabel(this);
    m_status->setStyleSheet(QStringLiteral("color:#7a8590;"));
    bottom->addWidget(m_status);

    layout->addLayout(bottom);

    connect(browse, &QPushButton::clicked, this, &AuditPanel::onBrowse);
    connect(m_startButton, &QPushButton::clicked, this, &AuditPanel::onStart);
    connect(m_stopButton, &QPushButton::clicked, this, &AuditPanel::onStop);
    connect(exportButton, &QPushButton::clicked, this, &AuditPanel::onExportReport);
    connect(ragButton, &QPushButton::clicked, this, &AuditPanel::onExportToRag);
    connect(m_findingTable, &QTableWidget::itemSelectionChanged,
            this, &AuditPanel::onFindingSelectionChanged);

    refreshStages();
}

void AuditPanel::refreshStages()
{
    const QString target = m_target->text().trimmed();
    if (target.isEmpty()) {
        m_stageTable->setRowCount(0);
        return;
    }

    const QVector<audit::Stage> stages = m_pipeline->buildDefaultStages(target);

    m_stageTable->setRowCount(stages.size());
    for (int i = 0; i < stages.size(); ++i) {
        const audit::Stage& s = stages.at(i);

        m_stageTable->setItem(i, kStageTool, new QTableWidgetItem(s.toolId));

        auto* cb = new QCheckBox(m_stageTable);
        cb->setChecked(s.enabled);
        cb->setEnabled(s.enabled);
        m_stageTable->setCellWidget(i, kStageRun, cb);

        m_stageTable->setItem(i, kStageParser, new QTableWidgetItem(s.parser));

        auto* noteItem = new QTableWidgetItem(s.enabled ? QStringLiteral("待运行")
                                                        : s.skippedReason);
        if (!s.enabled)
            noteItem->setForeground(QColor(160, 140, 90));
        m_stageTable->setItem(i, kStageNote, noteItem);
    }
}

void AuditPanel::onBrowse()
{
    const QString dir = QFileDialog::getExistingDirectory(
        this, QStringLiteral("选择待审计的本地目录"),
        m_target->text().isEmpty() ? QDir::homePath() : m_target->text());
    if (dir.isEmpty())
        return;

    m_target->setText(QDir::toNativeSeparators(dir));
    refreshStages();
}

void AuditPanel::onStart()
{
    const QString target = m_target->text().trimmed();
    if (target.isEmpty()) {
        QMessageBox::information(this, QStringLiteral("缺少目标"),
                                 QStringLiteral("请先选择待审计的本地路径。"));
        return;
    }
    if (!QFileInfo::exists(target)) {
        QMessageBox::warning(this, QStringLiteral("路径不存在"), target);
        return;
    }
    if (m_pipeline->isRunning()) {
        QMessageBox::information(this, QStringLiteral("已在运行"),
                                 QStringLiteral("请先停止当前流水线。"));
        return;
    }

    QVector<audit::Stage> stages = m_pipeline->buildDefaultStages(target);
    for (int i = 0; i < stages.size() && i < m_stageTable->rowCount(); ++i) {
        if (auto* cb = qobject_cast<QCheckBox*>(m_stageTable->cellWidget(i, kStageRun))) {
            if (cb->isEnabled())
                stages[i].enabled = cb->isChecked();
        }
        if (stages[i].enabled && stages[i].skippedReason.isEmpty())
            m_stageTable->item(i, kStageNote)->setText(QStringLiteral("排队中"));
    }

    int enabledCount = 0;
    for (const audit::Stage& s : stages) {
        if (s.enabled)
            ++enabledCount;
    }
    if (enabledCount == 0) {
        QMessageBox::warning(this, QStringLiteral("没有可运行的阶段"),
            QStringLiteral("所有阶段都被跳过或被取消勾选。\n\n"
                           "常见原因：tools/ 目录里还没有放审计工具，"
                           "或工具未声明动作类别。"));
        return;
    }

    m_startButton->setEnabled(false);
    m_stopButton->setEnabled(true);
    m_findingTable->setRowCount(0);

    m_pipeline->start(target, stages);
}

void AuditPanel::onStop()
{
    m_pipeline->stop();
    m_stopButton->setEnabled(false);
}

void AuditPanel::refreshFindings()
{
    QVector<audit::Finding> findings = m_pipeline->findings();
    std::stable_sort(findings.begin(), findings.end(),
                     [](const audit::Finding& a, const audit::Finding& b) {
        const int ra = audit::severityRank(a.severity);
        const int rb = audit::severityRank(b.severity);
        if (ra != rb)
            return ra > rb;
        return a.file < b.file;
    });

    m_findingTable->setRowCount(findings.size());
    for (int i = 0; i < findings.size(); ++i) {
        const audit::Finding& f = findings.at(i);

        m_findingTable->setItem(i, 0, new QTableWidgetItem(f.severity));
        m_findingTable->item(i, 0)->setForeground(severityColor(f.severity));
        m_findingTable->setItem(i, 1, new QTableWidgetItem(f.tool));
        m_findingTable->setItem(i, 2, new QTableWidgetItem(f.ruleId));

        const QString loc = f.line > 0
            ? QStringLiteral("%1:%2").arg(f.file).arg(f.line)
            : f.file;
        m_findingTable->setItem(i, 3, new QTableWidgetItem(loc));
        m_findingTable->setItem(i, 4, new QTableWidgetItem(f.title));

        auto* conf = new QTableWidgetItem(f.confidence);
        if (!f.verified)
            conf->setToolTip(QStringLiteral("未经人工验证。工具报出的线索不等于已验证漏洞。"));
        m_findingTable->setItem(i, 5, conf);
    }
}

void AuditPanel::onFindingSelectionChanged()
{
    const int row = m_findingTable->currentRow();
    const QVector<audit::Finding>& findings = m_pipeline->findings();
    if (row < 0 || row >= findings.size()) {
        m_detail->clear();
        return;
    }

    const audit::Finding& f = findings.at(row);

    QString text = f.message;
    if (!f.remediation.isEmpty())
        text += QStringLiteral("\n\n缓解建议：%1").arg(f.remediation);
    if (!f.tags.isEmpty())
        text += QStringLiteral("\n标签：%1").arg(f.tags.join(QStringLiteral(" · ")));
    text += QStringLiteral("\n证据：%1").arg(f.evidenceRef);

    m_detail->setText(text);
}

void AuditPanel::onExportReport()
{
    const QVector<audit::Finding>& findings = m_pipeline->findings();
    if (findings.isEmpty()) {
        QMessageBox::information(this, QStringLiteral("没有内容"),
                                 QStringLiteral("还没有审计结果。"));
        return;
    }

    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("导出审计报告"),
        QDir(AppPaths::resultsDir()).filePath(QStringLiteral("audit-report.md")),
        QStringLiteral("Markdown (*.md)"));
    if (path.isEmpty())
        return;

    QString md;
    md += QStringLiteral("# 漏洞审计报告\n\n");
    md += QStringLiteral("- 目标：`%1`\n").arg(m_pipeline->targetPath());
    md += QStringLiteral("- 时间：%1\n")
              .arg(QDateTime::currentDateTime().toString(Qt::ISODate));
    md += QStringLiteral("- 证据目录：`%1`\n\n").arg(m_pipeline->evidenceDir());

    md += QStringLiteral("> 本报告为**工具审计输出**，全部条目处在证据分层 L1–L2，"
                         "即「存在可疑模式」而非「已验证可利用」。\n"
                         "> 未完成人工验证的条目一律标记为未验证，不得作为已确认漏洞呈报。\n\n");

    md += QStringLiteral("## 线索汇总\n\n");
    md += QStringLiteral("| 严重度 | 来源 | 规则 | 位置 | 标题 | 置信度 | 已验证 |\n");
    md += QStringLiteral("|---|---|---|---|---|---|---|\n");

    for (const audit::Finding& f : findings) {
        const QString loc = f.line > 0
            ? QStringLiteral("%1:%2").arg(f.file).arg(f.line)
            : f.file;
        md += QStringLiteral("| %1 | %2 | %3 | `%4` | %5 | %6 | %7 |\n")
                  .arg(f.severity, f.tool, f.ruleId, loc, f.title, f.confidence,
                       f.verified ? QStringLiteral("是") : QStringLiteral("否"));
    }

    md += QStringLiteral("\n## 明细\n\n");
    for (const audit::Finding& f : findings) {
        md += QStringLiteral("### %1\n\n").arg(f.title);
        md += QStringLiteral("- 来源工具：%1\n- 规则：`%2`\n").arg(f.tool, f.ruleId);
        if (f.line > 0)
            md += QStringLiteral("- 位置：`%1:%2`\n").arg(f.file).arg(f.line);
        else
            md += QStringLiteral("- 位置：`%1`\n").arg(f.file);
        md += QStringLiteral("- 置信度：%1（已验证：%2）\n")
                  .arg(f.confidence, f.verified ? QStringLiteral("是") : QStringLiteral("否"));
        md += QStringLiteral("- 证据：`%1`\n\n").arg(f.evidenceRef);
        md += QStringLiteral("%1\n\n").arg(f.message);
        if (!f.remediation.isEmpty())
            md += QStringLiteral("**缓解建议**：%1\n\n").arg(f.remediation);
    }

    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        QMessageBox::warning(this, QStringLiteral("写入失败"), file.errorString());
        return;
    }
    file.write(md.toUtf8());
    file.close();

    m_status->setText(QStringLiteral("已导出：%1").arg(QDir::toNativeSeparators(path)));
}

void AuditPanel::onExportToRag()
{
    if (!m_rag || !m_rag->configured()) {
        QMessageBox::information(this, QStringLiteral("未配置知识库"),
            QStringLiteral("请先在「设置 → RAG 知识库」里配置服务地址。"));
        return;
    }

    const QVector<audit::Finding>& findings = m_pipeline->findings();
    if (findings.isEmpty()) {
        QMessageBox::information(this, QStringLiteral("没有内容"),
                                 QStringLiteral("还没有审计结果。"));
        return;
    }

    // 只送高置信度条目。其余留在本地 —— 知识库里的东西会被当成
    // "已知结论"复用，把未验证推测放进去等于把推测洗成事实。
    QJsonArray docs;
    int skipped = 0;

    for (const audit::Finding& f : findings) {
        if (f.confidence != QLatin1String("high")) {
            ++skipped;
            continue;
        }

        QString body = f.message;
        if (!f.remediation.isEmpty())
            body += QStringLiteral("\n\n缓解建议：%1").arg(f.remediation);
        body += QStringLiteral("\n\n来源工具：%1，规则：%2").arg(f.tool, f.ruleId);
        if (!f.file.isEmpty()) {
            body += QStringLiteral("\n位置：%1%2")
                        .arg(f.file)
                        .arg(f.line > 0 ? QStringLiteral(":%1").arg(f.line) : QString());
        }

        docs.append(RagClient::makeDocument(
            f.title, body,
            QStringLiteral("audit"), f.tool,
            f.confidence, f.verified, false,
            QStringList{ f.category, f.severity }));
    }

    if (docs.isEmpty()) {
        QMessageBox::information(this, QStringLiteral("没有符合条件的条目"),
            QStringLiteral("审计结果里没有高置信度条目。\n\n"
                           "知识库只收高置信度或已人工验证的内容 —— "
                           "把未验证推测存进去，下次就会被当成已知结论引用。\n\n"
                           "共 %1 条未达门槛。").arg(skipped));
        return;
    }

    const auto answer = QMessageBox::question(this, QStringLiteral("确认入库"),
        QStringLiteral("将提交 %1 条高置信度条目（跳过 %2 条未达门槛的）。\n\n"
                       "服务端还会做一轮清洗：密钥脱敏、二进制载荷剥离、"
                       "私网地址脱敏。清洗后不合格的会被拒收。\n\n"
                       "注意：建议先确认这些条目已人工复核。")
            .arg(docs.size()).arg(skipped),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);

    if (answer != QMessageBox::Yes)
        return;

    m_status->setText(QStringLiteral("正在提交到知识库…"));
    m_rag->ingest(QStringLiteral("audit"), docs);
}

} // namespace pts
