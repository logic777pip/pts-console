#include "ui/ThreatPanel.h"

#include "rag/RagClient.h"
#include "ui/ThreatGraphView.h"

#include <QCheckBox>
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFont>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QJsonArray>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QRegularExpression>
#include <QSplitter>
#include <QTableWidget>
#include <QTextBrowser>
#include <QTextStream>
#include <QVBoxLayout>

namespace pts {

using threat::AttackPath;
using threat::PathKind;

namespace {

QString severityBar(int sev)
{
    QString bar;
    for (int i = 0; i < 5; ++i)
        bar += (i < sev) ? QChar(0x25A0) : QChar(0x25A1);
    return bar;
}

QString htmlEscape(const QString& s)
{
    QString out = s;
    out.replace(QLatin1Char('&'), QStringLiteral("&amp;"));
    out.replace(QLatin1Char('<'), QStringLiteral("&lt;"));
    out.replace(QLatin1Char('>'), QStringLiteral("&gt;"));
    return out;
}

QString verdictLabel(int v)
{
    switch (v) {
    case 1: return QStringLiteral("已确认");
    case 2: return QStringLiteral("已排除");
    default: return QStringLiteral("未复核");
    }
}

} // namespace

ThreatPanel::ThreatPanel(RagClient* rag, QWidget* parent)
    : QWidget(parent)
    , m_rag(rag)
{
    buildUi();
}

void ThreatPanel::buildUi()
{
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(8, 8, 8, 8);
    root->setSpacing(6);

    m_banner = new QLabel(this);
    m_banner->setWordWrap(true);
    m_banner->setStyleSheet(QStringLiteral("color:#c89040; padding:5px;"
                                           "background:#2a2419; border-radius:4px;"));
    m_banner->setText(QStringLiteral(
        "本页结论全部是假设，不是漏洞。推演只基于你提供的模型，"
        "它没有任何办法验证实际系统是否真如模型所描述 —— "
        "模型写错，结论就跟着错。每条都带可证伪点，默认置信度 low。"
        "本页不联网、不出网、不调用任何工具。"));
    root->addWidget(m_banner);

    // ---- 工具条
    auto* bar = new QHBoxLayout();
    bar->setSpacing(6);

    auto* loadButton = new QPushButton(QStringLiteral("载入模型…"), this);
    m_analyzeButton = new QPushButton(QStringLiteral("重新推演"), this);
    m_analyzeButton->setEnabled(false);
    bar->addWidget(loadButton);
    bar->addWidget(m_analyzeButton);
    bar->addSpacing(12);

    m_labelsBox = new QCheckBox(QStringLiteral("边标签"), this);
    m_labelsBox->setChecked(true);
    m_detectionBox = new QCheckBox(QStringLiteral("检测点"), this);
    m_detectionBox->setChecked(true);
    m_onlySuspiciousBox = new QCheckBox(QStringLiteral("只看可疑"), this);

    bar->addWidget(m_labelsBox);
    bar->addWidget(m_detectionBox);
    bar->addWidget(m_onlySuspiciousBox);
    bar->addStretch();

    auto* zoomInButton = new QPushButton(QStringLiteral("+"), this);
    auto* zoomOutButton = new QPushButton(QStringLiteral("−"), this);
    auto* fitButton = new QPushButton(QStringLiteral("适应窗口"), this);
    zoomInButton->setFixedWidth(34);
    zoomOutButton->setFixedWidth(34);
    bar->addWidget(zoomOutButton);
    bar->addWidget(zoomInButton);
    bar->addWidget(fitButton);
    bar->addSpacing(12);

    auto* pngButton = new QPushButton(QStringLiteral("导出 PNG"), this);
    auto* mdButton = new QPushButton(QStringLiteral("导出报告"), this);
    auto* ragButton = new QPushButton(QStringLiteral("存入知识库"), this);
    bar->addWidget(pngButton);
    bar->addWidget(mdButton);
    bar->addWidget(ragButton);

    root->addLayout(bar);

    // ---- 主体
    auto* splitter = new QSplitter(Qt::Horizontal, this);

    m_graph = new ThreatGraphView(splitter);
    splitter->addWidget(m_graph);

    auto* rightSplitter = new QSplitter(Qt::Vertical, splitter);

    m_table = new QTableWidget(0, 5, rightSplitter);
    m_table->setHorizontalHeaderLabels({
        QStringLiteral("严重度"), QStringLiteral("类型"),
        QStringLiteral("结论"), QStringLiteral("置信度"), QStringLiteral("判定") });
    m_table->horizontalHeader()->setStretchLastSection(false);
    m_table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->verticalHeader()->setVisible(false);
    m_table->setColumnWidth(0, 74);
    m_table->setColumnWidth(1, 96);
    m_table->setColumnWidth(3, 66);
    m_table->setColumnWidth(4, 74);
    rightSplitter->addWidget(m_table);

    auto* detailPage = new QWidget(rightSplitter);
    auto* detailLayout = new QVBoxLayout(detailPage);
    detailLayout->setContentsMargins(0, 4, 0, 0);
    detailLayout->setSpacing(4);

    m_detail = new QTextBrowser(detailPage);
    m_detail->setOpenExternalLinks(false);
    detailLayout->addWidget(m_detail, 1);

    auto* verdictRow = new QHBoxLayout();
    auto* confirmButton = new QPushButton(QStringLiteral("标记为已确认"), detailPage);
    auto* excludeButton = new QPushButton(QStringLiteral("排除 / 恢复"), detailPage);
    auto* noteButton = new QPushButton(QStringLiteral("填写复核说明…"), detailPage);
    verdictRow->addWidget(confirmButton);
    verdictRow->addWidget(excludeButton);
    verdictRow->addWidget(noteButton);
    verdictRow->addStretch();
    detailLayout->addLayout(verdictRow);

    rightSplitter->addWidget(detailPage);

    rightSplitter->setStretchFactor(0, 3);
    rightSplitter->setStretchFactor(1, 4);
    splitter->addWidget(rightSplitter);
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);

    root->addWidget(splitter, 1);

    m_status = new QLabel(QStringLiteral("尚未载入模型。"), this);
    m_status->setStyleSheet(QStringLiteral("color:#7a8590;"));
    root->addWidget(m_status);

    // ---- 连接
    connect(loadButton, &QPushButton::clicked, this, &ThreatPanel::onLoad);
    connect(m_analyzeButton, &QPushButton::clicked, this, &ThreatPanel::runAnalysis);
    connect(pngButton, &QPushButton::clicked, this, &ThreatPanel::onExportPng);
    connect(mdButton, &QPushButton::clicked, this, &ThreatPanel::onExportMarkdown);
    connect(ragButton, &QPushButton::clicked, this, &ThreatPanel::onSendToRag);

    connect(m_labelsBox, &QCheckBox::toggled, m_graph, &ThreatGraphView::setShowEdgeLabels);
    connect(m_detectionBox, &QCheckBox::toggled, m_graph, &ThreatGraphView::setShowDetectionPoints);
    connect(m_onlySuspiciousBox, &QCheckBox::toggled, m_graph, &ThreatGraphView::setShowOnlySuspicious);

    connect(zoomInButton, &QPushButton::clicked, m_graph, &ThreatGraphView::zoomIn);
    connect(zoomOutButton, &QPushButton::clicked, m_graph, &ThreatGraphView::zoomOut);
    connect(fitButton, &QPushButton::clicked, m_graph, &ThreatGraphView::fitAll);

    connect(confirmButton, &QPushButton::clicked, this, &ThreatPanel::onMarkVerified);
    connect(excludeButton, &QPushButton::clicked, this, &ThreatPanel::onToggleExcluded);
    connect(noteButton, &QPushButton::clicked, this, &ThreatPanel::onEditNote);

    connect(m_table, &QTableWidget::itemSelectionChanged, this, [this] {
        showDetail(m_table->currentRow());
    });

    connect(m_graph, &ThreatGraphView::nodeActivated, this, [this](const QString& nodeId) {
        const threat::FlowNode* n = m_model.node(nodeId);
        if (!n)
            return;
        QString text = QStringLiteral("<b>%1</b>").arg(htmlEscape(n->label.isEmpty() ? n->id : n->label));
        text += QStringLiteral("<br><span style='color:#8a94a0'>%1 · 信任级别 %2</span>")
                    .arg(threat::nodeKindToString(n->kind))
                    .arg(n->requiredTrust);
        if (!n->actorRole.isEmpty())
            text += QStringLiteral("<br>预期角色：%1").arg(htmlEscape(n->actorRole));
        if (!n->description.isEmpty())
            text += QStringLiteral("<br><br>%1").arg(htmlEscape(n->description));
        if (!n->dataTouched.isEmpty())
            text += QStringLiteral("<br>触及数据：%1").arg(htmlEscape(n->dataTouched.join(QStringLiteral("、"))));
        m_detail->setHtml(text);
    });
}

void ThreatPanel::onLoad()
{
    QString start = QCoreApplication::applicationDirPath() + QStringLiteral("/threat-models");
    if (!QDir(start).exists())
        start = QDir::homePath();

    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("载入威胁模型"), start,
        QStringLiteral("威胁模型 (*.json);;所有文件 (*)"));
    if (path.isEmpty())
        return;

    loadModelFile(path);
}

void ThreatPanel::loadModelFile(const QString& path)
{
    QString error;
    const threat::ThreatModel model = threat::ThreatModel::fromFile(path, &error);
    if (!error.isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("载入失败"), error);
        return;
    }
    if (model.nodes.isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("载入失败"),
                             QStringLiteral("这个模型里没有任何节点。"));
        return;
    }

    m_model = model;
    m_modelPath = path;
    m_dirty = true;
    m_analyzeButton->setEnabled(true);

    m_graph->setModel(m_model);
    runAnalysis();
}

void ThreatPanel::runAnalysis()
{
    if (m_model.nodes.isEmpty())
        return;

    threat::FlowAnalyzer analyzer(m_model);
    m_summary = analyzer.analyze();
    m_findings = m_summary.findings;

    // 把操作员之前的判定重新贴回去：重跑分析不应该抹掉人工复核的结果。
    for (AttackPath& ap : m_findings) {
        const QString k = ap.key();
        const int v = m_verdict.value(k, 0);
        if (v == 1) {
            ap.verified = true;
            ap.confidence = QStringLiteral("high");
        } else if (v == 2) {
            ap.excluded = true;
        }
        ap.operatorNote = m_notes.value(k);
    }

    m_graph->setFindings(m_findings);
    refreshTable();

    QString status = QStringLiteral("模型「%1」：%2 节点 / %3 转换 / %4 不变式；"
                                    "枚举路径 %5 条，结论 %6 条。")
                         .arg(m_model.name)
                         .arg(m_summary.nodeCount)
                         .arg(m_summary.edgeCount)
                         .arg(m_summary.invariantCount)
                         .arg(m_summary.enumeratedPaths)
                         .arg(m_summary.findings.size());

    if (m_summary.truncated) {
        m_status->setStyleSheet(QStringLiteral("color:#d08060;"));
        status += QStringLiteral("  路径枚举被上限截断，结果不完整 —— "
                                 "不能据此断言某个问题不存在。");
    } else {
        m_status->setStyleSheet(QStringLiteral("color:#7a8590;"));
    }
    m_status->setText(status);

    m_dirty = false;
}

void ThreatPanel::refreshTable()
{
    m_table->setRowCount(m_findings.size());

    for (int i = 0; i < m_findings.size(); ++i) {
        const AttackPath& ap = m_findings.at(i);

        auto* sevItem = new QTableWidgetItem(severityBar(ap.severity));
        sevItem->setTextAlignment(Qt::AlignCenter);
        sevItem->setForeground(ap.severity >= 5 ? QColor(232, 118, 118)
                               : ap.severity == 4 ? QColor(226, 168, 96)
                                                  : QColor(180, 190, 200));
        m_table->setItem(i, 0, sevItem);

        auto* kindItem = new QTableWidgetItem(threat::pathKindLabel(ap.kind));
        kindItem->setForeground(ap.excluded ? QColor(110, 118, 126) : QColor(200, 210, 220));
        m_table->setItem(i, 1, kindItem);

        auto* titleItem = new QTableWidgetItem(ap.title);
        titleItem->setForeground(ap.excluded ? QColor(110, 118, 126) : QColor(200, 210, 220));
        if (ap.excluded)
            titleItem->setFont([&] { QFont f; f.setStrikeOut(true); return f; }());
        m_table->setItem(i, 2, titleItem);

        auto* confItem = new QTableWidgetItem(ap.confidence);
        confItem->setTextAlignment(Qt::AlignCenter);
        confItem->setForeground(ap.confidence == QLatin1String("high")
                                    ? QColor(120, 200, 150) : QColor(160, 170, 182));
        m_table->setItem(i, 3, confItem);

        const int v = m_verdict.value(ap.key(), 0);
        auto* verdictItem = new QTableWidgetItem(verdictLabel(v));
        verdictItem->setTextAlignment(Qt::AlignCenter);
        verdictItem->setForeground(v == 1 ? QColor(120, 200, 150)
                                 : v == 2 ? QColor(130, 138, 146)
                                          : QColor(200, 160, 90));
        m_table->setItem(i, 4, verdictItem);
    }

    if (!m_findings.isEmpty()) {
        m_table->selectRow(0);
        showDetail(0);
    } else {
        m_detail->setHtml(QStringLiteral(
            "<p style='color:#8a94a0'>这次推演没有产生结论。</p>"
            "<p style='color:#8a94a0'>注意这只说明「按当前模型找不到结构性疑点」，"
            "不等于系统没有问题 —— 模型如果没写全，分析器也看不出来。</p>"));
    }
}

AttackPath* ThreatPanel::currentFinding()
{
    const int row = m_table->currentRow();
    if (row < 0 || row >= m_findings.size())
        return nullptr;
    return &m_findings[row];
}

void ThreatPanel::showDetail(int row)
{
    if (row < 0 || row >= m_findings.size())
        return;

    const AttackPath& ap = m_findings.at(row);

    m_graph->highlightPath(ap.nodeIds, ap.edgeIds);

    QString html;
    html += QStringLiteral("<div style='color:#7a8590'>%1 · 严重度 %2/5 · 证据层级 L1（结构推断）</div>")
                .arg(htmlEscape(threat::pathKindLabel(ap.kind)))
                .arg(ap.severity);
    html += QStringLiteral("<h3 style='margin:6px 0'>%1</h3>").arg(htmlEscape(ap.title));

    if (ap.excluded) {
        html += QStringLiteral("<p style='color:#9099a4;background:#22262c;padding:6px'>"
                               "此条已被操作员排除，不参与统计。</p>");
    }
    if (ap.verified) {
        html += QStringLiteral("<p style='color:#7fd0a0'>已由操作员人工确认。</p>");
    }

    auto section = [&html](const QString& title, const QString& body) {
        if (body.trimmed().isEmpty())
            return;
        html += QStringLiteral("<p style='margin:10px 0 2px'><b style='color:#a9b4c0'>%1</b></p>")
                    .arg(title);
        html += QStringLiteral("<div>%1</div>").arg(htmlEscape(body).replace(QLatin1Char('\n'),
                                                                             QStringLiteral("<br>")));
    };

    section(QStringLiteral("路径"),
            ap.nodeIds.join(QStringLiteral("  →  ")));
    section(QStringLiteral("涉及转换"), ap.edgeIds.join(QStringLiteral(", ")));
    section(QStringLiteral("推演"), ap.reasoning);
    section(QStringLiteral("可证伪点"), ap.falsification);

    if (!ap.preconditions.isEmpty()) {
        html += QStringLiteral("<p style='margin:10px 0 2px'><b style='color:#a9b4c0'>前置条件</b></p><ul>");
        for (const QString& pc : ap.preconditions)
            html += QStringLiteral("<li>%1</li>").arg(htmlEscape(pc));
        html += QStringLiteral("</ul>");
    }

    if (!ap.detection.isEmpty()) {
        html += QStringLiteral("<p style='margin:10px 0 2px'><b style='color:#a9b4c0'>蓝方检测点</b></p><ul>");
        for (const QString& d : ap.detection)
            html += QStringLiteral("<li>%1</li>").arg(htmlEscape(d));
        html += QStringLiteral("</ul>");
    }

    section(QStringLiteral("验证方案"), ap.verificationIdea);

    if (!ap.invariantId.isEmpty())
        section(QStringLiteral("相关不变式"), ap.invariantId);

    if (!ap.operatorNote.isEmpty())
        section(QStringLiteral("复核说明"), ap.operatorNote);

    m_detail->setHtml(html);
}

void ThreatPanel::onMarkVerified()
{
    AttackPath* ap = currentFinding();
    if (!ap)
        return;

    const QString k = ap->key();
    if (m_verdict.value(k, 0) == 1) {
        m_verdict.remove(k);
        ap->verified = false;
        ap->confidence = QStringLiteral("low");
    } else {
        const auto answer = QMessageBox::question(this, QStringLiteral("确认已人工验证"),
            QStringLiteral("只有在你已经**实际验证**过这条结论之后，才应该标记为已确认。\n\n"
                           "标记后它的置信度会变成 high，并且可以被存入知识库 —— "
                           "未经验证的推测进到知识库里，下次就会被当作已知结论引用。\n\n"
                           "这条你确实验证过了吗？"),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if (answer != QMessageBox::Yes)
            return;
        m_verdict.insert(k, 1);
        ap->verified = true;
        ap->confidence = QStringLiteral("high");
    }

    refreshTable();
    showDetail(m_table->currentRow());
}

void ThreatPanel::onToggleExcluded()
{
    AttackPath* ap = currentFinding();
    if (!ap)
        return;

    const QString k = ap->key();
    if (m_verdict.value(k, 0) == 2) {
        m_verdict.remove(k);
        ap->excluded = false;
    } else {
        m_verdict.insert(k, 2);
        ap->excluded = true;
    }

    m_graph->setFindings(m_findings);
    refreshTable();
    showDetail(m_table->currentRow());
}

void ThreatPanel::onEditNote()
{
    AttackPath* ap = currentFinding();
    if (!ap)
        return;

    bool ok = false;
    const QString text = QInputDialog::getMultiLineText(
        this, QStringLiteral("复核说明"),
        QStringLiteral("记下你为什么这么判定。下次重跑分析时这条说明会保留。\n"
                       "例如：读了 XX 服务的授权中间件，这一跳实际做了对象级校验。"),
        ap->operatorNote, &ok);
    if (!ok)
        return;

    ap->operatorNote = text;
    m_notes.insert(ap->key(), text);
    showDetail(m_table->currentRow());
}

void ThreatPanel::onExportPng()
{
    if (m_model.nodes.isEmpty()) {
        QMessageBox::information(this, QStringLiteral("没有内容"),
                                 QStringLiteral("先载入一个威胁模型。"));
        return;
    }

    QString suggested = QDir::homePath() + QStringLiteral("/");
    if (!m_model.name.isEmpty()) {
        QString safe = m_model.name;
        safe.replace(QRegularExpression(QStringLiteral("[\\\\/:*?\"<>|]")), QStringLiteral("_"));
        suggested += safe + QStringLiteral(".png");
    }

    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("导出图"), suggested, QStringLiteral("PNG 图片 (*.png)"));
    if (path.isEmpty())
        return;

    QString error;
    if (!m_graph->savePng(path, &error)) {
        QMessageBox::warning(this, QStringLiteral("导出失败"), error);
        return;
    }

    m_status->setText(QStringLiteral("已导出：%1").arg(QDir::toNativeSeparators(path)));
}

QString ThreatPanel::buildMarkdown() const
{
    QString md;
    md += QStringLiteral("# 威胁建模推演报告\n\n");
    md += QStringLiteral("- 模型：%1\n").arg(m_model.name.isEmpty() ? m_modelPath : m_model.name);
    if (!m_model.description.isEmpty())
        md += QStringLiteral("- 说明：%1\n").arg(m_model.description);
    if (!m_modelPath.isEmpty())
        md += QStringLiteral("- 模型文件：%1\n").arg(m_modelPath);
    md += QStringLiteral("- 生成时间：%1\n")
              .arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss")));
    md += QStringLiteral("- 规模：%1 节点 / %2 转换 / %3 不变式\n")
              .arg(m_summary.nodeCount).arg(m_summary.edgeCount).arg(m_summary.invariantCount);
    md += QStringLiteral("- 枚举路径：%1 条%2\n")
              .arg(m_summary.enumeratedPaths)
              .arg(m_summary.truncated ? QStringLiteral("（被上限截断，结果不完整）") : QString());
    md += QStringLiteral("\n> **全部结论都是假设，不是漏洞。**\n"
                         "> 推演只基于上面这份模型，无法验证实际系统是否真如模型所述。\n"
                         "> 每条都带可证伪点；未标注「已确认」的置信度一律为 low。\n\n");

    if (m_summary.truncated) {
        md += QStringLiteral("> ⚠ 路径枚举被上限截断，本次结果没有覆盖全部可达路径，"
                             "不能据此断言某个问题不存在。\n\n");
    }

    int index = 0;
    for (const AttackPath& ap : m_findings) {
        if (ap.excluded)
            continue;
        ++index;

        md += QStringLiteral("---\n\n## %1. %2\n\n").arg(index).arg(ap.title);
        md += QStringLiteral("- 类型：%1\n").arg(threat::pathKindLabel(ap.kind));
        md += QStringLiteral("- 严重度：%1/5\n").arg(ap.severity);
        md += QStringLiteral("- 置信度：%1%2\n")
                  .arg(ap.confidence,
                       ap.verified ? QStringLiteral("（已人工确认）") : QString());
        if (!ap.invariantId.isEmpty())
            md += QStringLiteral("- 相关不变式：%1\n").arg(ap.invariantId);
        if (!ap.nodeIds.isEmpty())
            md += QStringLiteral("- 路径：%1\n").arg(ap.nodeIds.join(QStringLiteral(" → ")));
        if (!ap.edgeIds.isEmpty())
            md += QStringLiteral("- 涉及转换：%1\n").arg(ap.edgeIds.join(QStringLiteral(", ")));

        md += QStringLiteral("\n**推演**\n\n%1\n\n").arg(ap.reasoning);
        if (!ap.falsification.isEmpty())
            md += QStringLiteral("**可证伪点**\n\n%1\n\n").arg(ap.falsification);

        if (!ap.preconditions.isEmpty()) {
            md += QStringLiteral("**前置条件**\n\n");
            for (const QString& pc : ap.preconditions)
                md += QStringLiteral("- %1\n").arg(pc);
            md += QStringLiteral("\n");
        }
        if (!ap.detection.isEmpty()) {
            md += QStringLiteral("**蓝方检测点**\n\n");
            for (const QString& d : ap.detection)
                md += QStringLiteral("- %1\n").arg(d);
            md += QStringLiteral("\n");
        }
        if (!ap.verificationIdea.isEmpty())
            md += QStringLiteral("**验证方案**\n\n%1\n\n").arg(ap.verificationIdea);
        if (!ap.operatorNote.isEmpty())
            md += QStringLiteral("**复核说明**\n\n%1\n\n").arg(ap.operatorNote);
    }

    const int excluded = m_findings.size() - index;
    if (excluded > 0)
        md += QStringLiteral("---\n\n另有 %1 条已被操作员排除，未列入。\n").arg(excluded);

    return md;
}

void ThreatPanel::onExportMarkdown()
{
    if (m_findings.isEmpty()) {
        QMessageBox::information(this, QStringLiteral("没有内容"),
                                 QStringLiteral("先载入模型并完成一次推演。"));
        return;
    }

    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("导出推演报告"),
        QDir::homePath() + QStringLiteral("/威胁建模报告.md"),
        QStringLiteral("Markdown (*.md);;文本文件 (*.txt)"));
    if (path.isEmpty())
        return;

    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        QMessageBox::warning(this, QStringLiteral("写入失败"), file.errorString());
        return;
    }

    QTextStream stream(&file);
    stream.setEncoding(QStringConverter::Utf8);
    stream << buildMarkdown();
    file.close();

    m_status->setText(QStringLiteral("已导出：%1").arg(QDir::toNativeSeparators(path)));
}

void ThreatPanel::onSendToRag()
{
    if (!m_rag || !m_rag->configured()) {
        QMessageBox::information(this, QStringLiteral("未配置知识库"),
            QStringLiteral("请先在「设置 → RAG 知识库」里配置服务地址。"));
        return;
    }

    QJsonArray docs;
    int skipped = 0;
    for (const AttackPath& ap : m_findings) {
        if (ap.excluded || !ap.verified) {
            ++skipped;
            continue;
        }

        QString body = ap.reasoning;
        if (!ap.falsification.isEmpty())
            body += QStringLiteral("\n\n可证伪点：%1").arg(ap.falsification);
        if (!ap.preconditions.isEmpty())
            body += QStringLiteral("\n\n前置条件：%1").arg(ap.preconditions.join(QStringLiteral("；")));
        if (!ap.detection.isEmpty())
            body += QStringLiteral("\n\n蓝方检测点：%1").arg(ap.detection.join(QStringLiteral("；")));
        if (!ap.nodeIds.isEmpty())
            body += QStringLiteral("\n\n路径：%1").arg(ap.nodeIds.join(QStringLiteral(" → ")));
        if (!ap.operatorNote.isEmpty())
            body += QStringLiteral("\n\n复核说明：%1").arg(ap.operatorNote);
        body += QStringLiteral("\n\n来源模型：%1").arg(m_model.name);

        docs.append(RagClient::makeDocument(
            ap.title, body,
            m_model.engagementId.isEmpty() ? QStringLiteral("threat-model")
                                           : m_model.engagementId,
            QStringLiteral("pts-threat"),
            ap.confidence, ap.verified, false,
            QStringList{ QStringLiteral("threat-model"),
                         threat::pathKindToString(ap.kind) }));
    }

    if (docs.isEmpty()) {
        QMessageBox::information(this, QStringLiteral("没有可入库的条目"),
            QStringLiteral("本次推演里没有被人工确认过的结论。\n\n"
                           "知识库只收已确认的内容 —— 未验证的推测一旦进去，"
                           "下次就会被当作已知结论引用，这比不收更糟。\n\n"
                           "共 %1 条未达门槛。").arg(skipped));
        return;
    }

    const auto answer = QMessageBox::question(this, QStringLiteral("确认入库"),
        QStringLiteral("将提交 %1 条**已人工确认**的结论（跳过 %2 条未确认或已排除的）。\n\n"
                       "服务端还会再清洗一轮：密钥脱敏、二进制剥离、私网地址脱敏。\n\n"
                       "确认这些条目的判定与说明都写好了再提交。")
            .arg(docs.size()).arg(skipped),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (answer != QMessageBox::Yes)
        return;

    m_status->setText(QStringLiteral("正在提交到知识库…"));
    m_rag->ingest(QStringLiteral("threat"), docs);
}

} // namespace pts
