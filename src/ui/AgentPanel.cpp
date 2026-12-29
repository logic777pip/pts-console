#include "ui/AgentPanel.h"

#include "agent/LlmClient.h"
#include "agent/Orchestrator.h"
#include "agent/SkillLibrary.h"
#include "core/Kernel.h"
#include "tools/ProcessRunner.h"
#include "tools/ToolRegistry.h"

#include <QDateTime>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QSplitter>
#include <QTableWidget>
#include <QTextBrowser>
#include <QTimer>
#include <QVBoxLayout>

namespace pts {

using agent::AgentEvent;
using agent::AgentRole;
using agent::AgentTask;

namespace {

QColor kindColor(const QString& kind)
{
    if (kind == QLatin1String("error"))      return QColor(226, 110, 110);
    if (kind == QLatin1String("blocked"))    return QColor(226, 160, 90);
    if (kind == QLatin1String("decision"))   return QColor(200, 180, 100);
    if (kind == QLatin1String("proposal"))   return QColor(140, 190, 230);
    if (kind == QLatin1String("conclusion")) return QColor(120, 200, 150);
    if (kind == QLatin1String("observation"))return QColor(150, 160, 172);
    return QColor(120, 130, 142);
}

QColor statusColor(const QString& status)
{
    if (status == QLatin1String("done"))    return QColor(120, 200, 150);
    if (status == QLatin1String("failed"))  return QColor(226, 110, 110);
    if (status == QLatin1String("blocked")) return QColor(226, 160, 90);
    if (status == QLatin1String("running")) return QColor(140, 190, 230);
    return QColor(150, 160, 172);
}

} // namespace

AgentPanel::AgentPanel(Kernel* kernel, ToolRegistry* registry, LlmClient* llm,
                       agent::SkillLibrary* skills, QWidget* parent)
    : QWidget(parent)
    , m_kernel(kernel)
    , m_registry(registry)
    , m_llm(llm)
    , m_skills(skills)
{
    m_orch = new agent::Orchestrator(m_kernel, m_registry, m_llm, m_skills, this);

    connect(m_orch, &agent::Orchestrator::event, this, &AgentPanel::onEvent);
    connect(m_orch, &agent::Orchestrator::approvalNeeded, this, &AgentPanel::onApprovalNeeded);
    connect(m_orch, &agent::Orchestrator::finished, this, &AgentPanel::onFinished);
    connect(m_orch, &agent::Orchestrator::stateChanged, this, &AgentPanel::onStateChanged);

    buildUi();
    refreshStatus();
}

void AgentPanel::buildUi()
{
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(8, 8, 8, 8);
    root->setSpacing(6);

    // ---- 说明条
    auto* banner = new QLabel(this);
    banner->setWordWrap(true);
    banner->setStyleSheet(QStringLiteral("color:#c89040; padding:5px;"
                                         "background:#2a2419; border-radius:4px;"));
    banner->setText(QStringLiteral(
        "多 agent 协同：总控拆解意图 → 领域 agent 各自推理并提议 → "
        "授权内核裁决 → 敏感动作由你当次确认 → 执行结果回喂。"
        "agent 只能提议，绕不过内核。"
        "模型端点必须在授权范围的 llm_endpoints 白名单内，否则一个字节都不会发出。"));
    root->addWidget(banner);

    // ---- 下发区
    auto* runRow = new QHBoxLayout();
    runRow->setSpacing(6);

    runRow->addWidget(new QLabel(QStringLiteral("意图"), this));
    m_objective = new QLineEdit(this);
    m_objective->setPlaceholderText(
        QStringLiteral("例如：评估 10.20.30.0/24 的对外暴露面，重点看订单服务"));
    runRow->addWidget(m_objective, 1);

    runRow->addWidget(new QLabel(QStringLiteral("目标"), this));
    m_targets = new QLineEdit(this);
    m_targets->setPlaceholderText(QStringLiteral("留空则由总控从意图与范围中提取"));
    runRow->addWidget(m_targets, 1);

    runRow->addWidget(new QLabel(QStringLiteral("并行"), this));
    m_parallel = new QSpinBox(this);
    m_parallel->setRange(1, 6);
    m_parallel->setValue(2);
    m_parallel->setToolTip(QStringLiteral(
        "同时运行几个领域 agent。实际并发还会受授权范围 max_concurrency 限制，取两者较小值。"));
    runRow->addWidget(m_parallel);

    m_runButton = new QPushButton(QStringLiteral("下发"), this);
    m_stopButton = new QPushButton(QStringLiteral("中止"), this);
    m_stopButton->setEnabled(false);
    runRow->addWidget(m_runButton);
    runRow->addWidget(m_stopButton);

    root->addLayout(runRow);

    // ---- 主体
    auto* splitter = new QSplitter(Qt::Vertical, this);

    auto* top = new QSplitter(Qt::Horizontal, splitter);

    m_taskTable = new QTableWidget(0, 5, top);
    m_taskTable->setHorizontalHeaderLabels({ QStringLiteral("任务"), QStringLiteral("领域"),
                                             QStringLiteral("目标"), QStringLiteral("状态"),
                                             QStringLiteral("步数") });
    m_taskTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    m_taskTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_taskTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_taskTable->verticalHeader()->setVisible(false);
    m_taskTable->setColumnWidth(0, 58);
    m_taskTable->setColumnWidth(1, 92);
    m_taskTable->setColumnWidth(3, 76);
    m_taskTable->setColumnWidth(4, 52);
    top->addWidget(m_taskTable);

    m_activity = new QPlainTextEdit(top);
    m_activity->setReadOnly(true);
    m_activity->setMaximumBlockCount(4000);
    m_activity->setStyleSheet(QStringLiteral(
        "font-family:Consolas,'Cascadia Mono',monospace; font-size:9pt;"));
    top->addWidget(m_activity);

    top->setStretchFactor(0, 2);
    top->setStretchFactor(1, 3);
    splitter->addWidget(top);

    m_report = new QTextBrowser(splitter);
    m_report->setOpenExternalLinks(false);
    m_report->setPlaceholderText(QStringLiteral("汇总报告会显示在这里。"));
    splitter->addWidget(m_report);

    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);
    root->addWidget(splitter, 1);

    m_status = new QLabel(this);
    m_status->setStyleSheet(QStringLiteral("color:#7a8590;"));
    m_status->setWordWrap(true);
    root->addWidget(m_status);

    connect(m_runButton, &QPushButton::clicked, this, &AgentPanel::onRun);
    connect(m_stopButton, &QPushButton::clicked, this, &AgentPanel::onStop);
    connect(m_objective, &QLineEdit::returnPressed, this, &AgentPanel::onRun);
}

// ------------------------------------------------------------------ 状态

void AgentPanel::refreshStatus()
{
    // 端点白名单直接来自当前授权范围。范围变了就必须重新同步，
    // 否则会出现"scope 已经换了一份，但 agent 还在往旧端点发"的情况。
    if (m_kernel->hasValidScope())
        m_llm->setAllowedEndpoints(m_kernel->scope().llmEndpoints);
    else
        m_llm->setAllowedEndpoints({});

    QStringList parts;

    if (!m_llm->configured()) {
        parts << QStringLiteral("模型未配置（设置 → 模型）");
    } else {
        QString why;
        if (m_llm->endpointAllowed(&why))
            parts << QStringLiteral("模型 %1 @ %2")
                         .arg(m_llm->settings().model, m_llm->settings().baseUrl);
        else
            parts << QStringLiteral("模型端点不可用：%1").arg(why);
    }

    if (m_skills) {
        parts << QStringLiteral("技能 %1 个文件").arg(m_skills->totalFiles());
        if (m_skills->totalFiles() == 0)
            parts << QStringLiteral("（技能目录未找到：%1）").arg(m_skills->root());
    }

    if (m_kernel->hasValidScope()) {
        const auto& a = m_kernel->scope().autonomy;
        if (a.maxAutonomousActions > 0) {
            parts << QStringLiteral("自主放行预算 %1/%2")
                         .arg(m_kernel->autonomousActions()).arg(a.maxAutonomousActions);
        } else {
            parts << QStringLiteral("自主放行不限量");
        }
        if (a.activeRequiresApproval)
            parts << QStringLiteral("主动动作需确认");
    } else {
        parts << QStringLiteral("无有效授权范围（只读模式）");
    }

    m_status->setText(parts.join(QStringLiteral("　·　")));

    const bool ready = m_llm->configured() && m_llm->endpointAllowed(nullptr)
                    && m_kernel->hasValidScope();
    m_runButton->setEnabled(ready && !running());
    if (!ready) {
        m_runButton->setToolTip(QStringLiteral(
            "需要同时满足：模型已配置、模型端点在授权范围内、已加载有效授权范围"));
    } else {
        m_runButton->setToolTip(QString());
    }
}

bool AgentPanel::running() const
{
    return m_orch && m_orch->running();
}

void AgentPanel::onStateChanged()
{
    m_stopButton->setEnabled(running());
    if (running())
        m_runButton->setEnabled(false);
    else
        refreshStatus();
}

// ------------------------------------------------------------------ 下发

void AgentPanel::onRun()
{
    const QString objective = m_objective->text().trimmed();
    if (objective.isEmpty()) {
        QMessageBox::information(this, QStringLiteral("缺少意图"),
                                 QStringLiteral("先用一句话说清你要评估什么。"));
        return;
    }

    if (!m_llm->configured()) {
        QMessageBox::information(this, QStringLiteral("模型未配置"),
            QStringLiteral("请先在「设置 → 模型」里配置服务地址与模型名。"));
        return;
    }

    QString why;
    if (!m_llm->endpointAllowed(&why)) {
        QMessageBox::warning(this, QStringLiteral("端点未授权"), why);
        return;
    }

    if (!m_kernel->hasValidScope()) {
        QMessageBox::warning(this, QStringLiteral("没有授权范围"),
            QStringLiteral("agent 需要一份签名的授权范围才能工作。\n\n"
                           "先加载 scope —— 它决定了哪些目标、哪些动作类别是允许的。"));
        return;
    }

    // 下达前明确告诉操作员接下来会发生什么。多 agent 自主运行属于
    // 会产生实际流量的操作，不该在没有任何提示的情况下开始。
    const auto& a = m_kernel->scope().autonomy;
    QString note = QStringLiteral(
        "总控会先把意图拆成若干子任务，派给领域 agent 自主执行。\n\n"
        "· 只读与主动动作按授权范围自动放行\n"
        "· **敏感动作需要你逐条确认**，不会被自动放行\n"
        "· 硬性禁止类动作任何情况下都会被执行前拦下\n");

    if (a.maxAutonomousActions > 0) {
        note += QStringLiteral("\n自动放行预算：%1 次（已用 %2）。"
                               "用完后所有动作都需人工确认。\n")
                    .arg(a.maxAutonomousActions).arg(m_kernel->autonomousActions());
    }
    if (a.activeRequiresApproval)
        note += QStringLiteral("\n本授权范围要求主动动作也需人工确认。\n");

    note += QStringLiteral("\n确认开始？");

    if (QMessageBox::question(this, QStringLiteral("确认下发"), note,
                              QMessageBox::Yes | QMessageBox::No, QMessageBox::No)
        != QMessageBox::Yes) {
        return;
    }

    QStringList targets;
    for (const QString& t : m_targets->text().split(QLatin1Char(','), Qt::SkipEmptyParts)) {
        const QString s = t.trimmed();
        if (!s.isEmpty())
            targets.append(s);
    }

    launchOrchestrator(objective, targets);
}

// 真正启动一轮总控编排（人工下发与 oakridge 任务队列共用同一入口）。
void AgentPanel::launchOrchestrator(const QString& objective, const QStringList& targets)
{
    m_report->clear();
    m_activity->clear();
    m_taskTable->setRowCount(0);

    m_orch->setMaxParallel(m_parallel->value());

    m_runButton->setEnabled(false);
    m_stopButton->setEnabled(true);

    m_orch->run(objective, targets);
}

void AgentPanel::onStop()
{
    m_orch->stop();
    // 队列里还没弹的确认请求全部作废：中止之后它们已经失去意义
    m_askQueue.clear();
    m_stopButton->setEnabled(false);

    if (!m_currentOakTaskId.isEmpty() && m_oakridge) {
        QString err;
        m_oakridge->reportResult(m_currentOakTaskId, QStringLiteral("failed"),
                                 QStringLiteral("操作员在 pts-console 中止了运行"), &err);
        m_currentOakTaskId.clear();
    }
    m_oakQueue.clear();
}

// ------------------------------------------------------------------ oakridge 任务队列

void AgentPanel::enqueueOakridgeTasks(const QVector<bridge::OakridgeTask>& tasks)
{
    for (const bridge::OakridgeTask& t : tasks) {
        OakridgeRun r;
        r.taskId = t.id;
        r.objective = t.objective.trimmed().isEmpty() ? t.title : t.objective.trimmed();
        r.targets = t.targets;
        if (r.objective.isEmpty())
            r.objective = QStringLiteral("评估任务 %1").arg(t.id);
        m_oakQueue.append(r);
    }
    if (!running())
        startNextOakridgeTask();
}

void AgentPanel::startNextOakridgeTask()
{
    if (running())
        return;

    while (!m_oakQueue.isEmpty()) {
        const OakridgeRun r = m_oakQueue.takeFirst();

        auto fail = [&](const QString& why) {
            if (m_oakridge) {
                QString err;
                m_oakridge->reportResult(r.taskId, QStringLiteral("failed"), why, &err);
            }
            appendActivity([&] {
                AgentEvent e;
                e.ts = QDateTime::currentDateTime();
                e.role = AgentRole::Orchestrator;
                e.kind = QStringLiteral("blocked");
                e.text = QStringLiteral("oakridge 任务 %1 未执行：%2").arg(r.taskId, why);
                return e;
            }());
        };

        if (!m_llm->configured()) {
            fail(QStringLiteral("模型未配置（设置 → 模型）"));
            continue;
        }
        QString why;
        if (!m_llm->endpointAllowed(&why)) {
            fail(why);
            continue;
        }
        if (!m_kernel->hasValidScope()) {
            fail(QStringLiteral("没有有效的授权范围（scope 未加载/验签失败/超窗）"));
            continue;
        }

        m_currentOakTaskId = r.taskId;
        m_objective->setText(r.objective);
        m_targets->setText(r.targets.join(QLatin1Char(',')));
        refreshStatus();
        appendActivity([&] {
            AgentEvent e;
            e.ts = QDateTime::currentDateTime();
            e.role = AgentRole::Orchestrator;
            e.kind = QStringLiteral("task");
            e.text = QStringLiteral("接受 oakridge 授权任务 %1：%2").arg(r.taskId, r.objective);
            return e;
        }());
        launchOrchestrator(r.objective, r.targets);
        return;
    }
}

// ------------------------------------------------------------------ 活动流

void AgentPanel::appendActivity(const AgentEvent& e)
{
    const QString ts = e.ts.toString(QStringLiteral("HH:mm:ss"));
    const QString kind = e.kind.leftJustified(11, QLatin1Char(' '));
    const QString role = agent::agentRoleLabel(e.role).leftJustified(6, QLatin1Char(' '));

    const QString color = kindColor(e.kind).name();
    QString line = QStringLiteral("<span style='color:#5a6470'>%1</span> "
                                  "<span style='color:#8a94a0'>%2</span> "
                                  "<span style='color:%3'>%4</span> "
                                  "<span style='color:#c8d0d8'>%5</span>")
                       .arg(ts.toHtmlEscaped(), role.toHtmlEscaped(),
                            color, kind.toHtmlEscaped(), e.text.toHtmlEscaped());

    if (!e.detail.isEmpty()) {
        line += QStringLiteral("<br><span style='color:#6a7480'>　　%1</span>")
                    .arg(e.detail.toHtmlEscaped());
    }

    m_activity->appendHtml(line);
}

void AgentPanel::onEvent(const AgentEvent& e)
{
    appendActivity(e);

    // 任务状态变化时刷新表格。用 event 里的 taskId 对不上就整体刷新 ——
    // 整体刷新成本很低，而漏更新会让界面显示出错误的进度。
    if (e.kind == QLatin1String("task") || e.kind == QLatin1String("observation")
        || e.kind == QLatin1String("conclusion")) {
        refreshTaskTable();
    }
}
void AgentPanel::refreshTaskTable()
{
    const QVector<AgentTask> tasks = m_orch->tasks();

    m_taskTable->setRowCount(tasks.size());
    for (int i = 0; i < tasks.size(); ++i) {
        const AgentTask& t = tasks.at(i);

        m_taskTable->setItem(i, 0, new QTableWidgetItem(t.id));
        m_taskTable->setItem(i, 1,
            new QTableWidgetItem(agent::agentRoleLabel(t.role)));

        auto* targetItem = new QTableWidgetItem(t.targets.join(QStringLiteral(", ")));
        targetItem->setToolTip(t.objective);
        m_taskTable->setItem(i, 2, targetItem);

        auto* statusItem = new QTableWidgetItem(t.status);
        statusItem->setForeground(statusColor(t.status));
        m_taskTable->setItem(i, 3, statusItem);

        auto* stepsItem = new QTableWidgetItem(QString::number(t.steps));
        stepsItem->setTextAlignment(Qt::AlignCenter);
        m_taskTable->setItem(i, 4, stepsItem);
    }
}

// ------------------------------------------------------------------ 人工确认

void AgentPanel::onApprovalNeeded(const QString& pendingId, const QString& roleLabel,
                                 const QString& command, const QString& rationale,
                                 const QString& expected)
{
    Ask ask;
    ask.pendingId = pendingId;
    ask.roleLabel = roleLabel;
    ask.command = command;
    ask.rationale = rationale;
    ask.expected = expected;
    m_askQueue.append(ask);

    pumpAskQueue();
}

void AgentPanel::pumpAskQueue()
{
    if (m_asking || m_askQueue.isEmpty())
        return;

    m_asking = true;
    const Ask ask = m_askQueue.takeFirst();

    const QString actor = qEnvironmentVariable("USERNAME", QStringLiteral("operator"));

    QString body;
    body += QStringLiteral("提出者：%1 agent\n\n").arg(ask.roleLabel);
    body += QStringLiteral("命令：\n%1\n\n").arg(ask.command);

    if (!ask.rationale.isEmpty())
        body += QStringLiteral("理由：\n%1\n\n").arg(ask.rationale);
    if (!ask.expected.isEmpty())
        body += QStringLiteral("预期观察：\n%1\n\n").arg(ask.expected);

    body += QStringLiteral(
        "----\n"
        "这是敏感动作，只有你能放行。\n"
        "批准仅对这一次有效，不可复用、不可批量。\n"
        "你的决定会记进审计链。");

    if (m_askQueue.size() > 0)
        body += QStringLiteral("\n\n（还有 %1 条在排队）").arg(m_askQueue.size());

    QMessageBox box(this);
    box.setWindowTitle(QStringLiteral("agent 请求执行敏感动作"));
    box.setIcon(QMessageBox::Warning);
    box.setText(QStringLiteral("%1 agent 想要执行一条敏感命令").arg(ask.roleLabel));
    box.setInformativeText(body);

    QPushButton* allow = box.addButton(QStringLiteral("批准这一次"), QMessageBox::AcceptRole);
    QPushButton* deny = box.addButton(QStringLiteral("拒绝"), QMessageBox::RejectRole);
    box.setDefaultButton(deny);   // 默认是拒绝。回车不该等于放行。

    box.exec();

    const bool approved = (box.clickedButton() == allow);

    m_orch->resolveApproval(ask.pendingId, approved, actor);

    m_asking = false;
    if (!m_askQueue.isEmpty())
        QTimer::singleShot(0, this, &AgentPanel::pumpAskQueue);
}

// ------------------------------------------------------------------ 汇总

void AgentPanel::onFinished(const QString& report)
{
    m_lastReport = report;
    m_report->setMarkdown(report);

    m_runButton->setEnabled(true);
    m_stopButton->setEnabled(false);
    refreshStatus();

    appendActivity([&] {
        AgentEvent e;
        e.ts = QDateTime::currentDateTime();
        e.role = AgentRole::Orchestrator;
        e.kind = QStringLiteral("conclusion");
        e.text = QStringLiteral("全部完成，报告已生成");
        return e;
    }());

    if (!m_currentOakTaskId.isEmpty()) {
        if (m_oakridge) {
            QString err;
            m_oakridge->reportResult(m_currentOakTaskId, QStringLiteral("done"), report, &err);
        }
        m_currentOakTaskId.clear();
        QTimer::singleShot(0, this, [this] { startNextOakridgeTask(); });
    }
}

} // namespace pts
