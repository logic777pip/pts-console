#include "agent/Orchestrator.h"

#include "agent/Agent.h"
#include "agent/LlmClient.h"
#include "agent/SkillLibrary.h"
#include "tools/ProcessRunner.h"
#include "tools/ToolRegistry.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>

namespace pts::agent {

namespace {

// 与 Agent.cpp 里同一套括号配对扫描。这里独立一份是有意的：
// 两处的容错策略将来可能分叉（总控宁可失败也不猜，领域 agent 可以多给一次机会），
// 强行共用会让任何一边的调整都波及另一边。
QJsonObject extractJsonObject(const QString& text)
{
    int start = -1;
    for (int i = 0; i < text.size(); ++i) {
        if (text.at(i) == QLatin1Char('{')) {
            start = i;
            break;
        }
    }
    if (start < 0)
        return {};

    int depth = 0;
    bool inString = false;
    bool escaped = false;

    for (int i = start; i < text.size(); ++i) {
        const QChar c = text.at(i);
        if (inString) {
            if (escaped)
                escaped = false;
            else if (c == QLatin1Char('\\'))
                escaped = true;
            else if (c == QLatin1Char('"'))
                inString = false;
            continue;
        }
        if (c == QLatin1Char('"')) {
            inString = true;
        } else if (c == QLatin1Char('{')) {
            ++depth;
        } else if (c == QLatin1Char('}')) {
            --depth;
            if (depth == 0) {
                QJsonParseError pe{};
                const QJsonDocument doc =
                    QJsonDocument::fromJson(text.mid(start, i - start + 1).toUtf8(), &pe);
                if (pe.error == QJsonParseError::NoError && doc.isObject())
                    return doc.object();
                return {};
            }
        }
    }
    return {};
}

} // namespace

Orchestrator::Orchestrator(Kernel* kernel, ToolRegistry* registry, LlmClient* llm,
                           const SkillLibrary* skills, QObject* parent)
    : QObject(parent)
    , m_kernel(kernel)
    , m_registry(registry)
    , m_llm(llm)
    , m_skills(skills)
{
}

Orchestrator::~Orchestrator()
{
    qDeleteAll(m_agents);
    m_agents.clear();
}

int Orchestrator::tasksDone() const
{
    int n = 0;
    for (const AgentTask& t : m_tasks) {
        if (t.status != QLatin1String("pending") && t.status != QLatin1String("running"))
            ++n;
    }
    return n;
}

void Orchestrator::emitEvent(AgentRole role, const QString& kind,
                             const QString& text, const QString& detail)
{
    AgentEvent e;
    e.ts = QDateTime::currentDateTime();
    e.role = role;
    e.kind = kind;
    e.text = text;
    e.detail = detail;
    emit event(e);
    emit stateChanged();
}

Agent* Orchestrator::agentFor(AgentRole role)
{
    const int key = static_cast<int>(role);
    if (Agent* existing = m_agents.value(key))
        return existing;

    // 每个 agent 一个独立的 ProcessRunner：这样"谁在执行什么"是清楚的，
    // 而且一个 agent 的进程不会被另一个 agent 抢走。
    auto* runner = new ProcessRunner(m_kernel, this);
    auto* a = new Agent(role, m_kernel, m_registry, runner, m_llm, m_skills, this);

    connect(a, &Agent::event, this, &Orchestrator::event);
    connect(a, &Agent::taskFinished, this, &Orchestrator::onTaskFinished);
    connect(a, &Agent::approvalNeeded, this,
            [this, a](const QString& pendingId, const QString& command,
                      const QString& rationale, const QString& expected) {
        emit approvalNeeded(pendingId, agentRoleLabel(a->role()), command,
                            rationale, expected);
    });

    m_agents.insert(key, a);
    return a;
}

// ------------------------------------------------------------------ 入口

void Orchestrator::run(const QString& objective, const QStringList& targets)
{
    if (running())
        return;

    m_objective = objective.trimmed();
    m_targets = targets;
    m_tasks.clear();
    m_finished.clear();
    m_running = 0;
    m_taskSeq = 0;
    m_stopped = false;
    m_synthesizing = false;

    if (m_objective.isEmpty()) {
        emitEvent(AgentRole::Orchestrator, QStringLiteral("error"),
                  QStringLiteral("意图为空"));
        return;
    }

    emitEvent(AgentRole::Orchestrator, QStringLiteral("task"),
              QStringLiteral("接受意图：%1").arg(m_objective));

    m_planning = true;
    plan();
}

void Orchestrator::stop()
{
    m_stopped = true;
    m_planning = false;
    m_synthesizing = false;
    for (Agent* a : std::as_const(m_agents)) {
        if (a->busy())
            a->abort();
    }
    emitEvent(AgentRole::Orchestrator, QStringLiteral("conclusion"),
              QStringLiteral("已中止"));
    emit stateChanged();
}

// ------------------------------------------------------------------ 拆解

QString Orchestrator::buildPlanPrompt() const
{
    const Scope& s = m_kernel->scope();

    QString p = QStringLiteral(
        "你是授权渗透测试系统的「总控」agent。你的唯一职责是把一句话意图"
        "拆成若干**领域单一**的子任务，派发给领域 agent。\n"
        "你自己不执行任何命令，也不碰任何目标。\n\n");

    const QString skills = m_skills ? m_skills->forRole(AgentRole::Orchestrator) : QString();
    if (!skills.isEmpty())
        p += QStringLiteral("===== 你必须遵守的技能与规范 =====\n%1\n\n").arg(skills);

    p += QStringLiteral("===== 可派发的领域 =====\n");
    for (AgentRole r : domainRoles()) {
        p += QStringLiteral("- %1").arg(agentRoleToString(r));
        p += QStringLiteral("（%1）\n").arg(agentRoleLabel(r));
    }
    p += QLatin1Char('\n');

    if (m_kernel->hasValidScope()) {
        p += QStringLiteral("===== 当前授权范围 =====\n");
        p += QStringLiteral("委托编号：%1\n").arg(s.engagementId);
        if (!s.cidrs.isEmpty())
            p += QStringLiteral("允许网段：%1\n").arg(s.cidrs.join(QStringLiteral(", ")));
        if (!s.domains.isEmpty())
            p += QStringLiteral("允许域名：%1\n").arg(s.domains.join(QStringLiteral(", ")));
        if (!s.urls.isEmpty())
            p += QStringLiteral("允许 URL：%1\n").arg(s.urls.join(QStringLiteral(", ")));
        if (!s.excludedCidrs.isEmpty() || !s.excludedDomains.isEmpty()) {
            p += QStringLiteral("**排除**（绝不可碰）：%1 %2\n")
                     .arg(s.excludedCidrs.join(QStringLiteral(", ")),
                          s.excludedDomains.join(QStringLiteral(", ")));
        }
    } else {
        p += QStringLiteral("===== 当前没有有效授权范围 =====\n"
                            "系统处于只读模式，绝大多数动作会被内核拒绝。"
                            "先加载授权范围。\n\n");
    }

    p += QStringLiteral(
        "\n===== 拆解要求 =====\n"
        "1. 每个子任务只能属于上面列出的一个领域，目标要单一明确。\n"
        "2. 子任务之间如果存在依赖（B 需要 A 的结果），在 hints 里写清楚。\n"
        "3. 不要拆出「全面扫描」这种模糊任务 —— 派下去也没人知道该干什么。\n"
        "4. 不要派发超出授权范围的任务。范围外的目标不要提。\n"
        "5. 子任务数量控制在 1 到 5 个之间。宁可少而准。\n\n"
        "===== 输出格式（必须严格遵守）=====\n"
        "只输出一个 JSON 对象，不要有任何其他文字，不要 markdown 围栏：\n"
        "{\"thought\":\"拆解思路\",\"tasks\":["
        "{\"role\":\"recon\",\"objective\":\"具体要做什么\","
        "\"targets\":[\"目标\"],\"hints\":[\"线索或依赖\"],\"max_steps\":6}]}");

    return p;
}

void Orchestrator::plan()
{
    m_tag = QStringLiteral("orchestrator#plan");

    QVector<ChatMessage> msgs;
    msgs.append({ QStringLiteral("system"), buildPlanPrompt() });

    QString u = QStringLiteral("意图：%1").arg(m_objective);
    if (!m_targets.isEmpty())
        u += QStringLiteral("\n指定目标：%1").arg(m_targets.join(QStringLiteral(", ")));
    msgs.append({ QStringLiteral("user"), u });

    emitEvent(AgentRole::Orchestrator, QStringLiteral("thought"),
              QStringLiteral("正在拆解意图…"));

    // 一次性连接：拆解只发生一次，用完就断，避免残留连接在后续
    // 汇总阶段被误触发。
    auto* conn = new QMetaObject::Connection();
    *conn = connect(m_llm, &LlmClient::chatFinished, this,
                    [this, conn](const QString& tag, const QString& content) {
        if (tag != m_tag)
            return;
        disconnect(*conn);
        delete conn;
        onPlanReply(content);
    });
    connect(m_llm, &LlmClient::chatFailed, this,
            [this](const QString& tag, const QString& error) {
        if (tag != m_tag)
            return;
        onPlanFailed(error);
    });

    m_llm->chat(msgs, m_tag);
}

void Orchestrator::onPlanFailed(const QString& error)
{
    m_planning = false;
    emitEvent(AgentRole::Orchestrator, QStringLiteral("error"),
              QStringLiteral("拆解失败：%1").arg(error));
    emit finished(QStringLiteral("拆解失败：%1").arg(error));
}

void Orchestrator::onPlanReply(const QString& content)
{
    m_planning = false;

    const QJsonObject obj = extractJsonObject(content);
    const QJsonArray arr = obj.value(QStringLiteral("tasks")).toArray();

    if (arr.isEmpty()) {
        // 不猜。拆解失败就如实说，让操作员自己决定要不要重述意图。
        emitEvent(AgentRole::Orchestrator, QStringLiteral("error"),
                  QStringLiteral("拆解结果里没有可用的子任务"),
                  content.left(600));
        emit finished(QStringLiteral("拆解失败：模型没有给出 tasks 数组。\n\n原始回复：\n%1")
                          .arg(content.left(1500)));
        return;
    }

    for (const QJsonValue& v : arr) {
        const QJsonObject t = v.toObject();
        AgentTask task;
        task.id = QStringLiteral("T%1").arg(++m_taskSeq);
        task.role = agentRoleFromString(t.value(QStringLiteral("role")).toString());
        task.objective = t.value(QStringLiteral("objective")).toString().trimmed();
        if (task.objective.isEmpty())
            continue;
        for (const QJsonValue& tv : t.value(QStringLiteral("targets")).toArray())
            task.targets.append(tv.toString());
        for (const QJsonValue& hv : t.value(QStringLiteral("hints")).toArray())
            task.hints.append(hv.toString());
        task.maxSteps = qBound(1, t.value(QStringLiteral("max_steps")).toInt(6), 20);

        // 没给目标就用操作员指定的；两个都没有就让 agent 自己从意图里找。
        if (task.targets.isEmpty())
            task.targets = m_targets;

        m_tasks.append(task);

        emitEvent(AgentRole::Orchestrator, QStringLiteral("task"),
                  QStringLiteral("%1 → %2：%3")
                      .arg(task.id, agentRoleLabel(task.role), task.objective));
    }

    if (m_tasks.isEmpty()) {
        emitEvent(AgentRole::Orchestrator, QStringLiteral("error"),
                  QStringLiteral("拆解出的子任务都缺少 objective，无法派发"));
        emit finished(QStringLiteral("拆解失败：所有子任务都缺少 objective。"));
        return;
    }

    emitEvent(AgentRole::Orchestrator, QStringLiteral("task"),
              QStringLiteral("共拆出 %1 个子任务，开始派发").arg(m_tasks.size()));

    dispatch();
}

// ------------------------------------------------------------------ 派发

void Orchestrator::dispatch()
{
    if (m_stopped)
        return;

    // 并行度取「用户设定」与「授权范围并发上限」的较小值 ——
    // agent 层不该比授权层更激进。
    int limit = m_maxParallel;
    if (m_kernel->hasValidScope())
        limit = qMin(limit, m_kernel->maxConcurrency());
    limit = qMax(1, limit);

    for (AgentTask& t : m_tasks) {
        if (m_stopped)
            break;
        if (m_running >= limit)
            break;
        if (t.status != QLatin1String("pending"))
            continue;

        Agent* a = agentFor(t.role);
        if (a->busy())
            continue;   // 同领域还有任务在跑，等它腾出来

        t.status = QStringLiteral("running");
        ++m_running;
        a->startTask(t);
    }

    // 全部结束 → 汇总
    if (m_running == 0) {
        bool allSettled = true;
        for (const AgentTask& t : m_tasks) {
            if (t.status == QLatin1String("pending") || t.status == QLatin1String("running")) {
                allSettled = false;
                break;
            }
        }
        if (allSettled)
            synthesize();
    }

    emit stateChanged();
}

void Orchestrator::onTaskFinished(const AgentTask& result)
{
    for (AgentTask& t : m_tasks) {
        if (t.id == result.id) {
            t.status = result.status;
            t.conclusion = result.conclusion;
            t.steps = result.steps;
            break;
        }
    }
    if (m_running > 0)
        --m_running;

    emitEvent(AgentRole::Orchestrator, QStringLiteral("observation"),
              QStringLiteral("%1 结束（%2）").arg(result.id, result.status));

    dispatch();
}

// ------------------------------------------------------------------ 汇总

QString Orchestrator::buildReportPrompt() const
{
    QString p = QStringLiteral(
        "你是授权渗透测试系统的「总控」agent。领域 agent 已经跑完，"
        "现在把它们的结论汇总成一份给操作员看的报告。\n\n"
        "汇总要求：\n"
        "1. 按置信度组织，而不是按领域罗列。先写已经**观察到事实**的，"
        "再写**基于事实的推测**，最后写**待验证的假设**。\n"
        "2. 严格区分这三类。把推测写成事实是本系统最不能接受的错误 —— "
        "报告会被当证据用。\n"
        "3. 标注每一条来自哪个子任务。\n"
        "4. 如果某个子任务失败了或被内核大量拒绝，如实写出来，不要粉饰。\n"
        "5. 不要复述原始工具输出。给结论和依据。\n\n"
        "用 markdown 输出，不要用 JSON。\n");

    p += QStringLiteral("===== 原始意图 =====\n%1\n\n").arg(m_objective);

    if (!m_kernel->hasValidScope()) {
        p += QStringLiteral("注意：本次运行没有有效授权范围，"
                            "绝大多数动作应当是被拒绝的。\n\n");
    }

    p += QStringLiteral("===== 各子任务结论 =====\n");
    for (const AgentTask& t : m_tasks) {
        p += QStringLiteral("\n### %1 [%2] %3\n")
                 .arg(t.id, agentRoleToString(t.role), t.objective);
        p += QStringLiteral("状态：%1，执行 %2 步\n").arg(t.status).arg(t.steps);
        if (!t.targets.isEmpty())
            p += QStringLiteral("目标：%1\n").arg(t.targets.join(QStringLiteral(", ")));
        p += QStringLiteral("结论：%1\n")
                 .arg(t.conclusion.isEmpty() ? QStringLiteral("（无）") : t.conclusion);
    }

    return p;
}

void Orchestrator::synthesize()
{
    if (m_synthesizing)
        return;
    m_synthesizing = true;

    m_tag = QStringLiteral("orchestrator#report");

    QVector<ChatMessage> msgs;
    msgs.append({ QStringLiteral("system"), buildReportPrompt() });
    msgs.append({ QStringLiteral("user"),
                  QStringLiteral("请汇总成报告。") });

    emitEvent(AgentRole::Orchestrator, QStringLiteral("thought"),
              QStringLiteral("正在汇总报告…"));

    connect(m_llm, &LlmClient::chatFinished, this,
            [this](const QString& tag, const QString& content) {
        if (tag != m_tag || !m_synthesizing)
            return;
        onSynthesizeReply(content);
    });
    connect(m_llm, &LlmClient::chatFailed, this,
            [this](const QString& tag, const QString& error) {
        if (tag != m_tag || !m_synthesizing)
            return;
        m_synthesizing = false;
        emitEvent(AgentRole::Orchestrator, QStringLiteral("error"),
                  QStringLiteral("汇总失败：%1").arg(error));
        // 汇总失败也要把原始结论交出去 —— 已经跑出来的东西不能因为
        // 一次模型调用失败就丢掉。
        emit finished(QStringLiteral("汇总失败：%1\n\n原始结论：\n%2")
                          .arg(error, buildReportPrompt().section(
                                          QStringLiteral("===== 各子任务结论 ====="), 1)));
    });

    m_llm->chat(msgs, m_tag);
}

void Orchestrator::onSynthesizeReply(const QString& content)
{
    m_synthesizing = false;
    emitEvent(AgentRole::Orchestrator, QStringLiteral("conclusion"),
              QStringLiteral("报告已生成"));
    emit finished(content.trimmed());
}

void Orchestrator::resolveApproval(const QString& pendingId, bool approved,
                                  const QString& operatorId)
{
    // 路由到正在等这个 pendingId 的 agent。
    // 找不到也要有反应：静默吞掉会让 agent 永远卡在等待状态。
    for (Agent* a : std::as_const(m_agents)) {
        if (a->pendingApprovalId() == pendingId) {
            a->resolveApproval(pendingId, approved, operatorId);
            return;
        }
    }
    emitEvent(AgentRole::Orchestrator, QStringLiteral("error"),
              QStringLiteral("收到一个没人等待的批准回执：%1").arg(pendingId.left(8)));
}

} // namespace pts::agent
