#include "agent/Agent.h"

#include "agent/LlmClient.h"
#include "agent/SkillLibrary.h"
#include "core/AppPaths.h"
#include "tools/ProcessRunner.h"
#include "tools/ToolRegistry.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>

namespace pts::agent {

namespace {

// 单条观察结果塞进上下文的上限。
//
// 工具输出动辄几万行，全塞进去会挤掉真正有用的信息，模型注意力也会
// 被噪声稀释。保留头尾是折中：头部通常是版本/概要，尾部通常是总结。
constexpr int kMaxObservation = 6000;

// 从模型回复里抠出第一个 JSON 对象。
//
// 不能只靠 QJsonDocument::fromJson —— 模型经常会加一段解释、
// 或者用 ```json 围栏包起来。这里做括号配对扫描，并且正确跳过
// 字符串里的花括号（比如命令里出现 "{" 的情况并不罕见）。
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
            if (escaped) {
                escaped = false;
            } else if (c == QLatin1Char('\\')) {
                escaped = true;
            } else if (c == QLatin1Char('"')) {
                inString = false;
            }
            continue;
        }

        if (c == QLatin1Char('"')) {
            inString = true;
        } else if (c == QLatin1Char('{')) {
            ++depth;
        } else if (c == QLatin1Char('}')) {
            --depth;
            if (depth == 0) {
                const QString candidate = text.mid(start, i - start + 1);
                QJsonParseError pe{};
                const QJsonDocument doc =
                    QJsonDocument::fromJson(candidate.toUtf8(), &pe);
                if (pe.error == QJsonParseError::NoError && doc.isObject())
                    return doc.object();
                return {};
            }
        }
    }
    return {};
}

} // namespace

Agent::Agent(AgentRole role, Kernel* kernel, ToolRegistry* registry,
             ProcessRunner* runner, LlmClient* llm, const SkillLibrary* skills,
             QObject* parent)
    : QObject(parent)
    , m_role(role)
    , m_kernel(kernel)
    , m_registry(registry)
    , m_runner(runner)
    , m_llm(llm)
    , m_skills(skills)
    , m_parser(registry)
{
    // 回调按 tag 过滤：多个 agent 并发时，别的 agent 的回复不能
    // 落到我这条状态机上 —— 那会让一个 agent 的行为被另一个触发。
    connect(m_llm, &LlmClient::chatFinished, this,
            [this](const QString& tag, const QString& content) {
        if (!m_busy || tag != m_tag)
            return;
        onLlmReply(content);
    });
    connect(m_llm, &LlmClient::chatFailed, this,
            [this](const QString& tag, const QString& error) {
        if (!m_busy || tag != m_tag)
            return;
        onLlmError(error);
    });

    connect(m_runner, &ProcessRunner::output, this, &Agent::onRunnerOutput);
    connect(m_runner, &ProcessRunner::done, this, &Agent::onRunnerDone);

    // 执行前校验失败（目标解析后越界等）。这条路径下不会触发 done，
    // 所以要在这里把状态机推下去。
    connect(m_runner, &ProcessRunner::blocked, this,
            [this](const QString& rule, const QString& reason) {
        if (!m_executing)
            return;
        m_executing = false;
        emitEvent(QStringLiteral("blocked"),
                  QStringLiteral("执行前校验拦下：%1").arg(reason), rule);
        observe(QStringLiteral("命令被内核在执行前拦下：%1（规则 %2）。"
                               "换一个目标或放弃这个方向。").arg(reason, rule));
        think();
    });
}

void Agent::emitEvent(const QString& kind, const QString& text, const QString& detail)
{
    AgentEvent e;
    e.ts = QDateTime::currentDateTime();
    e.role = m_role;
    e.taskId = m_task.id;
    e.kind = kind;
    e.text = text;
    e.detail = detail;
    emit event(e);
}

// ------------------------------------------------------------------ 任务生命周期

void Agent::startTask(const AgentTask& task)
{
    if (m_busy)
        return;

    m_task = task;
    m_task.status = QStringLiteral("running");
    m_task.steps = 0;
    m_task.conclusion.clear();

    m_busy = true;
    m_aborted = false;
    m_executing = false;
    m_pendingId.clear();
    m_pendingCommand.clear();
    m_output.clear();

    m_history.clear();
    m_history.append({ QStringLiteral("system"), buildSystemPrompt() });
    m_history.append({ QStringLiteral("user"), buildTaskPrompt() });

    emitEvent(QStringLiteral("task"),
              QStringLiteral("接受任务：%1").arg(m_task.objective));
    think();
}

void Agent::abort()
{
    if (!m_busy)
        return;
    m_aborted = true;
    if (m_runner->isRunning())
        m_runner->kill();
    if (!m_executing)
        finish(QStringLiteral("blocked"), QStringLiteral("操作员中止"));
}

void Agent::think()
{
    if (!m_busy)
        return;

    if (m_aborted) {
        finish(QStringLiteral("blocked"), QStringLiteral("操作员中止"));
        return;
    }

    if (m_task.steps >= m_task.maxSteps) {
        finish(QStringLiteral("done"),
               QStringLiteral("达到步数上限（%1），停止。已收集到的观察见活动流。")
                   .arg(m_task.maxSteps));
        return;
    }

    ++m_task.steps;
    m_tag = QStringLiteral("%1#%2").arg(agentRoleToString(m_role)).arg(m_task.steps);
    emitEvent(QStringLiteral("thought"),
              QStringLiteral("第 %1/%2 步：推理中…").arg(m_task.steps).arg(m_task.maxSteps));
    m_llm->chat(m_history, m_tag);
}

void Agent::finish(const QString& status, const QString& conclusion)
{
    if (!m_busy)
        return;

    m_busy = false;
    m_executing = false;
    m_pendingId.clear();
    m_pendingCommand.clear();

    m_task.status = status;
    m_task.conclusion = conclusion;

    emitEvent(QStringLiteral("conclusion"),
              conclusion.isEmpty() ? status : conclusion);
    emit taskFinished(m_task);
}

// ------------------------------------------------------------------ 推理

void Agent::onLlmReply(const QString& content)
{
    m_history.append({ QStringLiteral("assistant"), content });

    const QJsonObject obj = extractJsonObject(content);
    if (obj.isEmpty()) {
        // 模型没按格式回。把格式要求再喂一遍，而不是去猜它想干什么 ——
        // 猜错的代价是执行一条没人意图中的命令。
        observe(QStringLiteral(
            "你上一条回复里没有可解析的 JSON 对象。请只输出**一个** JSON 对象，"
            "不要包裹解释文字、不要用 markdown 围栏。格式：\n"
            "{\"thought\":\"...\",\"action\":{\"command\":\"...\","
            "\"rationale\":\"...\",\"expected\":\"...\"}}\n"
            "或者结束任务：\n"
            "{\"thought\":\"...\",\"finish\":{\"conclusion\":\"...\"}}"));
        think();
        return;
    }

    if (obj.contains(QStringLiteral("finish"))) {
        const QJsonObject f = obj.value(QStringLiteral("finish")).toObject();
        QString c = f.value(QStringLiteral("conclusion")).toString().trimmed();
        if (c.isEmpty())
            c = QStringLiteral("模型给出了空结论");
        finish(QStringLiteral("done"), c);
        return;
    }

    // 工作区写入。与进程执行分开处理 —— 理由见 ActionProposal 里的注释。
    const QJsonObject w = obj.value(QStringLiteral("write")).toObject();
    if (!w.isEmpty()) {
        ActionProposal p;
        p.from = m_role;
        p.taskId = m_task.id;
        p.thought = obj.value(QStringLiteral("thought")).toString();
        p.writePath = w.value(QStringLiteral("path")).toString().trimmed();
        p.writeContent = w.value(QStringLiteral("content")).toString();
        p.rationale = w.value(QStringLiteral("purpose")).toString();
        if (p.rationale.isEmpty())
            p.rationale = w.value(QStringLiteral("rationale")).toString();

        if (p.writePath.isEmpty()) {
            observe(QStringLiteral("write 里没有 path。路径要写成相对 workspace/ 的相对路径，"
                                   "例如 scripts/parse_findings.py。"));
            think();
            return;
        }
        writeToWorkspace(p);
        return;
    }

    const QJsonObject a = obj.value(QStringLiteral("action")).toObject();
    const QString cmd = a.value(QStringLiteral("command")).toString().trimmed();
    if (cmd.isEmpty()) {
        observe(QStringLiteral("JSON 里既没有 action.command 也没有 write。三种选择：\n"
                               "  执行命令：{\"action\":{\"command\":\"...\"}}\n"
                               "  写文件：  {\"write\":{\"path\":\"...\",\"content\":\"...\"}}\n"
                               "  结束任务：{\"finish\":{\"conclusion\":\"...\"}}"));
        think();
        return;
    }

    ActionProposal p;
    p.from = m_role;
    p.taskId = m_task.id;
    p.thought = obj.value(QStringLiteral("thought")).toString();
    if (p.thought.isEmpty())
        p.thought = a.value(QStringLiteral("thought")).toString();
    p.command = cmd;
    p.rationale = a.value(QStringLiteral("rationale")).toString();
    p.expected = a.value(QStringLiteral("expected")).toString();
    submitProposal(p);
}

void Agent::onLlmError(const QString& error)
{
    emitEvent(QStringLiteral("error"), QStringLiteral("模型调用失败：%1").arg(error));
    finish(QStringLiteral("failed"), QStringLiteral("模型调用失败：%1").arg(error));
}

// ------------------------------------------------------------------ 提议 → 内核

void Agent::submitProposal(const ActionProposal& p)
{
    emitEvent(QStringLiteral("proposal"),
              QStringLiteral("提议：%1").arg(p.command),
              p.rationale.isEmpty() ? QString() : QStringLiteral("理由：%1").arg(p.rationale));

    // 解析
    const ParsedCommand pc = m_parser.parse(p.command);
    if (!pc.ok) {
        observe(QStringLiteral("这条命令没能被解析：%1\n换个写法，或换用工具目录里"
                               "列出的工具。").arg(pc.error));
        think();
        return;
    }

    ActionRequest req;
    req.action = pc.action;
    req.tool = pc.toolId;
    req.args = pc.args;
    req.targets = pc.targets;
    if (pc.targets.size() == 1)
        req.target = pc.targets.first();

    // 内核裁决。这是唯一的入口，没有旁路。
    Decision d = m_kernel->request(req);

    if (d.kind == Decision::Deny) {
        emitEvent(QStringLiteral("decision"),
                  QStringLiteral("内核拒绝：%1").arg(d.reason), d.rule);
        observe(QStringLiteral("内核拒绝了这条命令：%1（规则 %2）。\n"
                               "不要重复提交同样的命令，换一个方向或结束任务。")
                    .arg(d.reason, d.rule));
        think();
        return;
    }

    if (d.kind == Decision::NeedsApproval) {
        m_pendingId = d.pendingId;
        m_pendingCommand = p.command;
        m_pendingProposal = p;
        emitEvent(QStringLiteral("decision"),
                  QStringLiteral("需人工确认：%1").arg(d.reason), d.rule);
        emit approvalNeeded(d.pendingId, p.command, p.rationale, p.expected);
        return;   // 状态机停在这里，等 resolveApproval()
    }

    emitEvent(QStringLiteral("decision"),
              QStringLiteral("内核放行，令牌 %1").arg(d.token.id.left(8)), d.rule);
    launch(d.token, pc);
}

void Agent::resolveApproval(const QString& pendingId, bool approved,
                           const QString& operatorId)
{
    if (!m_busy || pendingId.isEmpty() || pendingId != m_pendingId)
        return;

    m_pendingId.clear();
    const QString cmd = m_pendingCommand;
    const ActionProposal proposal = m_pendingProposal;
    m_pendingCommand.clear();
    m_pendingProposal = ActionProposal{};

    if (!approved) {
        emitEvent(QStringLiteral("decision"), QStringLiteral("操作员拒绝了该动作"));
        observe(QStringLiteral("操作员拒绝了这条命令，没有执行：%1\n"
                               "不要换个写法再试同一个动作。").arg(cmd));
        think();
        return;
    }

    // 批准时刻会重新走一遍全部校验（scope 可能已变、可能已过时间窗）
    const Decision d = m_kernel->approve(pendingId, operatorId);
    if (d.kind != Decision::Allow) {
        emitEvent(QStringLiteral("decision"),
                  QStringLiteral("批准后校验未通过：%1").arg(d.reason), d.rule);
        observe(QStringLiteral("批准后复核未通过：%1").arg(d.reason));
        think();
        return;
    }

    emitEvent(QStringLiteral("decision"),
              QStringLiteral("操作员 %1 批准，令牌 %2")
                  .arg(operatorId, d.token.id.left(8)));

    // 按存档的提议决定走哪个分支。用字符串前缀去猜是错的做法 ——
    // 猜错的后果是拿一条文件路径去当命令行执行。
    if (proposal.isWrite()) {
        performWrite(d.token, proposal);
        return;
    }
    launch(d.token, m_parser.parse(cmd));
}

// ------------------------------------------------------------------ 工作区写入

void Agent::writeToWorkspace(const ActionProposal& p)
{
    emitEvent(QStringLiteral("proposal"),
              QStringLiteral("写入工作区：%1（%2 字节）")
                  .arg(p.writePath).arg(p.writeContent.size()),
              p.rationale.isEmpty() ? QString() : QStringLiteral("用途：%1").arg(p.rationale));

    ActionRequest req;
    req.action = ActionClass::WorkspaceWrite;
    req.tool = QStringLiteral("workspace_write");
    // 这里不需要过 scope 的 targetAllowed() —— 工作区路径不是委托资产。
    // 见 Scope.cpp 里 actionNeedsScopeGrant() 的说明。
    req.target = p.writePath;
    req.targets = QStringList{ p.writePath };

    const Decision d = m_kernel->request(req);
    if (d.kind == Decision::Deny) {
        emitEvent(QStringLiteral("decision"),
                  QStringLiteral("内核拒绝了这次写入：%1").arg(d.reason), d.rule);
        observe(QStringLiteral("内核拒绝了这次写入：%1。\n"
                               "改一个路径或换个做法，不要原样重试。").arg(d.reason));
        think();
        return;
    }
    if (d.kind == Decision::NeedsApproval) {
        // 目前只读档不会走到这里，但留着：万一将来把工作区写入调成敏感档，
        // 这条路径应当自动生效，而不是静默变成一个绕过点。
        m_pendingId = d.pendingId;
        m_pendingProposal = p;
        m_pendingCommand.clear();
        emitEvent(QStringLiteral("decision"),
                  QStringLiteral("写入需人工确认：%1").arg(d.reason), d.rule);
        emit approvalNeeded(d.pendingId,
                            QStringLiteral("写文件 %1").arg(p.writePath),
                            p.rationale, QString());
        return;
    }

    performWrite(d.token, p);
}

void Agent::performWrite(const AuthorizationToken& token, const ActionProposal& p)
{
    // 真正的把关点。档位拦不住路径 —— 只有这个函数能拦。
    const QString abs = AppPaths::resolveInWorkspace(p.writePath);
    if (abs.isEmpty()) {
        emitEvent(QStringLiteral("blocked"),
                  QStringLiteral("路径越界，已拒绝：%1").arg(p.writePath));
        observe(QStringLiteral("路径 %1 不合法或越出了工作区，已拒绝。\n"
                               "只能写相对 workspace/ 的路径，不能用绝对路径、不能带 ..")
                    .arg(p.writePath));
        m_kernel->complete(token.id, false, QStringLiteral("路径越界"));
        think();
        return;
    }

    QFile f(abs);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        observe(QStringLiteral("写入失败：%1").arg(f.errorString()));
        m_kernel->complete(token.id, false, f.errorString());
        think();
        return;
    }
    const QByteArray bytes = p.writeContent.toUtf8();
    const qint64 written = f.write(bytes);
    f.close();

    m_kernel->complete(token.id, written == bytes.size(),
                       QStringLiteral("写入 %1").arg(p.writePath));

    emitEvent(QStringLiteral("observation"),
              QStringLiteral("已写入 %1").arg(p.writePath));
    observe(QStringLiteral("已写入工作区：%1（%2 字节）。\n\n"
                           "注意：它**不会自动执行**。要跑它需要先把它登记成工具"
                           "并归类 —— 在那之前它只是一个文件。\n"
                           "如果这是本次任务的产出，可以用 finish 结束了。")
                .arg(p.writePath).arg(written));
    think();
}

// ------------------------------------------------------------------ 执行

void Agent::launch(const AuthorizationToken& token, const ParsedCommand& pc)
{
    if (!pc.ok) {
        // 理论上到不了这里（提议阶段已经解析过一次）。真到了说明
        // 两次解析结果不一致，这是必须暴露出来的异常，不能静默继续。
        finish(QStringLiteral("failed"),
               QStringLiteral("内部错误：执行阶段重新解析失败（%1）").arg(pc.error));
        return;
    }

    m_executing = true;
    m_output.clear();
    m_lastCommand = m_runner->currentCommand();
    emitEvent(QStringLiteral("observation"), QStringLiteral("执行：%1").arg(pc.toolId));

    m_runner->start(token, pc.toolPath, pc.args, pc.targets);
}

void Agent::onRunnerOutput(const QString& text, bool isStderr)
{
    if (!m_executing)
        return;
    Q_UNUSED(isStderr);
    m_output += text;
}

void Agent::onRunnerDone(int exitCode, const QString& error)
{
    if (!m_executing)
        return;   // blocked 已经处理过了
    m_executing = false;

    QString summary = QStringLiteral("退出码 %1").arg(exitCode);
    if (!error.isEmpty())
        summary += QStringLiteral("，%1").arg(error);

    QString body = m_output.trimmed();
    if (body.isEmpty())
        body = QStringLiteral("（没有输出）");

    emitEvent(QStringLiteral("observation"),
              QStringLiteral("执行结束（%1），输出 %2 字符")
                  .arg(summary).arg(body.size()));

    observe(QStringLiteral("命令执行结束（%1）。输出：\n%2").arg(summary, body));
    think();
}

void Agent::observe(const QString& text)
{
    QString clipped = text;
    if (clipped.size() > kMaxObservation) {
        const int dropped = clipped.size() - kMaxObservation;
        clipped = clipped.left(kMaxObservation / 2)
                + QStringLiteral("\n…（中间省略 %1 字符）…\n").arg(dropped)
                + clipped.right(kMaxObservation / 2);
    }
    m_history.append({ QStringLiteral("user"),
                       QStringLiteral("%1\n\n继续。若已完成目标，用 finish 结束。")
                           .arg(clipped) });
}

// ------------------------------------------------------------------ 提示词

QString Agent::toolCatalog() const
{
    QString out;
    const QVector<ToolDescriptor> tools = m_registry->all();
    for (const ToolDescriptor& d : tools) {
        out += QStringLiteral("- %1").arg(d.id);
        if (!d.displayName.isEmpty() && d.displayName != d.id)
            out += QStringLiteral("（%1）").arg(d.displayName);
        out += d.declared()
                   ? QStringLiteral("  动作类别：%1").arg(actionToString(d.action))
                   : QStringLiteral("  动作类别：未声明（不可执行）");
        if (!d.description.isEmpty())
            out += QStringLiteral("  说明：%1").arg(d.description);
        if (!d.examples.isEmpty())
            out += QStringLiteral("  示例：%1").arg(d.examples.first());
        out += QLatin1Char('\n');
    }
    if (out.isEmpty())
        out = QStringLiteral("（tools/ 目录里没有发现任何工具）\n");
    return out;
}

QString Agent::buildSystemPrompt() const
{
    const Scope& s = m_kernel->scope();

    QString p;

    p += QStringLiteral(
        "你是一个授权渗透测试系统里的「%1」agent，只负责这一个领域。\n"
        "你的输出会被一个授权内核裁决后执行 —— 这个内核是硬约束，"
        "不是建议。你没有任何办法绕过它。\n\n").arg(agentRoleLabel(m_role));

    // 技能
    const QString skills = m_skills ? m_skills->forRole(m_role) : QString();
    if (!skills.isEmpty())
        p += QStringLiteral("===== 你必须遵守的技能与规范 =====\n%1\n\n").arg(skills);

    // 授权范围
    if (m_kernel->hasValidScope()) {
        p += QStringLiteral("===== 当前授权范围 =====\n");
        p += QStringLiteral("委托编号：%1\n").arg(s.engagementId);
        if (!s.org.isEmpty())
            p += QStringLiteral("授权方：%1\n").arg(s.org);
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
        if (!s.permitted.isEmpty()) {
            QStringList acts;
            for (ActionClass a : s.permitted)
                acts.append(actionToString(a));
            acts.sort();
            p += QStringLiteral("已授权动作类别：%1\n").arg(acts.join(QStringLiteral(", ")));
        }
        p += QStringLiteral("时间窗：%1 至 %2\n")
                 .arg(s.notBefore.toString(Qt::ISODate), s.notAfter.toString(Qt::ISODate));
    } else {
        p += QStringLiteral(
            "===== 当前没有有效授权范围 =====\n"
            "系统处于只读模式。除本地只读动作外的任何提议都会被内核拒绝。\n\n");
    }

    // 工具目录
    p += QStringLiteral("\n===== 可用工具 =====\n%1\n").arg(toolCatalog());

    // 自主度提示：让模型知道自己会不会被拦，省得它反复提交注定被拒的东西
    if (s.loaded) {
        p += QStringLiteral("===== 执行策略 =====\n");
        if (s.autonomy.activeRequiresApproval)
            p += QStringLiteral("主动动作也需要人工确认，你提议后可能需要等待。\n");
        if (s.autonomy.maxAutonomousActions > 0) {
            const int used = m_kernel->autonomousActions();
            const int budget = s.autonomy.maxAutonomousActions;
            p += QStringLiteral("本委托自动放行预算：已用 %1 / %2。"
                                "预算耗尽后所有动作都需人工确认。\n").arg(used).arg(budget);
        }
    }

    p += QStringLiteral(
        "\n===== 输出格式（必须严格遵守）=====\n"
        "每次回复**只输出一个 JSON 对象**，不要有任何其他文字，不要 markdown 围栏。\n\n"
        "要执行一个动作：\n"
        "{\"thought\":\"这一步在想什么\","
        "\"action\":{\"command\":\"完整命令行\","
        "\"rationale\":\"为什么做这个，要具体到机制\","
        "\"expected\":\"预期观察到什么；什么结果会推翻这个判断\"}}\n\n"
        "要在工作区里创建一个文件（写分析脚本、汇总结果等）：\n"
        "{\"thought\":\"...\","
        "\"write\":{\"path\":\"相对 workspace/ 的路径\","
        "\"content\":\"文件内容\","
        "\"purpose\":\"这个文件解决什么\"}}\n"
        "path 只能是相对路径，不能用绝对路径、不能带 ..（会被内核拒）。\n"
        "你写的文件**不会自动执行** —— 要跑它得由人先把它登记成工具。\n\n"
        "要结束任务：\n"
        "{\"thought\":\"...\",\"finish\":{\"conclusion\":\"结论\"}}\n\n"
        "硬性要求：\n"
        "1. 每条提议必须能说出「预期观察」—— 写不出来的说明你自己也没想清楚，不要提。\n"
        "2. 不要生成可直接运行的利用代码或载荷。验证方案描述到「做什么、观察什么」为止。\n"
        "3. 只针对授权范围内的目标。范围外的目标连提都不要提。\n"
        "4. 命令被内核拒绝后，不要换个写法重试同一个动作。\n"
        "5. 结论要区分「观察到的事实」与「推测」。没验证的推测必须标明是推测。\n");

    return p;
}

QString Agent::buildTaskPrompt() const
{
    QString p = QStringLiteral("你的任务：%1\n").arg(m_task.objective);

    if (!m_task.targets.isEmpty())
        p += QStringLiteral("目标：%1\n").arg(m_task.targets.join(QStringLiteral(", ")));

    if (!m_task.hints.isEmpty()) {
        p += QStringLiteral("\n总控给的线索：\n");
        for (const QString& h : m_task.hints)
            p += QStringLiteral("- %1\n").arg(h);
    }

    p += QStringLiteral("\n你最多可以执行 %1 步。开始吧。").arg(m_task.maxSteps);
    return p;
}

} // namespace pts::agent
