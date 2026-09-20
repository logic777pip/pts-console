#pragma once

#include <QDateTime>
#include <QString>
#include <QStringList>
#include <QVector>

namespace pts::agent {

// 领域 agent。
//
// 每个 agent 只负责一个面。跨领域的事由总 agent 拆解后派发 ——
// 一个"什么都懂"的 agent 在提示词层面就注定会滑向模糊，而模糊的
// 提议没法审计，也没法追责。
enum class AgentRole {
    Orchestrator,   // 总 agent：拆解意图、派发、汇总。自己不碰目标
    Recon,          // 资产与情报：域名、证书、公开信息
    Network,        // 端口与服务
    Web,            // Web 应用
    CodeAudit,      // 代码 / 依赖 / 配置 / 密钥
    Cloud,          // 云态势
    Threat,         // 威胁建模推演
};

QString agentRoleToString(AgentRole r);
QString agentRoleLabel(AgentRole r);
AgentRole agentRoleFromString(const QString& s);

// 全部领域 agent（不含总 agent）
QVector<AgentRole> domainRoles();

// ------------------------------------------------------------------ 动作提议
//
// agent 想做的事。注意它只是**提议**：真正能不能执行由内核裁决，
// agent 拿不到任何绕过内核的路径。
struct ActionProposal
{
    AgentRole from = AgentRole::Orchestrator;
    QString taskId;
    QString thought;        // 模型这一步在想什么
    QString tool;           // 工具 id
    QString command;        // 完整命令行，交给 CommandParser
    QString rationale;      // 为什么做这个（要具体到机制，不要套话）
    QString expected;       // 预期观察 / 可证伪点
    // ---- 工作区写入
    //
    // 走这条路时 command 为空。它是**文件的创建**，不是进程的执行 ——
    // 两者必须分开：写文件被限在 workspace/ 沙箱里，而执行需要过工具归类
    // 与内核裁决。混成一条路的话，沙箱就形同虚设了。
    QString writePath;      // 相对 workspace/ 的路径
    QString writeContent;

    bool isWrite() const { return !writePath.isEmpty(); }};

// ------------------------------------------------------------------ 任务

struct AgentTask
{
    QString id;
    AgentRole role = AgentRole::Recon;
    QString objective;
    QStringList targets;
    QStringList hints;
    int maxSteps = 8;

    // 运行时状态
    QString status = QStringLiteral("pending");   // pending/running/done/failed/blocked
    QString conclusion;
    int steps = 0;
};

// ------------------------------------------------------------------ 消息

struct ChatMessage
{
    QString role;      // system / user / assistant
    QString content;
};

// ------------------------------------------------------------------ 事件
//
// 给界面看的活动流。所有 agent 的动作都汇到这一条流里，
// 这样"谁在什么时候提议了什么、内核怎么裁的"是可见的 ——
// 多 agent 无人值守时，不可见就等于不可控。
struct AgentEvent
{
    QDateTime ts;
    AgentRole role = AgentRole::Orchestrator;
    QString taskId;
    QString kind;      // task/thought/proposal/decision/observation/conclusion/error/blocked
    QString text;
    QString detail;
};

} // namespace pts::agent
