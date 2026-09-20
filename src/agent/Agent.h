#pragma once

#include "agent/AgentTypes.h"
#include "core/Kernel.h"
#include "tools/CommandParser.h"

#include <QObject>
#include <QString>
#include <QVector>

namespace pts {

class Kernel;
class ToolRegistry;
class ProcessRunner;
class LlmClient;

namespace agent {

class SkillLibrary;

// 单个领域 agent。
//
// 循环：推理 → 提议 → 内核裁决 →（敏感则等人工）→ 执行 → 观察 → 再推理
//
// 它**绕不过内核**：唯一的执行出口是 ProcessRunner::start，而那个函数
// 只接受内核签发的 AuthorizationToken。agent 也不持有 scope、签名密钥
// 或自主度配置的写权限 —— 它能做的只有"提议"。
class Agent : public QObject
{
    Q_OBJECT

public:
    Agent(AgentRole role, Kernel* kernel, ToolRegistry* registry,
          ProcessRunner* runner, LlmClient* llm, const SkillLibrary* skills,
          QObject* parent = nullptr);

    AgentRole role() const { return m_role; }
    bool busy() const { return m_busy; }
    QString currentTaskId() const { return m_task.id; }

    // 正在等人工确认的待批准 id（空 = 没在等）
    QString pendingApprovalId() const { return m_pendingId; }

    void startTask(const AgentTask& task);
    void abort();

    // 界面完成人工确认后回调。
    // pendingId 不匹配就忽略 —— 多个 agent 同时等待确认是常态，不能张冠李戴。
    void resolveApproval(const QString& pendingId, bool approved, const QString& operatorId);

signals:
    void event(const AgentEvent& e);
    void taskFinished(const AgentTask& task);
    void approvalNeeded(const QString& pendingId, const QString& command,
                        const QString& rationale, const QString& expected);

private:
    void think();
    void onLlmReply(const QString& content);
    void onLlmError(const QString& error);
    void submitProposal(const ActionProposal& p);

    // 在工作区里创建一个文件。
    //
    // 它不是执行：文件写完之后不会被自动跑起来。要运行它，得先把它
    // 登记成工具并归类 —— 那时它才进得了内核的裁决范围。
    void writeToWorkspace(const ActionProposal& p);

    // 拿到令牌之后真正落盘。与 writeToWorkspace 拆开，是因为写入也可能
    // 走到"需人工确认"分支 —— 那次批准回来时要能接着往下走，
    // 而不是把 `write:xxx` 当成命令行再解析一遍。
    void performWrite(const AuthorizationToken& token, const ActionProposal& p);
    void launch(const AuthorizationToken& token, const ParsedCommand& pc);
    void onRunnerOutput(const QString& text, bool isStderr);
    void onRunnerDone(int exitCode, const QString& error);
    void observe(const QString& text);
    void finish(const QString& status, const QString& conclusion);

    QString buildSystemPrompt() const;
    QString buildTaskPrompt() const;
    QString toolCatalog() const;
    void emitEvent(const QString& kind, const QString& text,
                   const QString& detail = QString());

    AgentRole m_role;
    Kernel* m_kernel = nullptr;
    ToolRegistry* m_registry = nullptr;
    ProcessRunner* m_runner = nullptr;
    LlmClient* m_llm = nullptr;
    const SkillLibrary* m_skills = nullptr;
    CommandParser m_parser;
    AgentTask m_task;
    QVector<ChatMessage> m_history;
    QString m_tag;              // 本次 LLM 请求的标识，用于过滤回调
    bool m_busy = false;
    bool m_aborted = false;
    bool m_executing = false;   // 正等进程结束；挡住 blocked/done 双回调

    QString m_pendingId;
    QString m_pendingCommand;

    // 等人工确认的那条提议原文。批准后按它决定走哪个分支 ——
    // 只看 m_pendingCommand 的字符串前缀去猜分支是不可靠的。
    ActionProposal m_pendingProposal;

    QString m_output;
    QString m_lastCommand;
};

} // namespace agent
} // namespace pts
