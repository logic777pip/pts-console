#pragma once

#include "agent/AgentTypes.h"

#include <QHash>
#include <QObject>
#include <QString>
#include <QVector>

namespace pts {

class Kernel;
class ToolRegistry;
class LlmClient;

namespace agent {

class Agent;
class SkillLibrary;

// 总控 agent。
//
// 职责：把一句自然语言的意图拆成若干**领域单一**的子任务，派发给对应
// 领域 agent，收集结论后汇总成一份报告。它自己**不碰目标** ——
// 没有任何执行出口，只做拆解与汇总。
//
// 为什么分开：一个"什么都懂"的 agent 在提示词层面就注定会滑向模糊，
// 而模糊的提议没法审计，也没法回答"这一步到底是谁决定的"。
class Orchestrator : public QObject
{
    Q_OBJECT

public:
    Orchestrator(Kernel* kernel, ToolRegistry* registry, LlmClient* llm,
                 const SkillLibrary* skills, QObject* parent = nullptr);
    ~Orchestrator() override;

    // 同时最多跑几个领域 agent。上限同时受 scope 的 max_concurrency 约束 ——
    // 取两者较小值，避免 agent 层比授权层更激进。
    void setMaxParallel(int n) { m_maxParallel = qBound(1, n, 6); }
    int maxParallel() const { return m_maxParallel; }

    bool running() const { return m_planning || m_synthesizing || m_running > 0; }

    void run(const QString& objective, const QStringList& targets);
    void stop();

    int tasksTotal() const { return m_tasks.size(); }
    int tasksDone() const;

    // 当前任务列表（含运行状态）。界面拿它渲染进度表 ——
    // 让界面从事件文本里反推状态是不可靠的，事件流只是流水，
    // 不是状态源。
    QVector<AgentTask> tasks() const { return m_tasks; }

public slots:
    // 人工确认结果。总控只负责路由到正确的 agent。
    void resolveApproval(const QString& pendingId, bool approved, const QString& operatorId);

signals:
    void event(const AgentEvent& e);
    void approvalNeeded(const QString& pendingId, const QString& roleLabel,
                        const QString& command, const QString& rationale,
                        const QString& expected);
    void stateChanged();
    void finished(const QString& report);

private:
    void plan();
    void onPlanReply(const QString& content);
    void onPlanFailed(const QString& error);
    void dispatch();
    void onTaskFinished(const AgentTask& task);
    void synthesize();
    void onSynthesizeReply(const QString& content);
    void emitEvent(AgentRole role, const QString& kind, const QString& text,
                   const QString& detail = QString());

    Agent* agentFor(AgentRole role);
    QString buildPlanPrompt() const;
    QString buildReportPrompt() const;

    Kernel* m_kernel = nullptr;
    ToolRegistry* m_registry = nullptr;
    LlmClient* m_llm = nullptr;
    const SkillLibrary* m_skills = nullptr;

    QHash<int, Agent*> m_agents;     // role -> agent（按需创建）
    QVector<AgentTask> m_tasks;
    QVector<AgentTask> m_finished;

    QString m_objective;
    QStringList m_targets;
    QString m_tag;
    bool m_planning = false;
    bool m_synthesizing = false;
    int m_running = 0;
    int m_maxParallel = 2;
    int m_taskSeq = 0;
    bool m_stopped = false;
};

} // namespace agent
} // namespace pts
