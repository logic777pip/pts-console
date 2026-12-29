#pragma once

#include "agent/AgentTypes.h"
#include "bridge/OakridgeClient.h"

#include <QString>
#include <QVector>
#include <QWidget>

class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;
class QTableWidget;
class QTextBrowser;

namespace pts {

class Kernel;
class ToolRegistry;
class LlmClient;

namespace agent {
class Orchestrator;
class SkillLibrary;
}

// 多 agent 协同面板。
//
// 一条硬性设计：**这个面板不执行任何东西**。它只做三件事 ——
// 下发意图、展示活动流、把内核要求的人工确认弹给操作员。
// 执行出口在内核里，面板碰不到。
//
// 之所以把活动流做成主视图而不是聊天记录：多 agent 无人值守时，
// "谁在什么时候提议了什么、内核怎么裁的"必须一直可见。
// 不可见就等于不可控。
class AgentPanel : public QWidget
{
    Q_OBJECT

public:
    AgentPanel(Kernel* kernel, ToolRegistry* registry, LlmClient* llm,
               agent::SkillLibrary* skills, QWidget* parent = nullptr);

    // 模型配置或授权范围变化后调用：重新同步端点白名单与状态显示
    void refreshStatus();

    bool running() const;

    // oakridge 本地桥接：绑定客户端（由 MainWindow 创建并传入）；入队 oakridge 下发的授权任务。
    void setOakridgeClient(bridge::OakridgeClient* client) { m_oakridge = client; }
    void enqueueOakridgeTasks(const QVector<bridge::OakridgeTask>& tasks);

private:
    struct OakridgeRun
    {
        QString taskId;
        QString objective;
        QStringList targets;
    };

    void buildUi();
    void onRun();
    void onStop();
    void launchOrchestrator(const QString& objective, const QStringList& targets);
    void startNextOakridgeTask();
    void onEvent(const agent::AgentEvent& e);
    void onApprovalNeeded(const QString& pendingId, const QString& roleLabel,
                          const QString& command, const QString& rationale,
                          const QString& expected);
    void onFinished(const QString& report);
    void onStateChanged();
    void pumpAskQueue();
    void refreshTaskTable();
    void appendActivity(const agent::AgentEvent& e);

    Kernel* m_kernel = nullptr;
    ToolRegistry* m_registry = nullptr;
    LlmClient* m_llm = nullptr;
    agent::SkillLibrary* m_skills = nullptr;
    agent::Orchestrator* m_orch = nullptr;

    QLineEdit* m_objective = nullptr;
    QLineEdit* m_targets = nullptr;
    QSpinBox* m_parallel = nullptr;
    QPushButton* m_runButton = nullptr;
    QPushButton* m_stopButton = nullptr;
    QTableWidget* m_taskTable = nullptr;
    QPlainTextEdit* m_activity = nullptr;
    QTextBrowser* m_report = nullptr;
    QLabel* m_status = nullptr;

    // 待人工确认的队列。多个 agent 同时等确认是常态，
    // 直接弹模态会把它们叠在一起，操作员根本看不清哪条是哪条。
    struct Ask
    {
        QString pendingId;
        QString roleLabel;
        QString command;
        QString rationale;
        QString expected;
    };
    QVector<Ask> m_askQueue;
    bool m_asking = false;

    QString m_lastReport;

    bridge::OakridgeClient* m_oakridge = nullptr;
    QVector<OakridgeRun> m_oakQueue;
    QString m_currentOakTaskId;
};

} // namespace pts
