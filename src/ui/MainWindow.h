#pragma once

#include "core/Kernel.h"
#include "tools/ToolRegistry.h"

#include <QByteArray>
#include <QMainWindow>
#include <QSet>

class QLabel;
class QPushButton;
class QTabWidget;
class QTableWidget;
class QTimer;

namespace pts {

namespace bridge { class OakridgeClient; }

class MapView;
class OsintPanel;
class ToolPanel;
class ConsolePanel;
class AuditPanel;
class ThreatPanel;
class AgentPanel;
class ProcessRunner;
class RagClient;
class McpClient;
class LlmClient;

namespace agent { class SkillLibrary; }

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget* parent = nullptr);

private:
    void buildUi();
    void buildToolbar();

    void loadKeyFile();
    bool promptAndLoadScope();
    void doKillSwitch();
    void doReleaseLock();

    void refreshState();
    void refreshPending();
    void refreshAudit();

    // 新出现的待批准请求 → 弹出模态二次确认
    void raiseApprovalDialog(const PendingApproval& pending);

    void openSettings();
    void discoverMcpTools();
    void syncFromOakridge();

    Kernel m_kernel;
    QByteArray m_key;
    QString m_keyPath;

    MapView* m_map = nullptr;
    OsintPanel* m_osint = nullptr;
    ToolPanel* m_tools = nullptr;
    ConsolePanel* m_console = nullptr;
    AuditPanel* m_audit = nullptr;
    ThreatPanel* m_threat = nullptr;
    AgentPanel* m_agents = nullptr;
    QTabWidget* m_tabs = nullptr;
    QTableWidget* m_pendingTable = nullptr;
    QTableWidget* m_auditTable = nullptr;
    QLabel* m_scopeLabel = nullptr;
    QLabel* m_modeLabel = nullptr;
    QPushButton* m_killButton = nullptr;
    QPushButton* m_releaseButton = nullptr;
    QTimer* m_timer = nullptr;

    ToolRegistry m_registry;
    ProcessRunner* m_runner = nullptr;
    RagClient* m_rag = nullptr;
    McpClient* m_mcp = nullptr;
    LlmClient* m_llm = nullptr;
    bridge::OakridgeClient* m_oakridge = nullptr;
    agent::SkillLibrary* m_skills = nullptr;

    QSet<QString> m_seenPending;
};

} // namespace pts
