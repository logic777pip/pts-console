#pragma once

#include "mcp/McpConfig.h"

#include <QDialog>
#include <QList>

class QCheckBox;
class QDoubleSpinBox;
class QLabel;
class QLineEdit;
class QSpinBox;
class QTableWidget;
class QTabWidget;

namespace pts {

class Kernel;
class LlmClient;
class McpClient;
class RagClient;

// 设置：RAG 知识库连接 + MCP 服务端。
//
// MCP 这块的关键约束：服务端的工具在指派动作类别之前一律不可执行。
// 界面上把"未指派"显示成明确的状态，而不是让用户以为连上就能用。
class SettingsDialog : public QDialog
{
    Q_OBJECT

public:
    SettingsDialog(RagClient* rag, McpClient* mcp, LlmClient* llm, Kernel* kernel,
                   QWidget* parent = nullptr);

    bool changed() const { return m_changed; }

signals:
    // MCP 配置有变动，调用方需要重新发现工具
    void mcpConfigChanged();

private:
    QWidget* buildRagTab();
    QWidget* buildMcpTab();
    QWidget* buildLlmTab();

    void loadLlm();
    bool applyLlm();
    void refreshLlmHint();

    void loadRag();
    void applyRag();
    void testRag();

    void reloadServerTable();
    void onAddServer();
    void onRemoveServer();
    void onTestServer();
    void onDiscoverTools();
    void commitTableToServers();
    void refreshMcpHint();

    RagClient* m_rag = nullptr;
    McpClient* m_mcp = nullptr;
    LlmClient* m_llm = nullptr;
    Kernel* m_kernel = nullptr;
    bool m_changed = false;

    QTabWidget* m_tabs = nullptr;

    // RAG
    QLineEdit* m_ragUrl = nullptr;
    QLineEdit* m_ragToken = nullptr;
    QLabel* m_ragStatus = nullptr;

    // MCP
    QTableWidget* m_serverTable = nullptr;
    QLabel* m_mcpHint = nullptr;
    QLabel* m_mcpStatus = nullptr;

    // 模型（OpenAI 兼容）
    QLineEdit* m_llmUrl = nullptr;
    QLineEdit* m_llmModel = nullptr;
    QLineEdit* m_llmKey = nullptr;
    QDoubleSpinBox* m_llmTemp = nullptr;
    QSpinBox* m_llmMaxTokens = nullptr;
    QLabel* m_llmHint = nullptr;

    QList<McpServerConfig> m_servers;
};

} // namespace pts
