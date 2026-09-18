#pragma once

#include "mcp/McpConfig.h"

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QObject>
#include <QString>

#include <functional>

class QNetworkAccessManager;

namespace pts {

// MCP 客户端（Streamable HTTP transport）。
//
// 这里只负责协议交互。**工具调用要不要放行由授权内核决定** ——
// MCP 工具背后是什么语义我们不知道，所以它默认拿不到动作类别，
// 也就一律不可执行，直到操作员在设置里显式指派。
class McpClient : public QObject
{
    Q_OBJECT

public:
    explicit McpClient(QObject* parent = nullptr);

    void initialize(const McpServerConfig& cfg);
    void listTools(const McpServerConfig& cfg);
    void callTool(const McpServerConfig& cfg, const QString& tool, const QJsonObject& args);

    // 工具标识：mcp:<server>:<tool>
    static QString makeToolId(const QString& server, const QString& tool);
    static bool isMcpToolId(const QString& id);
    static QString serverOf(const QString& mcpToolId);
    static QString toolOf(const QString& mcpToolId);

signals:
    void initialized(const QString& server, const QJsonObject& serverInfo);
    void toolsListed(const QString& server, const QJsonArray& tools);
    void toolCalled(const QString& server, const QString& tool, const QJsonObject& result);
    void failed(const QString& server, const QString& operation, const QString& error);

private:
    void post(const McpServerConfig& cfg,
              const QJsonObject& body,
              const QString& operation,
              const std::function<void(const QJsonObject&)>& onResult);

    QNetworkAccessManager* m_net = nullptr;
    QHash<QString, QString> m_sessions;   // server -> Mcp-Session-Id
    int m_nextId = 1;
};

} // namespace pts
