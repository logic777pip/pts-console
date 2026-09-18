#pragma once

#include <QHash>
#include <QList>
#include <QPair>
#include <QString>
#include <QStringList>

namespace pts {

// 一个 MCP 服务端连接配置。
struct McpServerConfig
{
    QString name;
    bool enabled = true;
    QString transport = QStringLiteral("http");   // 目前支持 http（Streamable HTTP）
    QString url;
    QString apiKey;
    QList<QPair<QString, QString>> headers;       // 额外自定义头

    int timeoutMs = 20000;
    bool autoDiscover = true;                     // 连接后自动列工具

    // MCP 工具的动作类别。
    //
    // 默认**不指定** —— 也就是 Unknown —— 内核一律拒绝执行。
    // 这是刻意的：MCP 工具背后是什么语义我们不知道，
    // 必须先由操作员说清楚它能做什么，它才能碰东西。
    QString defaultActionClass;
    QHash<QString, QString> toolActions;
};

// MCP 配置的加载与保存（config/mcp.json）。
class McpConfig
{
public:
    static QString configPath();

    static QList<McpServerConfig> load(QString* error = nullptr);
    static bool save(const QList<McpServerConfig>& servers, QString* error = nullptr);

    // 可用于 tool_actions 的动作类别（排除硬性禁止项）
    static QStringList assignableActionClasses();

    static McpServerConfig makeExample();
};

} // namespace pts
