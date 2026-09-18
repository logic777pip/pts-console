#include "mcp/McpClient.h"

#include <QJsonDocument>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QUrl>

namespace pts {

namespace {

constexpr const char* kProtocolVersion = "2025-06-18";
const QString kPrefix = QStringLiteral("mcp:");

// MCP 的 Streamable HTTP 允许服务端用 SSE 回包。
// 这里从事件流里把 data: 负载抽出来，各自尝试当成 JSON-RPC 消息。
QJsonObject extractFromEventStream(const QByteArray& raw)
{
    QJsonObject fallback;
    for (const QByteArray& line : raw.split('\n')) {
        const QByteArray trimmed = line.trimmed();
        if (!trimmed.startsWith("data:"))
            continue;

        const QByteArray payload = trimmed.mid(5).trimmed();
        if (payload.isEmpty() || payload == "[DONE]")
            continue;

        const QJsonObject o = QJsonDocument::fromJson(payload).object();
        if (o.isEmpty())
            continue;

        // 带 result 或 error 的才是应答；通知类先留着兜底
        if (o.contains(QStringLiteral("result")) || o.contains(QStringLiteral("error")))
            return o;
        if (fallback.isEmpty())
            fallback = o;
    }
    return fallback;
}

} // namespace

QString McpClient::makeToolId(const QString& server, const QString& tool)
{
    return kPrefix + server + QLatin1Char(':') + tool;
}

bool McpClient::isMcpToolId(const QString& id)
{
    return id.startsWith(kPrefix);
}

QString McpClient::serverOf(const QString& mcpToolId)
{
    if (!isMcpToolId(mcpToolId))
        return QString();
    const QString rest = mcpToolId.mid(kPrefix.size());
    return rest.section(QLatin1Char(':'), 0, 0);
}

QString McpClient::toolOf(const QString& mcpToolId)
{
    if (!isMcpToolId(mcpToolId))
        return QString();
    const QString rest = mcpToolId.mid(kPrefix.size());
    return rest.section(QLatin1Char(':'), 1);
}

McpClient::McpClient(QObject* parent)
    : QObject(parent)
    , m_net(new QNetworkAccessManager(this))
{
}

void McpClient::post(const McpServerConfig& cfg,
                     const QJsonObject& body,
                     const QString& operation,
                     const std::function<void(const QJsonObject&)>& onResult)
{
    if (cfg.url.trimmed().isEmpty()) {
        emit failed(cfg.name, operation, QStringLiteral("未配置服务地址"));
        return;
    }

    const QUrl url(cfg.url);
    if (!url.isValid() || url.scheme().isEmpty()) {
        emit failed(cfg.name, operation, QStringLiteral("服务地址非法: %1").arg(cfg.url));
        return;
    }

    QNetworkRequest req(url);
    req.setHeader(QNetworkRequest::ContentTypeHeader,
                  QStringLiteral("application/json"));
    // Streamable HTTP 要求同时声明接受事件流
    req.setHeader(QNetworkRequest::UserAgentHeader,
                  QStringLiteral("pts-console/0.1 (mcp-client)"));
    req.setRawHeader("Accept", "application/json, text/event-stream");
    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
                     QNetworkRequest::NoLessSafeRedirectPolicy);
    req.setTransferTimeout(qMax(1000, cfg.timeoutMs));

    if (!cfg.apiKey.isEmpty())
        req.setRawHeader("Authorization", QByteArray("Bearer ") + cfg.apiKey.toUtf8());

    for (const auto& h : cfg.headers) {
        if (!h.first.trimmed().isEmpty())
            req.setRawHeader(h.first.toUtf8(), h.second.toUtf8());
    }

    const QString session = m_sessions.value(cfg.name);
    if (!session.isEmpty())
        req.setRawHeader("Mcp-Session-Id", session.toUtf8());

    QNetworkReply* reply = m_net->post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));

    connect(reply, &QNetworkReply::finished, this, [this, reply, cfg, operation, onResult] {
        reply->deleteLater();

        const QByteArray sessionHeader = reply->rawHeader("Mcp-Session-Id");
        if (!sessionHeader.isEmpty())
            m_sessions.insert(cfg.name, QString::fromUtf8(sessionHeader));

        const QByteArray raw = reply->readAll();

        if (reply->error() != QNetworkReply::NoError) {
            QString detail = reply->errorString();
            // 服务端返回 JSON-RPC 错误体时优先显示它
            const QJsonObject o = QJsonDocument::fromJson(raw).object();
            const QJsonObject err = o.value(QStringLiteral("error")).toObject();
            if (!err.isEmpty()) {
                detail = QStringLiteral("%1 (code %2)")
                             .arg(err.value(QStringLiteral("message")).toString())
                             .arg(err.value(QStringLiteral("code")).toInt());
            }
            emit failed(cfg.name, operation, detail);
            return;
        }

        const QString contentType = reply->header(QNetworkRequest::ContentTypeHeader).toString();

        QJsonObject msg;
        if (contentType.contains(QLatin1String("event-stream")))
            msg = extractFromEventStream(raw);
        else
            msg = QJsonDocument::fromJson(raw).object();

        if (msg.isEmpty()) {
            emit failed(cfg.name, operation,
                        QStringLiteral("响应不是可解析的 JSON-RPC 消息（Content-Type: %1）")
                            .arg(contentType));
            return;
        }

        const QJsonObject err = msg.value(QStringLiteral("error")).toObject();
        if (!err.isEmpty()) {
            emit failed(cfg.name, operation,
                        QStringLiteral("服务端返回错误：%1 (code %2)")
                            .arg(err.value(QStringLiteral("message")).toString())
                            .arg(err.value(QStringLiteral("code")).toInt()));
            return;
        }

        onResult(msg);
    });
}

// ------------------------------------------------------------------ 协议

void McpClient::initialize(const McpServerConfig& cfg)
{
    QJsonObject clientInfo;
    clientInfo[QStringLiteral("name")] = QStringLiteral("pts-console");
    clientInfo[QStringLiteral("version")] = QStringLiteral("0.1.0");

    QJsonObject capabilities;   // 目前不需要服务端提供额外能力

    QJsonObject params;
    params[QStringLiteral("protocolVersion")] = QString::fromLatin1(kProtocolVersion);
    params[QStringLiteral("capabilities")] = capabilities;
    params[QStringLiteral("clientInfo")] = clientInfo;

    QJsonObject body;
    body[QStringLiteral("jsonrpc")] = QStringLiteral("2.0");
    body[QStringLiteral("id")] = m_nextId++;
    body[QStringLiteral("method")] = QStringLiteral("initialize");
    body[QStringLiteral("params")] = params;

    const QString serverName = cfg.name;

    post(cfg, body, QStringLiteral("initialize"), [this, cfg, serverName](const QJsonObject& msg) {
        const QJsonObject result = msg.value(QStringLiteral("result")).toObject();
        emit initialized(serverName, result);

        // 按协议，initialize 成功后要发一条 initialized 通知
        QJsonObject note;
        note[QStringLiteral("jsonrpc")] = QStringLiteral("2.0");
        note[QStringLiteral("method")] = QStringLiteral("notifications/initialized");
        post(cfg, note, QStringLiteral("initialized"),
             [](const QJsonObject&) { /* 通知无应答 */ });
    });
}

void McpClient::listTools(const McpServerConfig& cfg)
{
    QJsonObject body;
    body[QStringLiteral("jsonrpc")] = QStringLiteral("2.0");
    body[QStringLiteral("id")] = m_nextId++;
    body[QStringLiteral("method")] = QStringLiteral("tools/list");

    const QString serverName = cfg.name;

    post(cfg, body, QStringLiteral("tools/list"), [this, serverName](const QJsonObject& msg) {
        const QJsonArray tools = msg.value(QStringLiteral("result")).toObject()
                                    .value(QStringLiteral("tools")).toArray();
        emit toolsListed(serverName, tools);
    });
}

void McpClient::callTool(const McpServerConfig& cfg, const QString& tool,
                         const QJsonObject& args)
{
    QJsonObject params;
    params[QStringLiteral("name")] = tool;
    params[QStringLiteral("arguments")] = args;

    QJsonObject body;
    body[QStringLiteral("jsonrpc")] = QStringLiteral("2.0");
    body[QStringLiteral("id")] = m_nextId++;
    body[QStringLiteral("method")] = QStringLiteral("tools/call");
    body[QStringLiteral("params")] = params;

    const QString serverName = cfg.name;

    post(cfg, body, QStringLiteral("tools/call"),
         [this, serverName, tool](const QJsonObject& msg) {
        emit toolCalled(serverName, tool, msg.value(QStringLiteral("result")).toObject());
    });
}

} // namespace pts
