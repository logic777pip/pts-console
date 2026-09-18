#include "mcp/McpConfig.h"

#include "core/AppPaths.h"
#include "core/Scope.h"

#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

namespace pts {

QString McpConfig::configPath()
{
    return QDir(AppPaths::configDir()).filePath(QStringLiteral("mcp.json"));
}

QStringList McpConfig::assignableActionClasses()
{
    // 硬性禁止的类别不给选：选了指派也没用，内核照样拒，
    // 摆在选项里只会让人以为"配了就能用"。
    static const ActionClass all[] = {
        ActionClass::OsintLookup, ActionClass::PassiveRecon,
        ActionClass::AuditStatic, ActionClass::AuditDependency,
        ActionClass::AuditConfig, ActionClass::AuditCloudPosture,
        ActionClass::ActiveScan, ActionClass::ServiceFingerprint,
        ActionClass::ContentDiscovery, ActionClass::AuthTesting,
        ActionClass::ExploitVerification, ActionClass::CredentialUse,
        ActionClass::WriteAction, ActionClass::CloudMutation,
    };

    QStringList out;
    for (ActionClass a : all) {
        if (actionTier(a) != ActionTier::Forbidden)
            out.append(actionToString(a));
    }
    return out;
}

McpServerConfig McpConfig::makeExample()
{
    McpServerConfig c;
    c.name = QStringLiteral("example-mcp");
    c.enabled = false;
    c.transport = QStringLiteral("http");
    c.url = QStringLiteral("http://127.0.0.1:3000/mcp");
    c.timeoutMs = 20000;
    c.autoDiscover = true;
    c.defaultActionClass.clear();   // 默认不指派 -> 工具不可执行
    return c;
}

QList<McpServerConfig> McpConfig::load(QString* error)
{
    QList<McpServerConfig> out;

    QFile f(configPath());
    if (!f.exists())
        return out;

    if (!f.open(QIODevice::ReadOnly)) {
        if (error) *error = QStringLiteral("无法读取 %1: %2").arg(configPath(), f.errorString());
        return out;
    }
    const QByteArray raw = f.readAll();
    f.close();

    QJsonParseError pe{};
    const QJsonObject root = QJsonDocument::fromJson(raw, &pe).object();
    if (pe.error != QJsonParseError::NoError) {
        if (error) *error = QStringLiteral("MCP 配置不是合法 JSON: %1").arg(pe.errorString());
        return out;
    }

    for (const QJsonValue& v : root.value(QStringLiteral("servers")).toArray()) {
        const QJsonObject o = v.toObject();

        McpServerConfig c;
        c.name = o.value(QStringLiteral("name")).toString().trimmed();
        if (c.name.isEmpty())
            continue;

        c.enabled = o.value(QStringLiteral("enabled")).toBool(true);
        c.transport = o.value(QStringLiteral("transport")).toString(QStringLiteral("http"));
        c.url = o.value(QStringLiteral("url")).toString().trimmed();
        c.apiKey = o.value(QStringLiteral("api_key")).toString();
        c.timeoutMs = o.value(QStringLiteral("timeout_ms")).toInt(20000);
        c.autoDiscover = o.value(QStringLiteral("auto_discover")).toBool(true);
        c.defaultActionClass = o.value(QStringLiteral("default_action_class")).toString().trimmed();

        for (const QJsonValue& hv : o.value(QStringLiteral("headers")).toArray()) {
            const QJsonObject h = hv.toObject();
            const QString n = h.value(QStringLiteral("name")).toString().trimmed();
            if (!n.isEmpty())
                c.headers.append({ n, h.value(QStringLiteral("value")).toString() });
        }

        const QJsonObject ta = o.value(QStringLiteral("tool_actions")).toObject();
        for (auto it = ta.begin(); it != ta.end(); ++it)
            c.toolActions.insert(it.key(), it.value().toString());

        out.append(c);
    }

    return out;
}

bool McpConfig::save(const QList<McpServerConfig>& servers, QString* error)
{
    QJsonArray arr;

    for (const McpServerConfig& c : servers) {
        QJsonObject o;
        o[QStringLiteral("name")] = c.name;
        o[QStringLiteral("enabled")] = c.enabled;
        o[QStringLiteral("transport")] = c.transport;
        o[QStringLiteral("url")] = c.url;
        o[QStringLiteral("api_key")] = c.apiKey;
        o[QStringLiteral("timeout_ms")] = c.timeoutMs;
        o[QStringLiteral("auto_discover")] = c.autoDiscover;
        o[QStringLiteral("default_action_class")] = c.defaultActionClass;

        QJsonArray headers;
        for (const auto& h : c.headers) {
            QJsonObject ho;
            ho[QStringLiteral("name")] = h.first;
            ho[QStringLiteral("value")] = h.second;
            headers.append(ho);
        }
        o[QStringLiteral("headers")] = headers;

        QJsonObject ta;
        for (auto it = c.toolActions.begin(); it != c.toolActions.end(); ++it)
            ta[it.key()] = it.value();
        o[QStringLiteral("tool_actions")] = ta;

        arr.append(o);
    }

    QJsonObject root;
    root[QStringLiteral("servers")] = arr;

    QDir().mkpath(AppPaths::configDir());

    QFile f(configPath());
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (error) *error = QStringLiteral("无法写入 %1: %2").arg(configPath(), f.errorString());
        return false;
    }
    f.write(QJsonDocument(root).toJson(QJsonDocument::Indented));
    f.close();

    // api_key 明文落盘。这个文件不该随便携包外传。
    return true;
}

} // namespace pts
