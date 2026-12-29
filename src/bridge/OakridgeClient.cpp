#include "bridge/OakridgeClient.h"

#include "core/AppPaths.h"

#include <QDateTime>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QTimer>
#include <QUrl>

namespace pts::bridge {

// ------------------------------------------------------------------ 配置

QString OakridgeConfig::configPath()
{
    return QDir(AppPaths::configDir()).filePath(QStringLiteral("oakridge.json"));
}

OakridgeConfig OakridgeConfig::load(QString* error)
{
    OakridgeConfig c;
    QFile f(configPath());
    if (!f.exists()) {
        if (error)
            *error = QStringLiteral("未配置 oakridge 本地接口（%1 不存在）").arg(configPath());
        return c;
    }
    if (!f.open(QIODevice::ReadOnly)) {
        if (error)
            *error = QStringLiteral("无法读取 %1：%2").arg(configPath(), f.errorString());
        return c;
    }
    QJsonParseError pe{};
    const QJsonDocument doc = QJsonDocument::fromJson(f.readAll(), &pe);
    f.close();
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        if (error)
            *error = QStringLiteral("%1 不是合法 JSON：%2").arg(configPath(), pe.errorString());
        return c;
    }
    const QJsonObject o = doc.object();
    c.enabled = o.value(QStringLiteral("enabled")).toBool(true);
    c.baseUrl = o.value(QStringLiteral("base_url")).toString().trimmed();
    c.token = o.value(QStringLiteral("token")).toString().trimmed();
    return c;
}

bool OakridgeConfig::save(const OakridgeConfig& c, QString* error)
{
    QDir().mkpath(AppPaths::configDir());
    QJsonObject o;
    o[QStringLiteral("enabled")] = c.enabled;
    o[QStringLiteral("base_url")] = c.baseUrl.trimmed();
    o[QStringLiteral("token")] = c.token;

    QFile f(configPath());
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (error)
            *error = QStringLiteral("无法写入 %1：%2").arg(configPath(), f.errorString());
        return false;
    }
    f.write(QJsonDocument(o).toJson(QJsonDocument::Indented));
    f.close();
    return true;
}

// ------------------------------------------------------------------ 客户端

OakridgeClient::OakridgeClient(QObject* parent)
    : QObject(parent)
    , m_net(new QNetworkAccessManager(this))
{
}

bool OakridgeClient::isLoopbackUrl(const QString& url)
{
    const QUrl u(url.trimmed());
    if (!u.isValid() || u.scheme().compare(QStringLiteral("http"), Qt::CaseInsensitive) != 0)
        return false;
    const QString host = u.host().trimmed();
    if (host.isEmpty())
        return false;
    if (host.compare(QStringLiteral("localhost"), Qt::CaseInsensitive) == 0)
        return true;
    QHostAddress addr(host);
    return !addr.isNull() && addr.isLoopback();
}

bool OakridgeClient::available(QString* reason) const
{
    if (!m_cfg.enabled) {
        if (reason)
            *reason = QStringLiteral("oakridge 桥接未启用（config/oakridge.json enabled=false）");
        return false;
    }
    if (m_cfg.baseUrl.trimmed().isEmpty()) {
        if (reason)
            *reason = QStringLiteral("未配置 oakridge 本地接口地址（config/oakridge.json base_url）");
        return false;
    }
    if (!isLoopbackUrl(m_cfg.baseUrl)) {
        if (reason)
            *reason = QStringLiteral("只接受本机回环地址的 oakridge 接口（127.0.0.1 / ::1 / localhost），"
                                     "当前地址被拒绝：%1").arg(m_cfg.baseUrl);
        return false;
    }
    if (m_cfg.token.trimmed().isEmpty()) {
        if (reason)
            *reason = QStringLiteral("缺少 X-Oakridge-Token（config/oakridge.json token）");
        return false;
    }
    return true;
}

QJsonObject OakridgeClient::requestJson(bool post, const QString& path, const QJsonObject& body,
                                        bool* ok, QString* error)
{
    if (ok)
        *ok = false;
    QString why;
    if (!available(&why)) {
        if (error)
            *error = why;
        return {};
    }

    QString base = m_cfg.baseUrl.trimmed();
    while (base.endsWith(QLatin1Char('/')))
        base.chop(1);

    QNetworkRequest req{ QUrl(base + path) };
    req.setRawHeader("X-Oakridge-Token", m_cfg.token.toUtf8());
    req.setHeader(QNetworkRequest::UserAgentHeader,
                  QStringLiteral("pts-console/0.1 (local-oakridge-bridge)"));

    QNetworkReply* reply = nullptr;
    if (post) {
        req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
        reply = m_net->post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    } else {
        reply = m_net->get(req);
    }

    QEventLoop loop;
    QTimer timer;
    timer.setSingleShot(true);
    connect(&timer, &QTimer::timeout, &loop, &QEventLoop::quit);
    connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    timer.start(10000);
    loop.exec();

    if (!reply->isFinished()) {
        reply->abort();
        reply->deleteLater();
        if (error)
            *error = QStringLiteral("oakridge 本地接口请求超时：%1").arg(path);
        return {};
    }

    const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    const QByteArray raw = reply->readAll();
    const QString netErr = reply->errorString();
    const bool netFailed = reply->error() != QNetworkReply::NoError;
    reply->deleteLater();

    QJsonParseError pe{};
    const QJsonDocument doc = QJsonDocument::fromJson(raw, &pe);
    QJsonObject obj;
    if (pe.error == QJsonParseError::NoError && doc.isObject())
        obj = doc.object();

    if (netFailed && status == 0) {
        if (error)
            *error = QStringLiteral("oakridge 本地接口不可达：%1").arg(netErr);
        return {};
    }
    if (status < 200 || status >= 300) {
        if (error) {
            const QString serverMsg = obj.value(QStringLiteral("error")).toString();
            *error = QStringLiteral("oakridge 返回 HTTP %1%2")
                         .arg(status)
                         .arg(serverMsg.isEmpty() ? QString() : QStringLiteral("：") + serverMsg);
        }
        return {};
    }
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        if (error)
            *error = QStringLiteral("oakridge 响应不是合法 JSON：%1").arg(pe.errorString());
        return {};
    }
    if (ok)
        *ok = true;
    return obj;
}

bool OakridgeClient::fetchScope(QJsonObject* scopeOut, QString* error)
{
    bool ok = false;
    const QJsonObject root = requestJson(false, QStringLiteral("/oakridge/v1/scope"), {}, &ok, error);
    if (!ok)
        return false;
    const QJsonObject scope = root.value(QStringLiteral("scope")).toObject();
    if (scope.isEmpty()) {
        if (error)
            *error = QStringLiteral("oakridge 响应里没有 scope 对象");
        return false;
    }
    if (scopeOut)
        *scopeOut = scope;
    return true;
}

bool OakridgeClient::parseTasks(const QJsonObject& root, QVector<OakridgeTask>* out, QString* error)
{
    const QJsonValue tv = root.value(QStringLiteral("tasks"));
    if (!tv.isArray()) {
        if (error)
            *error = QStringLiteral("oakridge 响应里没有 tasks 数组");
        return false;
    }
    QVector<OakridgeTask> tasks;
    for (const QJsonValue& v : tv.toArray()) {
        const QJsonObject o = v.toObject();
        OakridgeTask t;
        t.id = o.value(QStringLiteral("id")).toString();
        if (t.id.isEmpty())
            continue;
        t.title = o.value(QStringLiteral("title")).toString();
        t.objective = o.value(QStringLiteral("objective")).toString();
        t.action = o.value(QStringLiteral("action")).toString();
        t.scopeRef = o.value(QStringLiteral("scope_ref")).toString();
        t.maxSteps = o.value(QStringLiteral("max_steps")).toInt(8);
        for (const QJsonValue& x : o.value(QStringLiteral("targets")).toArray())
            t.targets << x.toString();
        for (const QJsonValue& x : o.value(QStringLiteral("hints")).toArray())
            t.hints << x.toString();
        tasks.append(t);
    }
    if (out)
        *out = tasks;
    return true;
}

bool OakridgeClient::fetchTasks(QVector<OakridgeTask>* out, QString* error)
{
    bool ok = false;
    const QJsonObject root = requestJson(false, QStringLiteral("/oakridge/v1/tasks?agent=red"), {}, &ok, error);
    if (!ok)
        return false;
    return parseTasks(root, out, error);
}

bool OakridgeClient::reportResult(const QString& taskId, const QString& status,
                                  const QString& summary, QString* error)
{
    if (taskId.isEmpty()) {
        if (error)
            *error = QStringLiteral("taskId 为空");
        return false;
    }
    QJsonObject body;
    body[QStringLiteral("status")] = status;
    body[QStringLiteral("summary")] = summary.left(4000);
    body[QStringLiteral("reported_at")] = QDateTime::currentDateTime().toString(Qt::ISODate);
    bool ok = false;
    const QString path = QStringLiteral("/oakridge/v1/tasks/%1/result").arg(taskId);
    requestJson(true, path, body, &ok, error);
    return ok;
}

} // namespace pts::bridge
