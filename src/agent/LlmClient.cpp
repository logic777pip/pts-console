#include "agent/LlmClient.h"

#include "core/AppPaths.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QTextStream>
#include <QUrl>

namespace pts {

// ------------------------------------------------------------------ 配置

QString LlmSettings::configPath()
{
    return QDir(AppPaths::configDir()).filePath(QStringLiteral("llm.json"));
}

LlmSettings LlmSettings::load(QString* error)
{
    LlmSettings s;
    const QString path = configPath();

    QFile f(path);
    if (!f.exists()) {
        if (error)
            *error = QStringLiteral("尚未配置模型（%1 不存在）").arg(path);
        return s;
    }
    if (!f.open(QIODevice::ReadOnly)) {
        if (error)
            *error = QStringLiteral("无法读取 %1：%2").arg(path, f.errorString());
        return s;
    }

    QJsonParseError pe{};
    const QJsonDocument doc = QJsonDocument::fromJson(f.readAll(), &pe);
    f.close();
    if (pe.error != QJsonParseError::NoError) {
        if (error)
            *error = QStringLiteral("%1 不是合法 JSON：%2").arg(path, pe.errorString());
        return LlmSettings{};
    }

    const QJsonObject o = doc.object();
    s.baseUrl = o.value(QStringLiteral("base_url")).toString();
    s.model = o.value(QStringLiteral("model")).toString();
    s.apiKey = o.value(QStringLiteral("api_key")).toString();
    s.temperature = o.value(QStringLiteral("temperature")).toDouble(0.2);
    s.maxTokens = o.value(QStringLiteral("max_tokens")).toInt(2048);
    s.timeoutSeconds = o.value(QStringLiteral("timeout_seconds")).toInt(120);
    return s;
}

bool LlmSettings::save(const LlmSettings& s, QString* error)
{
    QDir().mkpath(AppPaths::configDir());

    QJsonObject o;
    o[QStringLiteral("base_url")] = s.baseUrl;
    o[QStringLiteral("model")] = s.model;
    o[QStringLiteral("api_key")] = s.apiKey;
    o[QStringLiteral("temperature")] = s.temperature;
    o[QStringLiteral("max_tokens")] = s.maxTokens;
    o[QStringLiteral("timeout_seconds")] = s.timeoutSeconds;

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

LlmClient::LlmClient(QObject* parent)
    : QObject(parent)
    , m_net(new QNetworkAccessManager(this))
{
}

void LlmClient::setSettings(const LlmSettings& s)
{
    m_settings = s;
    if (m_settings.maxTokens <= 0)
        m_settings.maxTokens = 2048;
    m_settings.temperature = qBound(0.0, m_settings.temperature, 2.0);
    m_settings.timeoutSeconds = qBound(10, m_settings.timeoutSeconds, 600);
}

void LlmClient::setAllowedEndpoints(const QStringList& list)
{
    m_allowed = list;
}

bool LlmClient::configured() const
{
    return !m_settings.baseUrl.trimmed().isEmpty()
        && !m_settings.model.trimmed().isEmpty();
}

QString LlmClient::hostOf(const QString& urlOrHost)
{
    QString s = urlOrHost.trimmed();
    if (s.isEmpty())
        return QString();

    // 带 scheme 的用 QUrl 解析
    if (s.contains(QStringLiteral("://")))
        return QUrl(s).host().toLower();

    // 去掉路径
    const int slash = s.indexOf(QLatin1Char('/'));
    if (slash >= 0)
        s = s.left(slash);

    // 去掉端口。注意 IPv6 字面量 [::1]:8080 里的冒号不能乱切。
    if (s.startsWith(QLatin1Char('['))) {
        const int close = s.indexOf(QLatin1Char(']'));
        if (close > 0)
            return s.mid(1, close - 1).toLower();
        return s.toLower();
    }
    const int colon = s.lastIndexOf(QLatin1Char(':'));
    if (colon > 0 && !s.left(colon).contains(QLatin1Char(':')))
        s = s.left(colon);

    return s.toLower();
}

bool LlmClient::endpointAllowed(QString* reason) const
{
    const QString host = hostOf(m_settings.baseUrl);
    if (host.isEmpty()) {
        if (reason)
            *reason = QStringLiteral("模型服务地址为空或无法解析出主机名");
        return false;
    }

    if (m_allowed.isEmpty()) {
        if (reason)
            *reason = QStringLiteral(
                "当前授权范围的 llm_endpoints 为空 —— 未授权任何模型端点。"
                "在 scope 里加上模型地址并重新签发后才能启用 agent。");
        return false;
    }

    for (const QString& entry : m_allowed) {
        const QString e = hostOf(entry);
        if (e.isEmpty())
            continue;
        if (e == host)
            return true;

        // 通配域名：只匹配**一层**标签。
        //
        // 口径必须与 core/TargetMatcher 的 domainMatches() 一致 ——
        // 同一个 "*.example.com" 在 scope 目标校验和白名单校验里若含义不同，
        // 就会出现"你以为授权了一个子域，实际放开了整棵子树"这类问题。
        // 保持一致比单独选哪种更严更重要。
        if (e.startsWith(QStringLiteral("*."))) {
            const QString suffix = e.mid(1);   // ".example.com"
            if (host.size() > suffix.size() && host.endsWith(suffix)) {
                const QString label = host.left(host.size() - suffix.size());
                if (!label.contains(QLatin1Char('.')))
                    return true;
            }
        }
    }

    if (reason)
        *reason = QStringLiteral("模型端点 %1 不在授权范围的 llm_endpoints 白名单内")
                      .arg(host);
    return false;
}

void LlmClient::chat(const QVector<agent::ChatMessage>& messages, const QString& tag)
{
    m_lastError.clear();

    if (!configured()) {
        const QString err = QStringLiteral("模型未配置（需要 base_url 与 model）");
        m_lastError = err;
        emit chatFailed(tag, err);
        return;
    }

    // 端点校验在发请求之前。这是硬约束，不是提示。
    QString why;
    if (!endpointAllowed(&why)) {
        m_lastError = why;
        emit chatFailed(tag, why);
        return;
    }

    QString url = m_settings.baseUrl.trimmed();
    while (url.endsWith(QLatin1Char('/')))
        url.chop(1);
    if (!url.endsWith(QStringLiteral("/chat/completions")))
        url += QStringLiteral("/chat/completions");

    QJsonArray msgs;
    for (const agent::ChatMessage& m : messages) {
        QJsonObject o;
        o[QStringLiteral("role")] = m.role;
        o[QStringLiteral("content")] = m.content;
        msgs.append(o);
    }

    QJsonObject body;
    body[QStringLiteral("model")] = m_settings.model;
    body[QStringLiteral("messages")] = msgs;
    body[QStringLiteral("temperature")] = m_settings.temperature;
    body[QStringLiteral("max_tokens")] = m_settings.maxTokens;
    // 要求结构化输出。多数兼容端支持这个字段；不支持时会忽略，
    // 所以解析侧仍然要能容忍模型附带解释文字。
    body[QStringLiteral("stream")] = false;

    QNetworkRequest req{ QUrl(url) };
    req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    req.setHeader(QNetworkRequest::UserAgentHeader,
                  QStringLiteral("pts-console/0.1 (authorized-assessment; agent)"));
    if (!m_settings.apiKey.isEmpty())
        req.setRawHeader("Authorization", QByteArray("Bearer ") + m_settings.apiKey.toUtf8());
    req.setTransferTimeout(m_settings.timeoutSeconds * 1000);

    QNetworkReply* reply = m_net->post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));

    connect(reply, &QNetworkReply::finished, this, [this, reply, tag] {
        reply->deleteLater();

        const QByteArray raw = reply->readAll();
        if (reply->error() != QNetworkReply::NoError) {
            // 把响应体的一小段带出来 —— 模型服务的报错信息通常在里面，
            // 只有 HTTP 状态码的话排查起来很痛苦。但不要整个带，
            // 那边可能回显了一大段我们发过去的内容。
            QString detail = QString::fromUtf8(raw.left(400));
            detail.replace(QLatin1Char('\n'), QLatin1Char(' '));
            const QString err = QStringLiteral("%1%2")
                                    .arg(reply->errorString(),
                                         detail.isEmpty() ? QString()
                                                          : QStringLiteral("；响应：") + detail);
            m_lastError = err;
            emit chatFailed(tag, err);
            return;
        }

        QJsonParseError pe{};
        const QJsonDocument doc = QJsonDocument::fromJson(raw, &pe);
        if (pe.error != QJsonParseError::NoError) {
            const QString err = QStringLiteral("模型返回的不是合法 JSON：%1").arg(pe.errorString());
            m_lastError = err;
            emit chatFailed(tag, err);
            return;
        }

        const QJsonArray choices = doc.object().value(QStringLiteral("choices")).toArray();
        if (choices.isEmpty()) {
            QString detail = QString::fromUtf8(raw.left(300));
            detail.replace(QLatin1Char('\n'), QLatin1Char(' '));
            const QString err = QStringLiteral("模型返回里没有 choices 字段：%1").arg(detail);
            m_lastError = err;
            emit chatFailed(tag, err);
            return;
        }

        const QJsonObject msg =
            choices.first().toObject().value(QStringLiteral("message")).toObject();
        const QString content = msg.value(QStringLiteral("content")).toString();

        if (content.trimmed().isEmpty()) {
            const QString err = QStringLiteral("模型返回了空内容");
            m_lastError = err;
            emit chatFailed(tag, err);
            return;
        }

        emit chatFinished(tag, content);
    });
}

} // namespace pts
