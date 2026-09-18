#include "rag/RagClient.h"

#include "core/AppPaths.h"

#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QUrl>

namespace pts {

RagClient::Settings RagClient::loadSettings(QString* error)
{
    Settings s;

    const QString path = QDir(AppPaths::configDir()).filePath(QStringLiteral("rag.json"));
    QFile f(path);
    if (!f.exists())
        return s;

    if (!f.open(QIODevice::ReadOnly)) {
        if (error) *error = QStringLiteral("无法读取 %1: %2").arg(path, f.errorString());
        return s;
    }
    const QByteArray raw = f.readAll();
    f.close();

    QJsonParseError pe{};
    const QJsonObject o = QJsonDocument::fromJson(raw, &pe).object();
    if (pe.error != QJsonParseError::NoError) {
        if (error) *error = QStringLiteral("RAG 配置不是合法 JSON: %1").arg(pe.errorString());
        return s;
    }

    s.baseUrl = o.value(QStringLiteral("base_url")).toString().trimmed();
    s.token = o.value(QStringLiteral("token")).toString();
    return s;
}

bool RagClient::saveSettings(const Settings& s, QString* error)
{
    QJsonObject o;
    o[QStringLiteral("base_url")] = s.baseUrl.trimmed();
    o[QStringLiteral("token")] = s.token;

    QDir().mkpath(AppPaths::configDir());
    const QString path = QDir(AppPaths::configDir()).filePath(QStringLiteral("rag.json"));

    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (error) *error = QStringLiteral("无法写入 %1: %2").arg(path, f.errorString());
        return false;
    }
    f.write(QJsonDocument(o).toJson(QJsonDocument::Indented));
    f.close();
    return true;
}

RagClient::RagClient(QObject* parent)
    : QObject(parent)
    , m_net(new QNetworkAccessManager(this))
{
}

void RagClient::setEndpoint(const QString& baseUrl, const QString& token)
{
    QString url = baseUrl.trimmed();
    while (url.endsWith(QLatin1Char('/')))
        url.chop(1);

    m_baseUrl = url;
    m_token = token.trimmed();
    m_reachable = false;
}

QNetworkRequest RagClient::makeRequest(const QString& path) const
{
    QNetworkRequest req(QUrl(m_baseUrl + path));
    req.setHeader(QNetworkRequest::ContentTypeHeader,
                  QStringLiteral("application/json; charset=utf-8"));
    req.setHeader(QNetworkRequest::UserAgentHeader,
                  QStringLiteral("pts-console/0.1 (rag-client)"));
    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
                     QNetworkRequest::NoLessSafeRedirectPolicy);
    req.setTransferTimeout(60000);
    if (!m_token.isEmpty())
        req.setRawHeader("Authorization", QByteArray("Bearer ") + m_token.toUtf8());
    return req;
}

QNetworkReply* RagClient::send(const QByteArray& method, const QString& path,
                              const QJsonObject& body, const QString& op)
{
    if (m_baseUrl.isEmpty()) {
        emit failed(op, QStringLiteral("未配置知识库服务地址"));
        return nullptr;
    }

    const QByteArray payload = QJsonDocument(body).toJson(QJsonDocument::Compact);
    QNetworkReply* reply = nullptr;

    if (method == "POST")
        reply = m_net->post(makeRequest(path), payload);
    else if (method == "DELETE")
        reply = m_net->deleteResource(makeRequest(path));
    else
        reply = m_net->get(makeRequest(path));

    connect(reply, &QNetworkReply::finished, this, [this, reply, op] {
        reply->deleteLater();

        const QByteArray raw = reply->readAll();

        if (reply->error() != QNetworkReply::NoError) {
            m_reachable = false;

            // 服务端返回了结构化错误时优先显示它，比 Qt 的错误串有用
            QString detail;
            const QJsonObject errObj = QJsonDocument::fromJson(raw).object();
            if (!errObj.isEmpty())
                detail = errObj.value(QStringLiteral("detail")).toString();

            emit failed(op, detail.isEmpty() ? reply->errorString() : detail);
            return;
        }

        m_reachable = true;

        const QJsonObject obj = QJsonDocument::fromJson(raw).object();

        if (op == QLatin1String("health")) {
            RagStatus st;
            st.reachable = true;
            const QJsonObject cfg = obj.value(QStringLiteral("config")).toObject();
            st.backend = cfg.value(QStringLiteral("embedding_backend")).toString();
            st.authRequired = cfg.value(QStringLiteral("auth_enabled")).toBool();
            st.collections = obj.value(QStringLiteral("collections")).toObject();
            emit healthReady(st);
            return;
        }

        if (op == QLatin1String("preview"))
            emit previewReady(obj);

        if (op == QLatin1String("ingest")) {
            emit ingestFinished(obj.value(QStringLiteral("accepted")).toInt(),
                                obj.value(QStringLiteral("rejected")).toInt(),
                                obj.value(QStringLiteral("chunks")).toInt(),
                                obj.value(QStringLiteral("details")).toArray());
        }

        if (op == QLatin1String("query")) {
            QList<RagHit> hits;
            for (const QJsonValue& v : obj.value(QStringLiteral("hits")).toArray()) {
                const QJsonObject h = v.toObject();
                RagHit hit;
                hit.text = h.value(QStringLiteral("text")).toString();
                hit.metadata = h.value(QStringLiteral("metadata")).toObject();
                const QJsonValue sc = h.value(QStringLiteral("score"));
                if (sc.isDouble()) {
                    hit.score = sc.toDouble();
                    hit.hasScore = true;
                }
                hits.append(hit);
            }
            emit queryFinished(obj.value(QStringLiteral("query")).toString(), hits);
        }
    });

    return reply;
}

void RagClient::health()
{
    send("GET", QStringLiteral("/health"), {}, QStringLiteral("health"));
}

void RagClient::preview(const QString& title, const QString& text)
{
    QJsonObject body;
    body[QStringLiteral("title")] = title;
    body[QStringLiteral("text")] = text;
    send("POST", QStringLiteral("/preview"), body, QStringLiteral("preview"));
}

void RagClient::ingest(const QString& collection, const QJsonArray& documents)
{
    QJsonObject body;
    body[QStringLiteral("collection")] = collection;
    body[QStringLiteral("documents")] = documents;
    send("POST", QStringLiteral("/ingest"), body, QStringLiteral("ingest"));
}

void RagClient::query(const QString& text, const QStringList& collections, int topK)
{
    QJsonObject body;
    body[QStringLiteral("text")] = text;
    body[QStringLiteral("collections")] = QJsonArray::fromStringList(collections);
    body[QStringLiteral("top_k")] = topK;
    send("POST", QStringLiteral("/query"), body, QStringLiteral("query"));
}

void RagClient::dropCollection(const QString& name)
{
    send("DELETE", QStringLiteral("/collection/") + name, {}, QStringLiteral("drop"));
}

QJsonObject RagClient::makeDocument(const QString& title, const QString& text,
                                    const QString& engagementId, const QString& source,
                                    const QString& confidence, bool verified,
                                    bool operatorOverride, const QStringList& tags)
{
    QJsonObject o;
    o[QStringLiteral("title")] = title;
    o[QStringLiteral("text")] = text;
    o[QStringLiteral("engagement_id")] = engagementId;
    o[QStringLiteral("source")] = source;
    o[QStringLiteral("confidence")] = confidence;
    o[QStringLiteral("verified")] = verified;
    o[QStringLiteral("operator_override")] = operatorOverride;
    o[QStringLiteral("tags")] = QJsonArray::fromStringList(tags);
    return o;
}

} // namespace pts
