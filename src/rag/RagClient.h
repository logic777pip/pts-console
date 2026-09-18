#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QList>
#include <QNetworkRequest>
#include <QObject>
#include <QString>
#include <QStringList>

class QNetworkAccessManager;
class QNetworkReply;

namespace pts {

struct RagStatus
{
    bool reachable = false;
    QString error;
    QString backend;
    QJsonObject collections;
    bool authRequired = false;
};

struct RagHit
{
    QString text;
    QJsonObject metadata;
    double score = 0.0;
    bool hasScore = false;
};

// RAG 知识库服务客户端。
//
// 服务端是独立的 Python/LangChain 进程（rag/）。这里只做 HTTP 调用。
// 服务不可用时整个应用照常工作，只是知识库相关功能灰掉。
//
// 注意：**清洗与入库门禁全部在服务端**。客户端不做过滤，
// 免得出现"两个地方各有一套规则、结果不一致"的情况。
class RagClient : public QObject
{
    Q_OBJECT

public:
    explicit RagClient(QObject* parent = nullptr);

    void setEndpoint(const QString& baseUrl, const QString& token);
    QString baseUrl() const { return m_baseUrl; }
    bool configured() const { return !m_baseUrl.isEmpty(); }
    bool reachable() const { return m_reachable; }

    // 连接配置（config/rag.json）
    struct Settings
    {
        QString baseUrl;
        QString token;
    };
    static Settings loadSettings(QString* error = nullptr);
    static bool saveSettings(const Settings& s, QString* error = nullptr);

    void health();
    void preview(const QString& title, const QString& text);
    void ingest(const QString& collection, const QJsonArray& documents);
    void query(const QString& text, const QStringList& collections, int topK);
    void dropCollection(const QString& name);

    // 把一条已确认的发现转成入库文档
    static QJsonObject makeDocument(const QString& title, const QString& text,
                                    const QString& engagementId, const QString& source,
                                    const QString& confidence, bool verified,
                                    bool operatorOverride, const QStringList& tags);

signals:
    void healthReady(const RagStatus& status);
    void previewReady(const QJsonObject& result);
    void ingestFinished(int accepted, int rejected, int chunks, const QJsonArray& details);
    void queryFinished(const QString& query, const QList<RagHit>& hits);
    void collectionDropped(const QString& name);
    void failed(const QString& operation, const QString& error);

private:
    QNetworkReply* post(const QString& path, const QJsonObject& body, const QString& op);
    QNetworkReply* send(const QByteArray& method, const QString& path,
                        const QJsonObject& body, const QString& op);
    QNetworkRequest makeRequest(const QString& path) const;

    QNetworkAccessManager* m_net = nullptr;
    QString m_baseUrl;
    QString m_token;
    bool m_reachable = false;
};

} // namespace pts
