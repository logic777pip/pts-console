#pragma once

#include "agent/AgentTypes.h"

#include <QObject>
#include <QString>
#include <QStringList>
#include <QVector>

class QNetworkAccessManager;

namespace pts {

// LLM 连接配置（config/llm.json）。
//
// 只支持 OpenAI 兼容协议 —— 这样本地 Ollama / vLLM / llama.cpp 与
// 各家云端都能接，不需要为每个厂商写一套客户端。
struct LlmSettings
{
    QString baseUrl;        // 如 http://127.0.0.1:11434/v1
    QString model;          // 如 qwen2.5:14b
    QString apiKey;         // 本地模型通常留空
    double temperature = 0.2;
    int maxTokens = 2048;
    int timeoutSeconds = 120;

    static LlmSettings load(QString* error = nullptr);
    static bool save(const LlmSettings& s, QString* error = nullptr);
    static QString configPath();
};

// OpenAI 兼容的对话客户端。
//
// 关键约束：**发请求之前先做端点校验**。端点必须落在授权范围的
// llm_endpoints 白名单内，否则一个字节都不发。
//
// 为什么这条必须有：模型推理是一条真实的外联通道。如果 agent 能把
// 目标信息发给任意地址，那 scope 就形同虚设 —— 目标数据会从这条
// 通道流出去。白名单为空 = 不允许任何端点。
class LlmClient : public QObject
{
    Q_OBJECT

public:
    explicit LlmClient(QObject* parent = nullptr);

    void setSettings(const LlmSettings& s);
    LlmSettings settings() const { return m_settings; }

    // 端点白名单，来自当前 scope 的 llm_endpoints。
    void setAllowedEndpoints(const QStringList& list);

    bool configured() const;
    QString lastError() const { return m_lastError; }

    // 校验当前 baseUrl 是否在白名单内。不在时 reason 说明原因。
    bool endpointAllowed(QString* reason = nullptr) const;

    // 异步对话。tag 会原样回传，便于多个 agent 并发时区分。
    void chat(const QVector<agent::ChatMessage>& messages, const QString& tag);

    // 从 URL / host:port 里取出主机名，用于白名单比对。
    static QString hostOf(const QString& urlOrHost);

signals:
    void chatFinished(const QString& tag, const QString& content);
    void chatFailed(const QString& tag, const QString& error);

private:
    QNetworkAccessManager* m_net = nullptr;
    LlmSettings m_settings;
    QStringList m_allowed;
    QString m_lastError;
};

} // namespace pts
