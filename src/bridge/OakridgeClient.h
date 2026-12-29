#pragma once

#include <QJsonObject>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QVector>

class QNetworkAccessManager;

namespace pts::bridge {

// oakridge 下发的授权任务（GET /oakridge/v1/tasks?agent=red）。
struct OakridgeTask
{
    QString id;
    QString title;
    QString objective;
    QString action;
    QString scopeRef;
    QStringList targets;
    QStringList hints;
    int maxSteps = 8;
};

// 本地桥接配置：config/oakridge.json
//   {"base_url":"http://127.0.0.1:8721","token":"...","enabled":true}
//
// **有且仅有本机回环地址**（127.0.0.1 / ::1 / localhost）会被接受 ——
// 非回环的 base_url 在加载/请求前就被拒绝，一个字节都不会发出去。
struct OakridgeConfig
{
    bool enabled = false;
    QString baseUrl;
    QString token;

    static QString configPath();     // config/oakridge.json
    static OakridgeConfig load(QString* error = nullptr);
    static bool save(const OakridgeConfig& c, QString* error = nullptr);
};

// oakridge 本地接口客户端：只负责「取已签发 scope + 取授权任务 + 回报结果」。
// 它不做任何授权裁决 —— scope 仍由内核（Kernel）验签并加载。
class OakridgeClient : public QObject
{
    Q_OBJECT

public:
    explicit OakridgeClient(QObject* parent = nullptr);

    void setConfig(const OakridgeConfig& c) { m_cfg = c; }
    OakridgeConfig config() const { return m_cfg; }

    // 只接受 http + 回环主机（127.0.0.0/8、::1、localhost）。
    static bool isLoopbackUrl(const QString& url);

    // 配置是否可用于发起请求；不可用时 reason 说明原因。
    bool available(QString* reason = nullptr) const;

    // 同步拉取（内部局部事件循环 + 10s 超时）。
    // scopeOut = 已签名的 scope JSON 对象；调用方负责用内核/密钥验签。
    bool fetchScope(QJsonObject* scopeOut, QString* error = nullptr);
    bool fetchTasks(QVector<OakridgeTask>* out, QString* error = nullptr);
    bool reportResult(const QString& taskId, const QString& status, const QString& summary,
                      QString* error = nullptr);

    static bool parseTasks(const QJsonObject& root, QVector<OakridgeTask>* out, QString* error = nullptr);

private:
    QJsonObject requestJson(bool post, const QString& path, const QJsonObject& body,
                            bool* ok, QString* error);
    QNetworkAccessManager* m_net = nullptr;
    OakridgeConfig m_cfg;
};

} // namespace pts::bridge
