// pts-oakridge-sync —— 与 oakridge 本地接口同步（headless）
//
// 用法：
//   pts-oakridge-sync [--config <oakridge.json>] [--key <operator.key>]
//                     [--scope-out <file>] [--no-scope] [--no-tasks] [--tasks-json]
//                     [--report <task_id> <status> [summary]]
//
// 行为：
//   1. 读 config/oakridge.json（base_url 必须是本机回环地址；否则直接拒绝）
//   2. GET /oakridge/v1/scope → 用 operator.key 走内核同一口径验签 → 写入 --scope-out
//   3. GET /oakridge/v1/tasks?agent=red → 打印授权任务（--tasks-json 输出原始数组）
//   4. --report 回报任务结果：POST /oakridge/v1/tasks/<id>/result
//
// 退出码：0 成功；2 配置/接口不可用；3 scope 验签失败或不存在；4 任务获取失败。

#include "bridge/OakridgeClient.h"
#include "core/AppPaths.h"
#include "core/Console.h"
#include "core/Crypto.h"
#include "core/Scope.h"

#include <QCommandLineParser>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTextStream>

#ifdef Q_OS_WIN
#  include <windows.h>
#endif

using namespace pts;

namespace {

using pts::console::out;
using pts::console::err;

QByteArray loadKeyBytes(const QString& path, QString* error)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        if (error)
            *error = QStringLiteral("无法读取密钥 %1：%2").arg(path, f.errorString());
        return {};
    }
    const QByteArray key = QByteArray::fromHex(f.readAll().trimmed());
    f.close();
    if (key.size() < 32) {
        if (error)
            *error = QStringLiteral("密钥内容不是合法十六进制串或长度不足 32 字节");
        return {};
    }
    return key;
}

bool readConfigFrom(const QString& path, bridge::OakridgeConfig* out, QString* error)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        if (error)
            *error = QStringLiteral("无法读取 %1：%2").arg(path, f.errorString());
        return false;
    }
    const QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    f.close();
    if (!doc.isObject()) {
        if (error)
            *error = QStringLiteral("%1 不是合法 JSON 对象").arg(path);
        return false;
    }
    const QJsonObject o = doc.object();
    out->enabled = o.value(QStringLiteral("enabled")).toBool(true);
    out->baseUrl = o.value(QStringLiteral("base_url")).toString().trimmed();
    out->token = o.value(QStringLiteral("token")).toString().trimmed();
    return true;
}

} // namespace

int main(int argc, char** argv)
{
#ifdef Q_OS_WIN
    pts::console::initUtf8();
#endif
    QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("pts-oakridge-sync"));
    AppPaths::initialize();

    QCommandLineParser p;
    p.setApplicationDescription(QStringLiteral("PTS Console ← oakridge 本地接口同步（取 scope 签名 + 授权任务）"));
    p.addHelpOption();
    p.addOption({QStringLiteral("config"), QStringLiteral("oakridge.json 路径（默认 config/oakridge.json）"), QStringLiteral("file")});
    p.addOption({QStringLiteral("key"), QStringLiteral("scope 签名密钥（默认 keys/operator.key）"), QStringLiteral("file")});
    p.addOption({QStringLiteral("scope-out"), QStringLiteral("验签后的 scope 落盘路径"), QStringLiteral("file")});
    p.addOption({QStringLiteral("no-scope"), QStringLiteral("不拉取 scope")});
    p.addOption({QStringLiteral("no-tasks"), QStringLiteral("不拉取任务")});
    p.addOption({QStringLiteral("tasks-json"), QStringLiteral("任务以 JSON 输出")});
    p.addOption({QStringLiteral("report"), QStringLiteral("回报任务结果：task_id status [summary]"), QStringLiteral("task_id")});
    p.addOption({QStringLiteral("status"), QStringLiteral("回报的 status"), QStringLiteral("status")});
    p.addOption({QStringLiteral("summary"), QStringLiteral("回报的 summary"), QStringLiteral("text")});
    
    {
        const int rc = pts::console::parseCommon(p);
        if (rc >= 0)
            return rc;
    }

    bridge::OakridgeConfig cfg;
    QString errStr;
    if (p.isSet(QStringLiteral("config")))
        readConfigFrom(p.value(QStringLiteral("config")), &cfg, &errStr);
    else
        cfg = bridge::OakridgeConfig::load(&errStr);

    bridge::OakridgeClient client;
    client.setConfig(cfg);

    QString why;
    if (!client.available(&why)) {
        err() << "错误: " << why << Qt::endl;
        return 2;
    }

    if (p.isSet(QStringLiteral("report"))) {
        const QString taskId = p.value(QStringLiteral("report"));
        const QString status = p.isSet(QStringLiteral("status")) ? p.value(QStringLiteral("status")) : QStringLiteral("done");
        QString e;
        if (!client.reportResult(taskId, status, p.value(QStringLiteral("summary")), &e)) {
            err() << "错误: 回报失败：" << e << Qt::endl;
            return 4;
        }
        out() << "已回报任务 " << taskId << " → " << status << Qt::endl;
        return 0;
    }

    if (!p.isSet(QStringLiteral("no-scope"))) {
        QJsonObject scopeObj;
        QString e;
        if (!client.fetchScope(&scopeObj, &e)) {
            err() << "错误: 取 scope 失败：" << e << Qt::endl;
            return 3;
        }
        const QString keyPath = p.isSet(QStringLiteral("key"))
            ? p.value(QStringLiteral("key"))
            : QDir(AppPaths::keysDir()).filePath(QStringLiteral("operator.key"));
        QString keyErr;
        const QByteArray key = loadKeyBytes(keyPath, &keyErr);
        if (key.isEmpty()) {
            err() << "错误: " << keyErr << Qt::endl;
            return 3;
        }

        const QString outPath = p.isSet(QStringLiteral("scope-out"))
            ? p.value(QStringLiteral("scope-out"))
            : QDir(AppPaths::configDir()).filePath(QStringLiteral("engagement.oakridge.scope.json"));
        QDir().mkpath(QFileInfo(outPath).absolutePath());
        QFile f(outPath);
        if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            err() << "错误: 无法写入 " << outPath << "：" << f.errorString() << Qt::endl;
            return 3;
        }
        f.write(QJsonDocument(scopeObj).toJson(QJsonDocument::Indented));
        f.close();

        // 与内核同一口径验签（Scope::load 内部做 canonicalize + HMAC 比对）
        QString loadErr;
        const Scope sc = Scope::load(outPath, key, &loadErr);
        if (!sc.signatureValid) {
            err() << "错误: oakridge 提供的 scope 验签失败：" << sc.signatureError << Qt::endl;
            return 3;
        }
        out() << "已获取并验签 scope: " << sc.engagementId << " → " << outPath << Qt::endl;
        out() << "  " << sc.describe() << Qt::endl;
    }

    if (!p.isSet(QStringLiteral("no-tasks"))) {
        QVector<bridge::OakridgeTask> tasks;
        QString e;
        if (!client.fetchTasks(&tasks, &e)) {
            err() << "错误: 取任务失败：" << e << Qt::endl;
            return 4;
        }
        if (p.isSet(QStringLiteral("tasks-json"))) {
            QJsonArray arr;
            for (const bridge::OakridgeTask& t : tasks) {
                QJsonObject o;
                o[QStringLiteral("id")] = t.id;
                o[QStringLiteral("title")] = t.title;
                o[QStringLiteral("objective")] = t.objective;
                o[QStringLiteral("action")] = t.action;
                o[QStringLiteral("targets")] = QJsonArray::fromStringList(t.targets);
                o[QStringLiteral("scope_ref")] = t.scopeRef;
                arr.append(o);
            }
            out() << QString::fromUtf8(QJsonDocument(arr).toJson(QJsonDocument::Indented)) << Qt::endl;
        } else {
            out() << "授权任务 " << tasks.size() << " 条：" << Qt::endl;
            for (const bridge::OakridgeTask& t : tasks) {
                out() << "  [" << t.id << "] " << t.action << " | " << t.objective
                      << " | targets=" << t.targets.join(QLatin1Char(','))
                      << " | scope=" << t.scopeRef << Qt::endl;
            }
        }
    }
    return 0;
}
