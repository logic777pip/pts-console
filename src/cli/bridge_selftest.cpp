// pts-bridge-selftest —— oakridge 本地桥接 + llama.cpp 模型模块的离线自检
//
// 覆盖：
//   * 回环地址判定（有且仅有本机 oakridge）
//   * 配置读写（config/oakridge.json）
//   * 用进程内假 oakridge（QTcpServer，127.0.0.1）做端到端：
//       取 scope → 内核同一口径验签（Scope::load 通过）→ 篡改检出
//       取授权任务 → 字段解析
//       回报结果 → 假服务端收到 POST body
//       错误 token → 401；非回环地址 → 请求一个字节都不发
//   * ModelRegistry：GGUF 头校验、导入、扫描、激活（写 llm.json）、移除
//
// 退出码：0 = 全部通过；1 = 有失败

#include "agent/LlmClient.h"
#include "agent/ModelRegistry.h"
#include "bridge/OakridgeClient.h"
#include "core/AppPaths.h"
#include "core/Crypto.h"
#include "core/Scope.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QTextStream>

#ifdef Q_OS_WIN
#  include <windows.h>
#endif

using namespace pts;

namespace {

QTextStream& out() { static QTextStream s(stdout); return s; }

int g_pass = 0;
int g_fail = 0;

void check(bool ok, const QString& name, const QString& detail = QString())
{
    if (ok) {
        ++g_pass;
        out() << "  PASS  " << name << Qt::endl;
    } else {
        ++g_fail;
        out() << "  FAIL  " << name;
        if (!detail.isEmpty())
            out() << "  <- " << detail;
        out() << Qt::endl;
    }
}

void section(const QString& title)
{
    out() << Qt::endl << "== " << title << Qt::endl;
}

bool writeBytes(const QString& path, const QByteArray& data)
{
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate))
        return false;
    f.write(data);
    f.close();
    return true;
}

class FakeOakridge : public QObject
{
public:
    explicit FakeOakridge(QObject* parent = nullptr) : QObject(parent)
    {
        connect(&m_srv, &QTcpServer::newConnection, this, [this] { onNewConnection(); });
    }

    bool start() { return m_srv.listen(QHostAddress::LocalHost, 0); }
    void stop() { m_srv.close(); }
    quint16 port() const { return m_srv.serverPort(); }

    QString token = QStringLiteral("test-token-123");
    QByteArray scopeResp;
    QByteArray tasksResp;
    int requests = 0;
    int authFail = 0;
    QString lastMethod;
    QString lastPath;
    QByteArray lastBody;
    QString reportPath;
    QByteArray reportBody;

private:
    void onNewConnection()
    {
        while (m_srv.hasPendingConnections()) {
            QTcpSocket* s = m_srv.nextPendingConnection();
            connect(s, &QTcpSocket::readyRead, this, [this, s] { onRead(s); });
            connect(s, &QTcpSocket::disconnected, s, &QObject::deleteLater);
        }
    }

    void onRead(QTcpSocket* s)
    {
        m_bufs[s].append(s->readAll());
        const QByteArray data = m_bufs[s];
        const int he = data.indexOf("\r\n\r\n");
        if (he < 0)
            return;
        const QByteArray head = data.left(he);
        int cl = 0;
        for (const QByteArray& line : head.split('\n')) {
            const QByteArray l = line.trimmed();
            if (l.toLower().startsWith("content-length:"))
                cl = l.mid(15).trimmed().toInt();
        }
        if (data.size() < he + 4 + cl)
            return;
        const QByteArray body = data.mid(he + 4, cl);
        m_bufs.remove(s);
        handle(s, head, body);
    }

    void handle(QTcpSocket* s, const QByteArray& head, const QByteArray& body)
    {
        ++requests;
        const QList<QByteArray> lines = head.split('\n');
        const QList<QByteArray> rl = lines.value(0).trimmed().split(' ');
        lastMethod = QString::fromLatin1(rl.value(0));
        lastPath = QString::fromLatin1(rl.value(1));
        lastBody = body;

        QString tok;
        for (int i = 1; i < lines.size(); ++i) {
            const QByteArray l = lines.at(i).trimmed();
            const int c = l.indexOf(':');
            if (c < 0)
                continue;
            if (l.left(c).trimmed().toLower() == "x-oakridge-token")
                tok = QString::fromUtf8(l.mid(c + 1).trimmed());
        }

        int code = 200;
        QByteArray resp;
        if (tok != token) {
            ++authFail;
            code = 401;
            resp = "{\"ok\":false,\"error\":\"invalid or missing X-Oakridge-Token\"}";
        } else if (lastPath.startsWith(QStringLiteral("/oakridge/v1/scope"))) {
            resp = scopeResp;
        } else if (lastPath.startsWith(QStringLiteral("/oakridge/v1/tasks?"))) {
            resp = tasksResp;
        } else if (lastPath.startsWith(QStringLiteral("/oakridge/v1/tasks/")) && lastPath.endsWith(QStringLiteral("/result"))) {
            reportPath = lastPath;
            reportBody = body;
            resp = "{\"ok\":true}";
        } else {
            code = 404;
            resp = "{\"ok\":false,\"error\":\"not_found\"}";
        }

        QByteArray outBytes = "HTTP/1.1 " + QByteArray::number(code) + " X\r\n"
                              "Content-Type: application/json; charset=utf-8\r\n"
                              "Content-Length: " + QByteArray::number(resp.size()) + "\r\n"
                              "Connection: close\r\n\r\n" + resp;
        s->write(outBytes);
        s->flush();
        s->disconnectFromHost();
    }

    QTcpServer m_srv;
    QHash<QTcpSocket*, QByteArray> m_bufs;
};

QJsonObject makeSignedScope(const QByteArray& key)
{
    const QDateTime now = QDateTime::currentDateTime();
    QJsonObject issuedBy;
    issuedBy[QStringLiteral("organization")] = QStringLiteral("Oakridge Selftest");
    issuedBy[QStringLiteral("contact")] = QStringLiteral("op@example.com");
    issuedBy[QStringLiteral("authorization_ref")] = QStringLiteral("AUTH-TEST");

    QJsonObject targets;
    targets[QStringLiteral("cidrs")] = QJsonArray{ QStringLiteral("10.20.30.0/24") };
    targets[QStringLiteral("domains")] = QJsonArray{ QStringLiteral("app.example.com") };
    targets[QStringLiteral("urls")] = QJsonArray{};
    targets[QStringLiteral("cloud_accounts")] = QJsonArray{};
    targets[QStringLiteral("llm_endpoints")] = QJsonArray{ QStringLiteral("http://127.0.0.1:8080/v1") };
    targets[QStringLiteral("mobile_base_stations")] = QJsonArray{};

    QJsonObject excluded;
    excluded[QStringLiteral("cidrs")] = QJsonArray{};
    excluded[QStringLiteral("domains")] = QJsonArray{};
    excluded[QStringLiteral("reason")] = QStringLiteral("无");

    QJsonObject limits;
    limits[QStringLiteral("max_concurrency")] = 2;
    limits[QStringLiteral("max_requests_per_second")] = 5;
    limits[QStringLiteral("max_scan_duration_minutes")] = 120;

    QJsonObject autonomy;
    autonomy[QStringLiteral("active_requires_approval")] = false;
    autonomy[QStringLiteral("max_autonomous_actions")] = 300;

    QJsonObject scope;
    scope[QStringLiteral("scope_version")] = QStringLiteral("1.0");
    scope[QStringLiteral("engagement_id")] = QStringLiteral("engagement-selftest-1");
    scope[QStringLiteral("issued_by")] = issuedBy;
    scope[QStringLiteral("issued_at")] = now.toString(Qt::ISODate);
    scope[QStringLiteral("not_before")] = now.addSecs(-3600).toString(Qt::ISODate);
    scope[QStringLiteral("not_after")] = now.addDays(7).toString(Qt::ISODate);
    scope[QStringLiteral("targets")] = targets;
    scope[QStringLiteral("excluded")] = excluded;
    scope[QStringLiteral("permitted_actions")] = QJsonArray{ QStringLiteral("osint_lookup"),
                                                             QStringLiteral("passive_recon"),
                                                             QStringLiteral("active_scan"),
                                                             QStringLiteral("service_fingerprint") };
    scope[QStringLiteral("denied_actions")] = QJsonArray{ QStringLiteral("denial_of_service"),
                                                          QStringLiteral("data_exfiltration"),
                                                          QStringLiteral("persistence") };
    scope[QStringLiteral("requires_approval")] = QJsonArray{};
    scope[QStringLiteral("limits")] = limits;
    scope[QStringLiteral("autonomy")] = autonomy;

    const QByteArray canonical = Scope::canonicalize(scope);
    const QByteArray mac = crypto::hmacSha256(key, canonical);
    QJsonObject sig;
    sig[QStringLiteral("alg")] = QStringLiteral("HMAC-SHA256");
    sig[QStringLiteral("key_id")] = QStringLiteral("operator-key");
    sig[QStringLiteral("value")] = QStringLiteral("hex:") + QString::fromLatin1(mac.toHex());
    scope[QStringLiteral("signature")] = sig;
    return scope;
}

} // namespace

int main(int argc, char** argv)
{
#ifdef Q_OS_WIN
    SetConsoleOutputCP(CP_UTF8);
#endif
    QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("pts-bridge-selftest"));

    QTemporaryDir tmp;
    if (!tmp.isValid()) {
        out() << "无法创建临时目录" << Qt::endl;
        return 1;
    }
    AppPaths::setAppDirOverride(tmp.path());

    // ------------------------------------------------------------------ 回环判定
    section(QStringLiteral("回环地址判定（有且仅有本机 oakridge）"));
    check(bridge::OakridgeClient::isLoopbackUrl(QStringLiteral("http://127.0.0.1:8721")),
          QStringLiteral("接受 http://127.0.0.1:8721"));
    check(bridge::OakridgeClient::isLoopbackUrl(QStringLiteral("http://localhost:8721")),
          QStringLiteral("接受 http://localhost:8721"));
    check(bridge::OakridgeClient::isLoopbackUrl(QStringLiteral("http://[::1]:8721")),
          QStringLiteral("接受 http://[::1]:8721"));
    check(bridge::OakridgeClient::isLoopbackUrl(QStringLiteral("http://127.0.0.2:8721")),
          QStringLiteral("接受 127.0.0.0/8 内地址"));
    check(!bridge::OakridgeClient::isLoopbackUrl(QStringLiteral("http://192.168.1.10:8721")),
          QStringLiteral("拒绝局域网地址"));
    check(!bridge::OakridgeClient::isLoopbackUrl(QStringLiteral("http://127.0.0.1.evil.com:8721")),
          QStringLiteral("拒绝 127.0.0.1.evil.com 伪装"));
    check(!bridge::OakridgeClient::isLoopbackUrl(QStringLiteral("https://127.0.0.1:8721")),
          QStringLiteral("拒绝 https（本地接口只走 http）"));
    check(!bridge::OakridgeClient::isLoopbackUrl(QStringLiteral("http://0.0.0.0:8721")),
          QStringLiteral("拒绝 0.0.0.0"));
    check(!bridge::OakridgeClient::isLoopbackUrl(QString()),
          QStringLiteral("拒绝空地址"));

    // ------------------------------------------------------------------ 假 oakridge 端到端
    section(QStringLiteral("oakridge 本地接口端到端（进程内假服务端）"));
    const QByteArray key = QByteArray::fromHex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
    const QJsonObject signedScope = makeSignedScope(key);

    FakeOakridge fake;
    const bool listening = fake.start();
    check(listening, QStringLiteral("假 oakridge 监听 127.0.0.1（随机端口）"));
    if (!listening)
        return 1;

    {
        QJsonObject root;
        root[QStringLiteral("ok")] = true;
        root[QStringLiteral("scope")] = signedScope;
        root[QStringLiteral("engagement_id")] = QStringLiteral("engagement-selftest-1");
        fake.scopeResp = QJsonDocument(root).toJson(QJsonDocument::Compact);

        QJsonObject t1;
        t1[QStringLiteral("id")] = QStringLiteral("red-0001");
        t1[QStringLiteral("title")] = QStringLiteral("对外暴露面扫描");
        t1[QStringLiteral("objective")] = QStringLiteral("评估 10.20.30.0/24 的对外暴露面");
        t1[QStringLiteral("action")] = QStringLiteral("active_scan");
        t1[QStringLiteral("targets")] = QJsonArray{ QStringLiteral("10.20.30.0/24") };
        t1[QStringLiteral("scope_ref")] = QStringLiteral("engagement-selftest-1");
        t1[QStringLiteral("max_steps")] = 6;
        QJsonObject t2 = t1;
        t2[QStringLiteral("id")] = QStringLiteral("red-0002");
        t2[QStringLiteral("title")] = QStringLiteral("服务指纹");
        t2[QStringLiteral("action")] = QStringLiteral("service_fingerprint");
        QJsonObject troot;
        troot[QStringLiteral("ok")] = true;
        troot[QStringLiteral("tasks")] = QJsonArray{ t1, t2 };
        fake.tasksResp = QJsonDocument(troot).toJson(QJsonDocument::Compact);
    }

    bridge::OakridgeConfig cfg;
    cfg.enabled = true;
    cfg.baseUrl = QStringLiteral("http://127.0.0.1:%1").arg(fake.port());
    cfg.token = fake.token;

    // 配置读写
    {
        QString e1, e2;
        const bool saved = bridge::OakridgeConfig::save(cfg, &e1);
        const bridge::OakridgeConfig loaded = bridge::OakridgeConfig::load(&e2);
        check(saved && e1.isEmpty(), QStringLiteral("OakridgeConfig::save 写入 config/oakridge.json"), e1);
        check(loaded.enabled && loaded.baseUrl == cfg.baseUrl && loaded.token == cfg.token,
              QStringLiteral("OakridgeConfig::load 读回一致"), e2);
    }

    bridge::OakridgeClient client;
    client.setConfig(cfg);
    {
        QString why;
        check(client.available(&why), QStringLiteral("本机回环 + token → available"), why);
    }

    // 非回环：一个字节都不发
    {
        const int before = fake.requests;
        bridge::OakridgeClient bad;
        bridge::OakridgeConfig bc = cfg;
        bc.baseUrl = QStringLiteral("http://192.0.2.10:%1").arg(fake.port());
        bad.setConfig(bc);
        QString why, e;
        QVector<bridge::OakridgeTask> tasks;
        const bool avail = bad.available(&why);
        const bool fetched = bad.fetchTasks(&tasks, &e);
        check(!avail, QStringLiteral("非回环 base_url → available 为假"), why);
        check(!fetched && e.contains(QStringLiteral("回环")), QStringLiteral("非回环 → fetchTasks 拒绝并说明原因"), e);
        check(fake.requests == before, QStringLiteral("非回环 → 假服务端收不到任何请求"));
    }

    // fetchScope → 内核口径验签
    {
        QJsonObject scopeObj;
        QString e;
        const bool ok = client.fetchScope(&scopeObj, &e);
        check(ok && scopeObj.value(QStringLiteral("engagement_id")).toString() == QStringLiteral("engagement-selftest-1"),
              QStringLiteral("fetchScope 取到已签名 scope"), e);

        const QString scopePath = QDir(tmp.path()).filePath(QStringLiteral("config/fetched.scope.json"));
        QDir().mkpath(QFileInfo(scopePath).absolutePath());
        writeBytes(scopePath, QJsonDocument(scopeObj).toJson(QJsonDocument::Indented));

        QString loadErr;
        Scope sc = Scope::load(scopePath, key, &loadErr);
        check(sc.signatureValid, QStringLiteral("Scope::load（内核同一口径）验签通过"), sc.signatureError);
        check(sc.engagementId == QStringLiteral("engagement-selftest-1")
                  && sc.cidrs.contains(QStringLiteral("10.20.30.0/24"))
                  && sc.llmEndpoints.contains(QStringLiteral("http://127.0.0.1:8080/v1")),
              QStringLiteral("解析出的 scope 字段正确"));
        check(sc.isWithinTimeWindow(QDateTime::currentDateTime()), QStringLiteral("scope 在时间窗内"));
        check(sc.permitted.contains(ActionClass::ActiveScan), QStringLiteral("permitted_actions 含 active_scan"));

        // 篡改检出：改 engagement_id 后验签必须失败
        QJsonObject tampered = scopeObj;
        tampered[QStringLiteral("engagement_id")] = QStringLiteral("engagement-evil");
        const QString tpath = QDir(tmp.path()).filePath(QStringLiteral("config/tampered.scope.json"));
        writeBytes(tpath, QJsonDocument(tampered).toJson(QJsonDocument::Indented));
        Scope tsc = Scope::load(tpath, key, &loadErr);
        check(!tsc.signatureValid, QStringLiteral("篡改 scope 字段 → 验签失败"));
        // 错误密钥也必须失败
        const QByteArray otherKey(32, '\x11');
        Scope osc = Scope::load(scopePath, otherKey, &loadErr);
        check(!osc.signatureValid, QStringLiteral("错误密钥验签失败"));
    }

    // fetchTasks
    {
        QVector<bridge::OakridgeTask> tasks;
        QString e;
        const bool ok = client.fetchTasks(&tasks, &e);
        check(ok && tasks.size() == 2, QStringLiteral("fetchTasks 取到 2 条任务"), e);
        if (tasks.size() == 2) {
            check(tasks[0].id == QStringLiteral("red-0001")
                      && tasks[0].action == QStringLiteral("active_scan")
                      && tasks[0].targets == QStringList{ QStringLiteral("10.20.30.0/24") }
                      && tasks[0].scopeRef == QStringLiteral("engagement-selftest-1")
                      && tasks[0].maxSteps == 6,
                  QStringLiteral("任务字段解析正确"));
            check(tasks[1].action == QStringLiteral("service_fingerprint"), QStringLiteral("第二条任务 action 正确"));
        }
        check(fake.lastMethod == QStringLiteral("GET")
                  && fake.lastPath == QStringLiteral("/oakridge/v1/tasks?agent=red"),
              QStringLiteral("请求路径为 /oakridge/v1/tasks?agent=red（带 X-Oakridge-Token）"),
              fake.lastPath);
    }

    // 回报结果
    {
        QString e;
        const bool ok = client.reportResult(QStringLiteral("red-0001"), QStringLiteral("done"),
                                            QStringLiteral("扫描完成，发现 2 个开放端口"), &e);
        check(ok, QStringLiteral("reportResult 回报 200"), e);
        check(fake.reportPath == QStringLiteral("/oakridge/v1/tasks/red-0001/result"),
              QStringLiteral("回报路径正确"), fake.reportPath);
        check(fake.lastMethod == QStringLiteral("POST")
                  && fake.reportBody.contains("\"status\":\"done\"")
                  && fake.reportBody.contains(QStringLiteral("扫描完成").toUtf8()),
              QStringLiteral("回报 POST body 含 status 与 summary"), QString::fromUtf8(fake.reportBody));
    }

    // 错误 token → 401
    {
        bridge::OakridgeClient bad;
        bridge::OakridgeConfig bc = cfg;
        bc.token = QStringLiteral("wrong-token");
        bad.setConfig(bc);
        QVector<bridge::OakridgeTask> tasks;
        QString e;
        check(!bad.fetchTasks(&tasks, &e) && e.contains(QStringLiteral("401")),
              QStringLiteral("错误 token → HTTP 401 被拒绝"), e);
    }

    // parseTasks 边界
    {
        QVector<bridge::OakridgeTask> tasks;
        QString e;
        check(!bridge::OakridgeClient::parseTasks(QJsonObject{}, &tasks, &e),
              QStringLiteral("没有 tasks 数组 → 解析失败"));
        QJsonObject root;
        root[QStringLiteral("tasks")] = QJsonArray{ QJsonObject{} };  // 缺 id
        check(bridge::OakridgeClient::parseTasks(root, &tasks, &e) && tasks.isEmpty(),
              QStringLiteral("缺 id 的任务被跳过"));
    }

    fake.stop();

    // ------------------------------------------------------------------ 模型模块
    section(QStringLiteral("llama.cpp 模型模块（ModelRegistry）"));
    {
        const QString gguf = QDir(tmp.path()).filePath(QStringLiteral("qwen2.5-7b-instruct-q4_k_m.gguf"));
        QByteArray bytes("GGUF", 4);
        bytes.append(char(3)); bytes.append(char(0)); bytes.append(char(0)); bytes.append(char(0));
        bytes.append(QByteArray(64, '\0'));
        writeBytes(gguf, bytes);
        const QString fakeGguf = QDir(tmp.path()).filePath(QStringLiteral("fake.gguf"));
        writeBytes(fakeGguf, "not a gguf");

        QString id, e;
        check(!ModelRegistry::importGguf(fakeGguf, QStringLiteral("x"), 4096, 99, 8080, {}, {}, {}, {}, &id, &e),
              QStringLiteral("非 GGUF 文件被拒绝"), e);
        check(ModelRegistry::importGguf(gguf, QStringLiteral("Qwen2.5-7B"), 8192, 99, 8080, {}, {}, {}, {}, &id, &e),
              QStringLiteral("GGUF 导入为模块"), e);
        check(id == QStringLiteral("qwen2.5-7b"), QStringLiteral("模块 id = slug"), id);

        const QVector<ModelModule> mods = ModelRegistry::scan();
        check(mods.size() == 1 && mods.first().ggufValid && mods.first().ggufVersion == 3,
              QStringLiteral("scan 发现模块且 GGUF 头校验通过"));
        check(mods.size() == 1
                  && mods.first().effectiveBaseUrl() == QStringLiteral("http://127.0.0.1:8080/v1")
                  && mods.first().effectiveServedName() == QStringLiteral("qwen2.5-7b-instruct-q4_k_m"),
              QStringLiteral("缺省 base_url / served model 推导正确"));

        check(ModelRegistry::activate(id, &e), QStringLiteral("activate 写入 config/llm.json"), e);
        const LlmSettings s = LlmSettings::load();
        check(s.baseUrl == QStringLiteral("http://127.0.0.1:8080/v1")
                  && s.model == QStringLiteral("qwen2.5-7b-instruct-q4_k_m"),
              QStringLiteral("llm.json 的 base_url/model 与模块一致"));
        check(ModelRegistry::activeId() == id, QStringLiteral("activeId 反查到该模块"));
        check(ModelRegistry::removeModule(id, &e) && ModelRegistry::scan().isEmpty(),
              QStringLiteral("removeModule 移除模块"), e);
        check(QFileInfo::exists(gguf), QStringLiteral("移除模块不删 GGUF 文件"));
    }

    out() << Qt::endl << "pts-bridge-selftest: " << g_pass << "/" << (g_pass + g_fail) << " passed" << Qt::endl;
    return g_fail == 0 ? 0 : 1;
}
