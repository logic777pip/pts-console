// pts-scope-sign —— 授权范围文件签发工具
//
// 该工具应当在本地离线执行，私钥不离开操作员工位机。
// 签发后 scope 文件不可在应用内编辑；任何改动都会导致验签失败。

#include "core/Crypto.h"
#include "core/Console.h"
#include "core/Scope.h"

#include <QCommandLineParser>
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRandomGenerator>
#include <QTextStream>

#ifdef Q_OS_WIN
#  include <windows.h>
#endif

using namespace pts;

namespace {

using pts::console::out;
using pts::console::err;

int fail(const QString& msg)
{
    err() << "错误: " << msg << Qt::endl;
    return 2;
}

bool readAll(const QString& path, QByteArray* data, QString* error)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        if (error) *error = QStringLiteral("无法读取 %1: %2").arg(path, f.errorString());
        return false;
    }
    *data = f.readAll();
    f.close();
    return true;
}

bool writeAll(const QString& path, const QByteArray& data, QString* error)
{
    QDir().mkpath(QFileInfo(path).absolutePath());
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (error) *error = QStringLiteral("无法写入 %1: %2").arg(path, f.errorString());
        return false;
    }
    const qint64 n = f.write(data);
    f.close();
    if (n != data.size()) {
        if (error) *error = QStringLiteral("写入 %1 不完整").arg(path);
        return false;
    }
    return true;
}

QByteArray loadKey(const QString& path, QString* error)
{
    QByteArray raw;
    if (!readAll(path, &raw, error))
        return {};

    const QByteArray key = QByteArray::fromHex(raw.trimmed());
    if (key.size() < 32) {
        if (error)
            *error = QStringLiteral("密钥文件内容不是合法的十六进制串，或长度不足 32 字节");
        return {};
    }
    return key;
}

int cmdGenerateKey(const QString& path)
{
    QByteArray key(32, '\0');
    auto* rng = QRandomGenerator::system();
    for (int i = 0; i < 32; ++i)
        key[i] = static_cast<char>(rng->bounded(256));

    QString e;
    if (!writeAll(path, QByteArray(key.toHex()) + '\n', &e))
        return fail(e);

    out() << "已生成 256 位密钥: " << QDir::toNativeSeparators(path) << Qt::endl;
    out() << "请设置文件 ACL，仅授权操作员可读。该文件不要入库、不要随便携包分发。" << Qt::endl;
    return 0;
}

int cmdTemplate(const QString& path)
{
    const QDateTime now = QDateTime::currentDateTime();

    QJsonObject targets;
    targets[QStringLiteral("cidrs")] = QJsonArray{ QStringLiteral("10.20.30.0/24") };
    targets[QStringLiteral("domains")] = QJsonArray{ QStringLiteral("app.example.com"),
                                                     QStringLiteral("*.test.example.com") };
    targets[QStringLiteral("urls")] = QJsonArray{ QStringLiteral("https://app.example.com/") };
    targets[QStringLiteral("cloud_accounts")] = QJsonArray{};
    targets[QStringLiteral("llm_endpoints")] = QJsonArray{};
    targets[QStringLiteral("mobile_base_stations")] = QJsonArray{};

    QJsonObject excluded;
    excluded[QStringLiteral("cidrs")] = QJsonArray{ QStringLiteral("10.20.30.240/28") };
    excluded[QStringLiteral("domains")] = QJsonArray{ QStringLiteral("billing.example.com") };
    excluded[QStringLiteral("reason")] = QStringLiteral("生产计费系统不在本次范围");

    QJsonObject issuedBy;
    issuedBy[QStringLiteral("organization")] = QStringLiteral("Example Corp Security");
    issuedBy[QStringLiteral("contact")] = QStringLiteral("security@example.com");
    issuedBy[QStringLiteral("authorization_ref")] = QStringLiteral("AUTH-2026-0000");

    QJsonObject limits;
    limits[QStringLiteral("max_concurrency")] = 2;
    limits[QStringLiteral("max_requests_per_second")] = 5;
    limits[QStringLiteral("max_scan_duration_minutes")] = 120;

    // 自主度：多 agent 无人值守时的收紧旋钮。
    //
    // 只能收紧，不能放松 —— 敏感动作恒需人工确认，硬性禁止恒拒绝，
    // 这里没有任何开关能改变那两条。上面的默认值与"不启用多 agent"
    // 时的行为完全一致，也就是说旧 scope 不改也不会变松。
    QJsonObject autonomy;
    autonomy[QStringLiteral("active_requires_approval")] = false;
    autonomy[QStringLiteral("max_autonomous_actions")] = 300;

    QJsonObject root;
    root[QStringLiteral("scope_version")] = QStringLiteral("1.0");
    root[QStringLiteral("engagement_id")] = QStringLiteral("engagement-YYYY-QN-000");
    root[QStringLiteral("issued_by")] = issuedBy;
    root[QStringLiteral("issued_at")] = now.toString(Qt::ISODate);
    root[QStringLiteral("not_before")] = now.toString(Qt::ISODate);
    root[QStringLiteral("not_after")] = now.addDays(30).toString(Qt::ISODate);
    root[QStringLiteral("targets")] = targets;
    root[QStringLiteral("excluded")] = excluded;
    root[QStringLiteral("autonomy")] = autonomy;

    // 0day 工作仅到审计为止，因此这里不提供任何利用类动作。
    //
    // 不变式：requires_approval 里的每一个动作都必须同时出现在
    // permitted_actions 里。内核先查 permitted，不在里面就直接拒；
    // 只写 requires_approval 而不写 permitted，那条会被静默地变成
    // "永远拒绝"，而不是"需要批准"。
    root[QStringLiteral("permitted_actions")] = QJsonArray{
        QStringLiteral("osint_lookup"),
        QStringLiteral("passive_recon"),
        QStringLiteral("audit_static"),
        QStringLiteral("audit_dependency"),
        QStringLiteral("audit_config"),
        QStringLiteral("audit_cloud_posture"),
        QStringLiteral("active_scan"),
        QStringLiteral("service_fingerprint"),
        QStringLiteral("content_discovery"),
        QStringLiteral("auth_testing"),
        QStringLiteral("credential_use"),
        QStringLiteral("exploit_verification"),
    };

    // 故意不放 write_action / cloud_mutation：这两个会改变目标状态，
    // 需要时由授权方显式加入两个列表。
    root[QStringLiteral("requires_approval")] = QJsonArray{
        QStringLiteral("credential_use"),
        QStringLiteral("exploit_verification"),
    };

    root[QStringLiteral("denied_actions")] = QJsonArray{
        QStringLiteral("denial_of_service"),
        QStringLiteral("data_exfiltration"),
        QStringLiteral("persistence"),
        QStringLiteral("social_engineering"),
        QStringLiteral("physical"),
        QStringLiteral("supply_chain"),
        QStringLiteral("llm_data_extraction"),
        QStringLiteral("destructive_llm_test"),
    };

    root[QStringLiteral("limits")] = limits;

    QString e;
    if (!writeAll(path, QJsonDocument(root).toJson(QJsonDocument::Indented), &e))
        return fail(e);

    out() << "已生成模板: " << QDir::toNativeSeparators(path) << Qt::endl;
    out() << "编辑后执行 --sign 签发。" << Qt::endl;
    return 0;
}

int cmdSign(const QString& inPath, const QString& keyPath, const QString& outPath, const QString& keyId)
{
    QByteArray raw;
    QString e;
    if (!readAll(inPath, &raw, &e))
        return fail(e);

    const QByteArray key = loadKey(keyPath, &e);
    if (key.isEmpty())
        return fail(e);

    QJsonParseError pe{};
    const QJsonDocument doc = QJsonDocument::fromJson(raw, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject())
        return fail(QStringLiteral("输入不是合法 JSON: %1").arg(pe.errorString()));

    QJsonObject root = doc.object();

    // 签名对象必须是原始 body 的 HMAC，先把已有的 signature 剔除
    const QByteArray canonical = Scope::canonicalize(root);
    const QByteArray mac = crypto::hmacSha256(key, canonical);

    QJsonObject sig;
    sig[QStringLiteral("alg")] = QStringLiteral("HMAC-SHA256");
    sig[QStringLiteral("key_id")] = keyId;
    sig[QStringLiteral("value")] = QStringLiteral("hex:") + QString::fromLatin1(mac.toHex());
    root[QStringLiteral("signature")] = sig;

    if (!writeAll(outPath, QJsonDocument(root).toJson(QJsonDocument::Indented), &e))
        return fail(e);

    out() << "已签发: " << QDir::toNativeSeparators(outPath) << Qt::endl;
    out() << "  engagement : " << root.value(QStringLiteral("engagement_id")).toString() << Qt::endl;
    out() << "  有效期     : " << root.value(QStringLiteral("not_before")).toString()
          << " ~ " << root.value(QStringLiteral("not_after")).toString() << Qt::endl;
    out() << "  范围哈希   : " << crypto::toHex(crypto::sha256(canonical)).left(32) << "..." << Qt::endl;
    return 0;
}

int cmdVerify(const QString& scopePath, const QString& keyPath)
{
    QByteArray raw;
    QString e;
    if (!readAll(scopePath, &raw, &e))
        return fail(e);

    const QByteArray key = loadKey(keyPath, &e);
    if (key.isEmpty())
        return fail(e);

    QString loadErr;
    const Scope s = Scope::load(scopePath, key, &loadErr);

    if (!s.loaded) {
        err() << "解析失败: " << loadErr << Qt::endl;
        return 3;
    }
    if (!s.signatureValid) {
        err() << "验签失败: " << s.signatureError << Qt::endl;
        return 4;
    }

    QString windowReason;
    const bool inWindow = s.isWithinTimeWindow(QDateTime::currentDateTime(), &windowReason);

    out() << "验签通过" << Qt::endl;
    out() << "  " << s.describe() << Qt::endl;
    out() << "  时间窗     : " << (inWindow ? "有效" : QStringLiteral("无效 — ") + windowReason) << Qt::endl;
    out() << "  范围哈希   : " << crypto::toHex(s.scopeHash).left(32) << "..." << Qt::endl;
    out() << "  允许动作   : ";
    {
        QStringList names;
        for (ActionClass a : s.permitted)
            names << actionToString(a);
        names.sort();
        out() << names.join(QStringLiteral(", ")) << Qt::endl;
    }
    out() << "  需批准     : ";
    {
        QStringList names;
        for (ActionClass a : s.requiresApproval)
            names << actionToString(a);
        names.sort();
        out() << names.join(QStringLiteral(", ")) << Qt::endl;
    }

    // 不变式检查：requires_approval 里的动作必须同时出现在 permitted_actions 里。
    // 否则内核在 permitted 检查阶段就把它拒了，这条永远不会走到"需要批准"。
    QStringList dangling;
    for (ActionClass a : s.requiresApproval) {
        if (!s.permitted.contains(a))
            dangling << actionToString(a);
    }
    if (!dangling.isEmpty()) {
        dangling.sort();
        out() << Qt::endl;
        out() << "  警告: 以下动作写在 requires_approval 里，但不在 permitted_actions 中："
              << dangling.join(QStringLiteral(", ")) << Qt::endl;
        out() << "        它们会被直接拒绝，而不是进入待批准。"
              << "如需生效，请同时加入 permitted_actions。" << Qt::endl;
    }

    return inWindow ? 0 : 5;
}

} // namespace

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);

#ifdef Q_OS_WIN
    // 同 kernel_selftest：避免中文输出在 GBK 控制台下变成乱码
    pts::console::initUtf8();
#endif

    QCoreApplication::setApplicationName(QStringLiteral("pts-scope-sign"));
    QCoreApplication::setApplicationVersion(QStringLiteral("0.1.0"));

    QCommandLineParser p;
    p.setApplicationDescription(
        QStringLiteral("授权范围文件签发工具。私钥不离开签发机。"));
    p.addHelpOption();
    p.addVersionOption();

    QCommandLineOption optGenKey({QStringLiteral("g"), QStringLiteral("generate-key")},
                                 QStringLiteral("生成 256 位密钥并写入 <file>"), QStringLiteral("file"));
    QCommandLineOption optTemplate({QStringLiteral("t"), QStringLiteral("template")},
                                   QStringLiteral("输出未签名的 scope 模板 <file>"), QStringLiteral("file"));
    QCommandLineOption optSign({QStringLiteral("s"), QStringLiteral("sign")},
                               QStringLiteral("签署 <file>"), QStringLiteral("file"));
    QCommandLineOption optKey({QStringLiteral("k"), QStringLiteral("key")},
                              QStringLiteral("密钥文件"), QStringLiteral("file"));
    QCommandLineOption optOut({QStringLiteral("o"), QStringLiteral("out")},
                              QStringLiteral("输出文件"), QStringLiteral("file"));
    QCommandLineOption optKeyId(QStringLiteral("key-id"),
                                QStringLiteral("密钥标识，写入签名对象"), QStringLiteral("id"),
                                QStringLiteral("operator-key"));
    QCommandLineOption optVerify({QStringLiteral("verify")},
                                 QStringLiteral("校验并显示 scope"), QStringLiteral("file"));

    p.addOption(optGenKey);
    p.addOption(optTemplate);
    p.addOption(optSign);
    p.addOption(optKey);
    p.addOption(optOut);
    p.addOption(optKeyId);
    p.addOption(optVerify);
    
    {
        const int rc = pts::console::parseCommon(p);
        if (rc >= 0)
            return rc;
    }

    if (p.isSet(optGenKey))
        return cmdGenerateKey(p.value(optGenKey));

    if (p.isSet(optTemplate))
        return cmdTemplate(p.value(optTemplate));

    if (p.isSet(optSign)) {
        if (!p.isSet(optKey))
            return fail(QStringLiteral("--sign 需要 --key"));
        const QString outPath = p.isSet(optOut) ? p.value(optOut) : p.value(optSign);
        return cmdSign(p.value(optSign), p.value(optKey), outPath, p.value(optKeyId));
    }

    if (p.isSet(optVerify)) {
        if (!p.isSet(optKey))
            return fail(QStringLiteral("--verify 需要 --key"));
        return cmdVerify(p.value(optVerify), p.value(optKey));
    }

    pts::console::printHelp(p, 1);
    return 1;
}
