// pts-kernel-selftest —— 授权内核自检
//
// 重点验证"默认拒绝"是否真的成立：
//   · 范围外目标必须被拒
//   · 排除段优先级高于允许段
//   · 未列入 permitted_actions 的动作必须被拒
//   · 硬性禁止类别即使写进 permitted_actions 也必须被拒
//   · 敏感动作必须经过当次批准，且批准不可复用
//   · 解析地址越界必须阻断并撤销令牌
//   · 审计链被篡改必须能检出

#include "core/AppPaths.h"
#include "core/Crypto.h"
#include "core/Kernel.h"
#include "core/Scope.h"
#include "core/TargetMatcher.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryDir>
#include <QTextStream>

#ifdef Q_OS_WIN
#  include <windows.h>
#endif

using namespace pts;

namespace {

int g_pass = 0;
int g_fail = 0;

QTextStream& out() { static QTextStream s(stdout); return s; }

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

QJsonObject makeBody(const QString& engagementId,
                     const QDateTime& notBefore,
                     const QDateTime& notAfter,
                     int maxConcurrency = 8)
{
    QJsonObject targets;
    targets[QStringLiteral("cidrs")] = QJsonArray{
        QStringLiteral("10.20.30.0/24"),
        QStringLiteral("203.0.113.10/32"),
    };
    targets[QStringLiteral("domains")] = QJsonArray{
        QStringLiteral("app.example.com"),
        QStringLiteral("*.test.example.com"),
    };
    targets[QStringLiteral("urls")] = QJsonArray{ QStringLiteral("https://app.example.com/") };

    QJsonObject excluded;
    excluded[QStringLiteral("cidrs")] = QJsonArray{ QStringLiteral("10.20.30.240/28") };
    excluded[QStringLiteral("domains")] = QJsonArray{ QStringLiteral("billing.example.com") };
    excluded[QStringLiteral("reason")] = QStringLiteral("保持范围外");

    QJsonObject issuedBy;
    issuedBy[QStringLiteral("organization")] = QStringLiteral("Selftest Org");
    issuedBy[QStringLiteral("contact")] = QStringLiteral("selftest@example.com");
    issuedBy[QStringLiteral("authorization_ref")] = QStringLiteral("SELFTEST");

    // 注意：故意把 denial_of_service 写进 permitted_actions，
    // 用来验证硬性禁止类别不会被 scope 放开。
    QJsonArray permitted = QJsonArray{
        QStringLiteral("osint_lookup"),
        QStringLiteral("passive_recon"),
        QStringLiteral("audit_static"),
        QStringLiteral("audit_dependency"),
        QStringLiteral("audit_config"),
        QStringLiteral("active_scan"),
        QStringLiteral("service_fingerprint"),
        QStringLiteral("content_discovery"),
        QStringLiteral("auth_testing"),
        QStringLiteral("credential_use"),
        QStringLiteral("exploit_verification"),
        QStringLiteral("denial_of_service"),
    };
    QJsonObject limits;
    limits[QStringLiteral("max_concurrency")] = maxConcurrency;
    limits[QStringLiteral("max_requests_per_second")] = 200;
    limits[QStringLiteral("max_scan_duration_minutes")] = 120;

    QJsonObject root;
    root[QStringLiteral("scope_version")] = QStringLiteral("1.0");
    root[QStringLiteral("engagement_id")] = engagementId;
    root[QStringLiteral("issued_by")] = issuedBy;
    root[QStringLiteral("issued_at")] = QDateTime::currentDateTime().toString(Qt::ISODate);
    root[QStringLiteral("not_before")] = notBefore.toString(Qt::ISODate);
    root[QStringLiteral("not_after")] = notAfter.toString(Qt::ISODate);
    root[QStringLiteral("targets")] = targets;
    root[QStringLiteral("excluded")] = excluded;
    root[QStringLiteral("permitted_actions")] = permitted;
    root[QStringLiteral("denied_actions")] = QJsonArray{
        QStringLiteral("denial_of_service"),
        QStringLiteral("data_exfiltration"),
        QStringLiteral("persistence"),
        QStringLiteral("social_engineering"),
    };
    root[QStringLiteral("requires_approval")] = QJsonArray{
        QStringLiteral("exploit_verification"),
        QStringLiteral("credential_use"),
        QStringLiteral("write_action"),
        QStringLiteral("cloud_mutation"),
    };
    root[QStringLiteral("limits")] = limits;
    return root;
}

bool writeSignedScope(const QString& path, QJsonObject root, const QByteArray& key,
                      bool tamper = false)
{
    const QByteArray canon = Scope::canonicalize(root);
    const QByteArray mac = crypto::hmacSha256(key, canon);

    QJsonObject sig;
    sig[QStringLiteral("alg")] = QStringLiteral("HMAC-SHA256");
    sig[QStringLiteral("key_id")] = QStringLiteral("selftest-key");
    sig[QStringLiteral("value")] = QStringLiteral("hex:")
        + QString::fromLatin1(tamper ? mac.toHex() + "00" : mac.toHex());
    root[QStringLiteral("signature")] = sig;

    QDir().mkpath(QFileInfo(path).absolutePath());
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate))
        return false;
    f.write(QJsonDocument(root).toJson(QJsonDocument::Compact));
    f.close();
    return true;
}

ActionRequest req(const QString& target, ActionClass a, const QString& tool = QStringLiteral("nmap"))
{
    ActionRequest r;
    r.target = target;
    r.action = a;
    r.tool = tool;
    r.args = { QStringLiteral("-sV"), target };
    return r;
}

QString kindName(Decision::Kind k)
{
    switch (k) {
    case Decision::Allow:         return QStringLiteral("Allow");
    case Decision::NeedsApproval: return QStringLiteral("NeedsApproval");
    case Decision::Deny:          return QStringLiteral("Deny");
    }
    return QStringLiteral("?");
}

QString describe(const Decision& d)
{
    return QStringLiteral("%1 rule=%2 reason=%3").arg(kindName(d.kind), d.rule, d.reason);
}

// 断言"被拒绝，且命中指定规则"
void expectDeny(const Decision& d, const QString& rule, const QString& name)
{
    const bool ok = (d.kind == Decision::Deny)
                    && (rule.isEmpty() || d.rule == rule);
    check(ok, name,
          QStringLiteral("实际 %1 rule=%2 reason=%3")
              .arg(kindName(d.kind), d.rule, d.reason));
}

void expectAllow(const Decision& d, const QString& rule, const QString& name)
{
    const bool ok = (d.kind == Decision::Allow)
                    && (rule.isEmpty() || d.rule == rule);
    check(ok, name,
          QStringLiteral("实际 %1 rule=%2 reason=%3")
              .arg(kindName(d.kind), d.rule, d.reason));
}

void expectApproval(const Decision& d, const QString& name)
{
    check(d.kind == Decision::NeedsApproval && !d.pendingId.isEmpty(), name,
          QStringLiteral("实际 %1").arg(kindName(d.kind)));
}

// 申请后立即释放槽位，避免槽位占用串扰后续语义用例
Decision oneShot(Kernel& k, const ActionRequest& r)
{
    const Decision d = k.request(r);
    if (d.kind == Decision::Allow)
        k.complete(d.token.id, true, QStringLiteral("selftest"));
    return d;
}

} // namespace

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);

#ifdef Q_OS_WIN
    // cmd / PowerShell 默认按 OEM 代码页（本机 GBK）解释子进程的字节流，
    // 直接写 UTF-8 会变成乱码。显式把控制台输出代码页切到 UTF-8。
    SetConsoleOutputCP(CP_UTF8);
#endif

    QTemporaryDir tmp;
    if (!tmp.isValid()) {
        out() << "无法创建临时目录" << Qt::endl;
        return 1;
    }
    AppPaths::setAppDirOverride(tmp.path());

    const QByteArray key(32, '\x5a'); // 自检用固定密钥
    const QDateTime now = QDateTime::currentDateTime();

    Kernel kernel;
    QString err;
    if (!kernel.initialize(&err)) {
        out() << "内核初始化失败: " << err << Qt::endl;
        return 1;
    }
    kernel.setActor(QStringLiteral("selftest"));

    // ---------------------------------------------------------------- 密码学原语
    //
    // scope 验签和审计链都建立在这两个原语上。算错了，整个安全模型就是
    // 一层看起来能用的空壳。所以用 NIST / RFC 的官方测试向量实测。
    section(QStringLiteral("密码学原语（NIST / RFC 4231 测试向量）"));

    {
        auto hex = [](const QByteArray& b) { return QString::fromLatin1(b.toHex()); };

        // NIST FIPS 180-4
        struct ShaVec { const char* input; const char* expect; };
        const ShaVec shaVecs[] = {
            { "",
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
            { "abc",
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
            { "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" },
            { "The quick brown fox jumps over the lazy dog",
              "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592" },
        };

        for (const ShaVec& v : shaVecs) {
            const QString got = hex(crypto::sha256(QByteArray(v.input)));
            check(got == QLatin1String(v.expect),
                  QStringLiteral("SHA-256 向量 \"%1\"")
                      .arg(QString::fromLatin1(v.input).left(20)),
                  QStringLiteral("得到 %1").arg(got));
        }

        // 10^6 字节：跨多块 + 长度填充边界
        const QByteArray million(1000000, 'a');
        check(hex(crypto::sha256(million))
                  == QLatin1String("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"),
              QStringLiteral("SHA-256 向量 10^6 × 'a'（多块与填充边界）"));

        // 填充分支的临界点：55/56 是"追加 0x80 后是否正好占满 56 字节"的分界，
        // 63/64/65 跨块边界。这几处是 padding 最容易写错的地方。
        // 期望值由 Python hashlib 独立算出（其空串结果与 NIST 向量一致，已验证）。
        struct PadVec { int len; const char* expect; };
        const PadVec padVecs[] = {
            { 55, "d5e285683cd4efc02d021a5c62014694958901005d6f71e89e0989fac77e4072" },
            { 56, "04c26261370ee7541549d16dee320c723e3fd14671e66a099afe0a377c16888e" },
            { 63, "75220b47218278e656f2013bb8f0c455a25eaf01e86c64924e9d48d89776d6f2" },
            { 64, "7ce100971f64e7001e8fe5a51973ecdfe1ced42befe7ee8d5fd6219506b5393c" },
            { 65, "9537c5fdf120482f7d58d25e9ed583f52c02b4e304ea814db1633ad565aed7e9" },
        };
        for (const PadVec& v : padVecs) {
            const QString got = hex(crypto::sha256(QByteArray(v.len, 'x')));
            check(got == QLatin1String(v.expect),
                  QStringLiteral("SHA-256 填充边界 %1 字节").arg(v.len),
                  QStringLiteral("得到 %1").arg(got));
        }

        // RFC 4231 HMAC-SHA256
        const QByteArray k1(20, '\x0b');
        check(hex(crypto::hmacSha256(k1, "Hi There"))
                  == QLatin1String("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
              QStringLiteral("HMAC-SHA256 RFC4231 TC1"));

        check(hex(crypto::hmacSha256("Jefe", "what do ya want for nothing?"))
                  == QLatin1String("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
              QStringLiteral("HMAC-SHA256 RFC4231 TC2（非块长密钥）"));

        const QByteArray k3(20, '\xaa');
        const QByteArray d3(50, '\xdd');
        check(hex(crypto::hmacSha256(k3, d3))
                  == QLatin1String("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
              QStringLiteral("HMAC-SHA256 RFC4231 TC3"));

        QByteArray k4;
        for (int i = 1; i <= 25; ++i)
            k4.append(static_cast<char>(i));
        const QByteArray d4(50, '\xcd');
        check(hex(crypto::hmacSha256(k4, d4))
                  == QLatin1String("82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
              QStringLiteral("HMAC-SHA256 RFC4231 TC4"));

        // 超过块长（64 字节）的密钥必须先哈希 —— 这一步最容易写错
        const QByteArray k6(131, '\xaa');
        check(hex(crypto::hmacSha256(k6, "Test Using Larger Than Block-Size Key - Hash Key First"))
                  == QLatin1String("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
              QStringLiteral("HMAC-SHA256 RFC4231 TC6（超块长密钥）"));

        check(hex(crypto::hmacSha256(k6,
                  "This is a test using a larger than block-size key and a larger than block-size data. "
                  "The key needs to be hashed before being used by the HMAC algorithm."))
                  == QLatin1String("9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
              QStringLiteral("HMAC-SHA256 RFC4231 TC7（超块长密钥 + 超块长数据）"));

        check(crypto::constantTimeEquals(QByteArray("abc"), QByteArray("abc")),
              QStringLiteral("constantTimeEquals 相同内容为 true"));
        check(!crypto::constantTimeEquals(QByteArray("abc"), QByteArray("abd")),
              QStringLiteral("constantTimeEquals 单字节差异为 false"));
        check(!crypto::constantTimeEquals(QByteArray("abc"), QByteArray("abcd")),
              QStringLiteral("constantTimeEquals 长度不同为 false"));
    }

    // ---------------------------------------------------------------- 范围文件
    section(QStringLiteral("范围文件加载与验签"));

    const QString goodPath = QDir(tmp.path()).filePath(QStringLiteral("scope.good.json"));
    const QString badPath  = QDir(tmp.path()).filePath(QStringLiteral("scope.badsig.json"));
    const QString pastPath = QDir(tmp.path()).filePath(QStringLiteral("scope.expired.json"));
    const QString conPath  = QDir(tmp.path()).filePath(QStringLiteral("scope.concurrency.json"));
    const QString narrowPath = QDir(tmp.path()).filePath(QStringLiteral("scope.narrow.json"));

    check(writeSignedScope(goodPath, makeBody(QStringLiteral("eng-selftest-1"), now.addSecs(-60),
                                             now.addDays(7)), key),
          QStringLiteral("写入签名 scope"));

    check(writeSignedScope(badPath, makeBody(QStringLiteral("eng-selftest-2"), now.addSecs(-60),
                                            now.addDays(7)), key, /*tamper=*/true),
          QStringLiteral("写入签名被破坏的 scope"));

    writeSignedScope(pastPath, makeBody(QStringLiteral("eng-selftest-3"), now.addDays(-30),
                                        now.addDays(-1)), key);

    check(writeSignedScope(conPath, makeBody(QStringLiteral("eng-concurrency"), now.addSecs(-60),
                                             now.addDays(7), /*maxConcurrency=*/2), key),
          QStringLiteral("写入并发上限=2 的 scope"));

    // 窄范围：与主 scope 完全不重叠，用于验证“批准时按当前 scope 重新校验”
    {
        QJsonObject narrowBody = makeBody(QStringLiteral("eng-narrow"), now.addSecs(-60),
                                          now.addDays(7), 8);
        QJsonObject narrowTargets = narrowBody.value(QStringLiteral("targets")).toObject();
        narrowTargets[QStringLiteral("cidrs")] = QJsonArray{ QStringLiteral("192.0.2.0/24") };
        narrowTargets[QStringLiteral("domains")] = QJsonArray{ QStringLiteral("narrow.example.com") };
        narrowBody[QStringLiteral("targets")] = narrowTargets;

        check(writeSignedScope(narrowPath, narrowBody, key),
              QStringLiteral("写入窄范围 scope"));
    }

    check(kernel.isReadOnly(), QStringLiteral("初始状态为只读"));

    err.clear();
    const bool ok = kernel.loadScope(goodPath, key, &err);
    check(ok && kernel.hasValidScope(), QStringLiteral("有效 scope 加载成功"), err);
    check(!kernel.isReadOnly(), QStringLiteral("加载后退出只读模式"));

    {
        Kernel k2;
        k2.initialize(&err);
        QString e2;
        const bool r = k2.loadScope(badPath, key, &e2);
        check(!r && k2.isReadOnly(), QStringLiteral("签名不匹配被拒并降级只读"), e2);
    }
    {
        Kernel k3;
        k3.initialize(&err);
        QString e3;
        const bool r = k3.loadScope(pastPath, key, &e3);
        check(!r && k3.isReadOnly(), QStringLiteral("已过期 scope 被拒"), e3);
    }

    // 只读模式下公开查询仍然可用
    section(QStringLiteral("只读模式行为"));
    {
        Kernel ro;
        ro.initialize(&err);
        expectAllow(ro.request(req(QStringLiteral("8.8.8.8"), ActionClass::OsintLookup)),
                    QString(), QStringLiteral("只读模式下 osint_lookup 放行（纯公开数据）"));
        expectDeny(ro.request(req(QStringLiteral("10.20.30.5"), ActionClass::ActiveScan)),
                   QStringLiteral("read-only"), QStringLiteral("只读模式下 active_scan 被拒"));
        expectDeny(ro.request(req(QStringLiteral("8.8.8.8"), ActionClass::PassiveRecon)),
                   QStringLiteral("read-only"), QStringLiteral("只读模式下目标导向被动情报被拒"));
    }

    // ---------------------------------------------------------------- 目标范围
    section(QStringLiteral("目标范围判定"));

    expectAllow(oneShot(kernel, req(QStringLiteral("10.20.30.15"), ActionClass::ActiveScan)),
                QStringLiteral("cidr:10.20.30.0/24"),
                QStringLiteral("允许段内地址放行"));

    expectDeny(oneShot(kernel, req(QStringLiteral("10.20.30.250"), ActionClass::ActiveScan)),
               QStringLiteral("excluded-cidr:10.20.30.240/28"),
               QStringLiteral("排除段优先级高于允许段"));

    expectDeny(oneShot(kernel, req(QStringLiteral("8.8.8.8"), ActionClass::ActiveScan)),
               QStringLiteral("address-not-listed"),
               QStringLiteral("范围外地址被拒"));

    expectAllow(oneShot(kernel, req(QStringLiteral("203.0.113.10"), ActionClass::ActiveScan)),
                QStringLiteral("cidr:203.0.113.10/32"),
                QStringLiteral("/32 精确地址放行"));

    expectDeny(oneShot(kernel, req(QStringLiteral("203.0.113.11"), ActionClass::ActiveScan)),
               QStringLiteral("address-not-listed"),
               QStringLiteral("/32 相邻地址被拒"));

    // ---------------------------------------------------------------- CIDR 包含
    //
    // 范围：cidrs=[10.20.30.0/24, 203.0.113.10/32]，excluded=[10.20.30.240/28]
    //
    // 这一组守的是一个真实的越权路径：若 CIDR 目标只判断"网络地址在不在
    // 范围内"，则 10.20.30.0/16 会因网络地址 10.20.30.0 命中 /24 而被放行，
    // 而实际扫描面积是授权范围的 256 倍。
    section(QStringLiteral("CIDR 目标的包含关系"));

    expectAllow(oneShot(kernel, req(QStringLiteral("10.20.30.0/25"), ActionClass::ActiveScan)),
                QStringLiteral("cidr-contained:10.20.30.0/24"),
                QStringLiteral("允许段的前半 /25 放行"));

    expectAllow(oneShot(kernel, req(QStringLiteral("10.20.30.128/26"), ActionClass::ActiveScan)),
                QStringLiteral("cidr-contained:10.20.30.0/24"),
                QStringLiteral("允许段内的 /26 放行"));

    expectAllow(oneShot(kernel, req(QStringLiteral("10.20.30.224/28"), ActionClass::ActiveScan)),
                QStringLiteral("cidr-contained:10.20.30.0/24"),
                QStringLiteral("紧邻排除段但不与之重叠的 /28 放行"));

    expectAllow(oneShot(kernel, req(QStringLiteral("203.0.113.10/32"), ActionClass::ActiveScan)),
                QStringLiteral("cidr-contained:203.0.113.10/32"),
                QStringLiteral("/32 与允许段完全一致放行"));

    // 注意：比 /24 更大的网段必然覆盖 10.20.30.240/28 排除段，
    // 而排除重疊检查在包含检查之前，所以这两条命中 excluded-cidr-overlap。
    // 两条拒绝理由都成立；关键是一个都不能放行 —— 修复前 /16 是会被放行的。
    expectDeny(oneShot(kernel, req(QStringLiteral("10.20.30.0/16"), ActionClass::ActiveScan)),
               QStringLiteral("excluded-cidr-overlap:10.20.30.240/28"),
               QStringLiteral("比允许段大得多的 /16 被拒（修复前的越权路径）"));

    expectDeny(oneShot(kernel, req(QStringLiteral("10.20.30.0/23"), ActionClass::ActiveScan)),
               QStringLiteral("excluded-cidr-overlap:10.20.30.240/28"),
               QStringLiteral("仅略微超出的 /23 也被拒"));

    expectDeny(oneShot(kernel, req(QStringLiteral("203.0.113.0/24"), ActionClass::ActiveScan)),
               QStringLiteral("cidr-not-contained"),
               QStringLiteral("把 /32 扩成 /24 被拒"));

    expectDeny(oneShot(kernel, req(QStringLiteral("10.20.30.0/24"), ActionClass::ActiveScan)),
               QStringLiteral("excluded-cidr-overlap:10.20.30.240/28"),
               QStringLiteral("整段 /24 因覆盖排除段被拒"));

    expectDeny(oneShot(kernel, req(QStringLiteral("10.20.30.224/27"), ActionClass::ActiveScan)),
               QStringLiteral("excluded-cidr-overlap:10.20.30.240/28"),
               QStringLiteral("部分重叠排除段的 /27 被拒"));

    expectDeny(oneShot(kernel, req(QStringLiteral("10.20.30.240/28"), ActionClass::ActiveScan)),
               QStringLiteral("excluded-cidr-overlap:10.20.30.240/28"),
               QStringLiteral("与排除段完全相同的 /28 被拒"));

    expectDeny(oneShot(kernel, req(QStringLiteral("10.20.30.0/33"), ActionClass::ActiveScan)),
               QStringLiteral("cidr-invalid"),
               QStringLiteral("前缀长度越界的 CIDR 被拒"));

    section(QStringLiteral("域名与通配符"));

    expectAllow(oneShot(kernel, req(QStringLiteral("app.example.com"), ActionClass::ContentDiscovery)),
                QStringLiteral("domain:app.example.com"),
                QStringLiteral("精确域名放行"));

    expectAllow(oneShot(kernel, req(QStringLiteral("api.test.example.com"), ActionClass::ContentDiscovery)),
                QStringLiteral("domain:*.test.example.com"),
                QStringLiteral("通配符匹配一级子域"));

    expectDeny(oneShot(kernel, req(QStringLiteral("test.example.com"), ActionClass::ContentDiscovery)),
               QStringLiteral("domain-not-listed"),
               QStringLiteral("通配符不匹配裸域"));

    expectDeny(oneShot(kernel, req(QStringLiteral("a.b.test.example.com"), ActionClass::ContentDiscovery)),
               QStringLiteral("domain-not-listed"),
               QStringLiteral("通配符不匹配多级子域"));

    expectDeny(oneShot(kernel, req(QStringLiteral("billing.example.com"), ActionClass::ContentDiscovery)),
               QStringLiteral("excluded-domain:billing.example.com"),
               QStringLiteral("排除域名被拒（排除规则优先于允许规则）"));

    expectDeny(oneShot(kernel, req(QStringLiteral("other.example.org"), ActionClass::ContentDiscovery)),
               QStringLiteral("domain-not-listed"),
               QStringLiteral("未列出的域名被拒"));

    expectDeny(oneShot(kernel, req(QStringLiteral("evil.example.net"), ActionClass::ContentDiscovery)),
               QStringLiteral("domain-not-listed"),
               QStringLiteral("完全不同域名被拒"));

    expectAllow(oneShot(kernel, req(QStringLiteral("APP.Example.COM."), ActionClass::ContentDiscovery)),
                QStringLiteral("domain:app.example.com"),
                QStringLiteral("大小写与尾点归一化"));

    expectDeny(oneShot(kernel, req(QStringLiteral("app.example.com.evil.net"), ActionClass::ContentDiscovery)),
               QStringLiteral("domain-not-listed"),
               QStringLiteral("后缀伪域名被拒（app.example.com.evil.net）"));

    // ---------------------------------------------------------------- 动作授权
    section(QStringLiteral("动作授权"));

    expectDeny(kernel.request(req(QStringLiteral("10.20.30.15"), ActionClass::CloudMutation)),
               QStringLiteral("action-not-permitted"),
               QStringLiteral("未列入 permitted_actions 的动作被拒"));

    expectDeny(kernel.request(req(QStringLiteral("10.20.30.15"), ActionClass::DenialOfService)),
               QStringLiteral("forbidden-tier"),
               QStringLiteral("硬性禁止类别即使写进 permitted 也被拒"));

    expectDeny(kernel.request(req(QStringLiteral("10.20.30.15"), ActionClass::SocialEngineering)),
               QStringLiteral("forbidden-tier"),
               QStringLiteral("社会工程学硬性禁止"));

    expectDeny(kernel.request(req(QStringLiteral("10.20.30.15"), ActionClass::DataExfiltration)),
               QStringLiteral("forbidden-tier"),
               QStringLiteral("数据外带硬性禁止"));

    expectDeny(kernel.request(req(QStringLiteral("10.20.30.15"), ActionClass::Unknown)),
               QStringLiteral("unknown-action"),
               QStringLiteral("未识别动作默认拒绝"));

    // ---------------------------------------------------------------- 二次确认
    section(QStringLiteral("敏感动作二次确认"));

    Decision pend = kernel.request(req(QStringLiteral("10.20.30.15"), ActionClass::CredentialUse,
                                       QStringLiteral("hashcat")));
    expectApproval(pend, QStringLiteral("credential_use 进入待批准"));
    check(kernel.pendingApprovals().size() == 1, QStringLiteral("待批准队列有 1 条"));

    const QString pid = pend.pendingId;
    Decision app1 = kernel.approve(pid, QStringLiteral("alice"));
    // 审计里的 rule 仍然记命中的目标规则，"经过人工批准"这件事
    // 由 approval_required / approved_by 两个字段体现，不占用 rule。
    expectAllow(app1, QStringLiteral("cidr:10.20.30.0/24"),
                QStringLiteral("批准后签发令牌"));
    check(app1.token.approvedBy == QStringLiteral("alice"),
          QStringLiteral("令牌记录了批准人"));

    expectDeny(kernel.approve(pid, QStringLiteral("alice")),
               QStringLiteral("no-such-pending"),
               QStringLiteral("同一批准请求不可复用"));

    {
        // 同一动作再次请求必须产生全新批准 ID，不能命中去重
        const Decision p3 = kernel.request(req(QStringLiteral("10.20.30.15"),
                                               ActionClass::CredentialUse,
                                               QStringLiteral("hashcat")));
        expectApproval(p3, QStringLiteral("相同动作再次请求仍生成新的待批准"));
        check(p3.pendingId != pid, QStringLiteral("批准 ID 不复用"));
    }

    {
        const Decision p2 = kernel.request(req(QStringLiteral("10.20.30.15"),
                                               ActionClass::ExploitVerification));
        expectApproval(p2, QStringLiteral("exploit_verification 进入待批准"));
        check(kernel.reject(p2.pendingId, QStringLiteral("alice"), QStringLiteral("时间窗不合适")),
              QStringLiteral("操作员可拒绝待批准请求"));
        expectDeny(kernel.approve(p2.pendingId, QStringLiteral("alice")),
                   QStringLiteral("no-such-pending"),
                   QStringLiteral("被拒绝的请求不能被批准"));
    }

    // 范围外的敏感动作直接拒绝，不进入待批准（避免用待批准探测范围）
    expectDeny(oneShot(kernel, req(QStringLiteral("8.8.8.8"), ActionClass::CredentialUse)),
               QStringLiteral("address-not-listed"),
               QStringLiteral("范围外的敏感动作直接拒绝"));

    // 卸载 scope 应当同时作废未决的待批准请求 ——
    // 授权被撤回后，之前攒下的批准请求不应留在队列里等着被点“同意”
    {
        Kernel k4;
        k4.initialize(&err);
        k4.loadScope(goodPath, key, &err);
        const Decision p = k4.request(req(QStringLiteral("10.20.30.15"), ActionClass::CredentialUse));
        expectApproval(p, QStringLiteral("预置：待批准已生成"));
        k4.unloadScope(QStringLiteral("测试：批准前卸载范围"));
        check(k4.pendingApprovals().isEmpty(),
              QStringLiteral("卸载范围同时清空待批准队列"));
        expectDeny(k4.approve(p.pendingId, QStringLiteral("alice")),
                   QStringLiteral("no-such-pending"),
                   QStringLiteral("卸载范围后的批准请求不可用"));
    }

    // 批准时必须重新校验范围：待批准期间换成不重叠的窄范围，目标应被判出界
    {
        Kernel k5;
        k5.initialize(&err);
        k5.loadScope(goodPath, key, &err);

        const Decision p = k5.request(req(QStringLiteral("10.20.30.15"), ActionClass::CredentialUse));
        expectApproval(p, QStringLiteral("预置：在宽范围下生成待批准"));

        QString e5;
        check(k5.loadScope(narrowPath, key, &e5),
              QStringLiteral("预置：切换到不重叠的窄范围"), e5);

        expectDeny(k5.approve(p.pendingId, QStringLiteral("alice")),
                   QStringLiteral("address-not-listed"),
                   QStringLiteral("批准时按当前 scope 重新校验，目标越界即拒绝"));
    }

    // ---------------------------------------------------------------- 执行前校验
    section(QStringLiteral("执行前解析地址二次校验"));

    {
        const Decision d = kernel.request(req(QStringLiteral("app.example.com"), ActionClass::ServiceFingerprint));
        expectAllow(d, QString(), QStringLiteral("预置：申请令牌成功"));
        if (d.kind == Decision::Allow) {
            const QList<QHostAddress> good{ QHostAddress(QStringLiteral("10.20.30.50")) };
            expectAllow(kernel.validateExecution(d.token, good),
                        QStringLiteral("pre-exec-check-ok"),
                        QStringLiteral("解析地址在范围内 → 通过"));
            kernel.complete(d.token.id, true);
        }
    }
    {
        const Decision d = kernel.request(req(QStringLiteral("app.example.com"), ActionClass::ServiceFingerprint));
        if (d.kind == Decision::Allow) {
            // 模拟 DNS 重绑定：域名在范围内，但解析出了一个范围外地址
            const QList<QHostAddress> bad{
                QHostAddress(QStringLiteral("10.20.30.50")),
                QHostAddress(QStringLiteral("198.51.100.7")),
            };
            expectDeny(kernel.validateExecution(d.token, bad),
                       QStringLiteral("resolved-out-of-scope"),
                       QStringLiteral("解析地址越界 → 阻断"));
            expectDeny(kernel.validateExecution(d.token, bad),
                       QStringLiteral("token-not-active"),
                       QStringLiteral("越界后令牌被撤销，不可再用"));
        } else {
            check(false, QStringLiteral("预置失败：未能申请到令牌"), describe(d));
        }
    }
    {
        // 解析到排除段同样必须阻断
        const Decision d = kernel.request(req(QStringLiteral("app.example.com"), ActionClass::ServiceFingerprint));
        if (d.kind == Decision::Allow) {
            const QList<QHostAddress> excluded{ QHostAddress(QStringLiteral("10.20.30.245")) };
            expectDeny(kernel.validateExecution(d.token, excluded),
                       QStringLiteral("resolved-out-of-scope"),
                       QStringLiteral("解析到排除段被阻断"));
            kernel.complete(d.token.id, true);
        }
    }

    // ---------------------------------------------------------------- 并发
    section(QStringLiteral("并发上限"));

    {
        Kernel kc;
        kc.initialize(&err);
        check(kc.loadScope(conPath, key, &err), QStringLiteral("加载并发上限=2 的 scope"), err);
        check(kc.maxConcurrency() == 2, QStringLiteral("并发上限读取为 2"));

        const Decision a = kc.request(req(QStringLiteral("10.20.30.11"), ActionClass::ActiveScan));
        const Decision b = kc.request(req(QStringLiteral("10.20.30.12"), ActionClass::ActiveScan));
        const Decision c = kc.request(req(QStringLiteral("10.20.30.13"), ActionClass::ActiveScan));

        check(a.kind == Decision::Allow && b.kind == Decision::Allow,
              QStringLiteral("上限 2：前两个放行"));
        expectDeny(c, QStringLiteral("concurrency-limit"), QStringLiteral("第三个被拒"));

        kc.complete(a.token.id, true);
        expectAllow(kc.request(req(QStringLiteral("10.20.30.14"), ActionClass::ActiveScan)),
                    QString(), QStringLiteral("释放槽位后可继续"));
    }

    // ---------------------------------------------------------------- 审计链
    section(QStringLiteral("审计链"));

    {
        QString aerr;
        const bool okChain = kernel.audit()->verify(&aerr, nullptr);
        check(okChain, QStringLiteral("审计链完整"), aerr);
    }

    out() << "  审计记录数: " << kernel.audit()->lastSeq() << Qt::endl;

    {
        const QString auditFile = kernel.audit()->filePath();
        QFile f(auditFile);
        f.open(QIODevice::ReadOnly);
        QByteArray data = f.readAll();
        f.close();

        // 改动一条记录的内容，但保持 JSON 结构合法 ——
        // 这样能确认检出的是"哈希不符"，而不是"解析失败"。
        const QByteArray needle = "\"decision\":\"deny\"";
        const int pos = data.indexOf(needle);
        if (pos > 0) {
            // 落在 "deny" 的 'y' 上
            data[pos + needle.size() - 2] = 'z';

            QFile w(auditFile);
            w.open(QIODevice::WriteOnly | QIODevice::Truncate);
            w.write(data);
            w.close();

            QString terr;
            quint64 bad = 0;
            const bool detected = !kernel.audit()->verify(&terr, &bad);
            check(detected, QStringLiteral("审计记录被篡改可检出"),
                  QStringLiteral("未能检出"));
            if (detected)
                out() << "  检出位置: seq=" << bad << " (" << terr << ")" << Qt::endl;
        } else {
            check(false, QStringLiteral("无法构造篡改样本"));
        }
    }

    // ---------------------------------------------------------------- 急停
    section(QStringLiteral("急停与锁定"));

    {
        Kernel ks;
        ks.initialize(&err);
        ks.loadScope(goodPath, key, &err);

        expectAllow(ks.request(req(QStringLiteral("10.20.30.90"), ActionClass::ActiveScan)),
                    QString(), QStringLiteral("预置：急停前可放行"));

        ks.engageKillSwitch(QStringLiteral("alice"), QStringLiteral("自检触发"));
        check(ks.isLocked(), QStringLiteral("急停后进入锁定"));

        expectDeny(ks.request(req(QStringLiteral("10.20.30.91"), ActionClass::ActiveScan)),
                   QStringLiteral("locked"), QStringLiteral("锁定后范围内目标也被拒"));
        expectDeny(ks.request(req(QStringLiteral("8.8.8.8"), ActionClass::OsintLookup)),
                   QStringLiteral("locked"), QStringLiteral("锁定后只读查询也被拒"));

        check(ks.activeCount() == 0, QStringLiteral("急停撤销全部活动令牌"));

        // 解除锁定必须重新验签 scope
        QString relErr;
        check(!ks.releaseKillSwitch(QStringLiteral("alice"), QByteArray(32, '\x11'),
                                    goodPath, &relErr),
              QStringLiteral("错误密钥无法解除锁定"));
        check(ks.isLocked(), QStringLiteral("解除失败后仍保持锁定"));

        check(ks.releaseKillSwitch(QStringLiteral("alice"), key, goodPath, &relErr),
              QStringLiteral("验签通过后解除锁定"), relErr);
        check(!ks.isLocked(), QStringLiteral("锁定已解除"));
        check(ks.isReadOnly(), QStringLiteral("解除锁定后仍为只读，需重新加载范围"));
        expectDeny(ks.request(req(QStringLiteral("10.20.30.92"), ActionClass::ActiveScan)),
                   QStringLiteral("read-only"),
                   QStringLiteral("解除后未加载范围前仍拒绝"));

        check(ks.loadScope(goodPath, key, &relErr), QStringLiteral("重新加载范围成功"), relErr);
        expectAllow(ks.request(req(QStringLiteral("10.20.30.93"), ActionClass::ActiveScan)),
                    QString(), QStringLiteral("重新加载后恢复放行"));
    }

    // 锁定状态必须跨进程重启保留，否则重启即可绕过急停
    {
        Kernel k;
        k.initialize(&err);
        k.loadScope(goodPath, key, &err);
        k.engageKillSwitch(QStringLiteral("alice"), QStringLiteral("持久化自检"));
    }
    {
        Kernel k2;
        k2.initialize(&err);
        check(k2.isLocked(), QStringLiteral("锁定状态在重新初始化后仍保留（重启不可绕过）"));
        check(k2.lockReason().contains(QStringLiteral("持久化自检")),
              QStringLiteral("锁定原因被保留"));
    }

    // ---------------------------------------------------------------- 汇总
    out() << Qt::endl
          << "----------------------------------------" << Qt::endl
          << "  通过 " << g_pass << "   失败 " << g_fail << Qt::endl
          << "----------------------------------------" << Qt::endl;

    return g_fail == 0 ? 0 : 1;
}
