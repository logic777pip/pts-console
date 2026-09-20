#include "core/Scope.h"

#include "core/Crypto.h"
#include "core/TargetMatcher.h"

#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QJsonValue>

#include <algorithm>
#include <cmath>

namespace pts {

// ------------------------------------------------------------------ 动作分类表

namespace {

struct ActionInfo {
    ActionClass cls;
    const char* name;
    ActionTier tier;
};

const ActionInfo kActions[] = {
    { ActionClass::OsintLookup,        "osint_lookup",        ActionTier::ReadOnly  },
    { ActionClass::PassiveRecon,       "passive_recon",       ActionTier::ReadOnly  },

    { ActionClass::AuditStatic,        "audit_static",        ActionTier::ReadOnly  },
    { ActionClass::AuditDependency,    "audit_dependency",    ActionTier::ReadOnly  },
    { ActionClass::AuditConfig,        "audit_config",        ActionTier::ReadOnly  },
    { ActionClass::AuditCloudPosture,  "audit_cloud_posture", ActionTier::ReadOnly  },
    { ActionClass::WorkspaceWrite,     "workspace_write",     ActionTier::ReadOnly  },

    { ActionClass::ActiveScan,         "active_scan",         ActionTier::Active    },
    { ActionClass::ServiceFingerprint, "service_fingerprint", ActionTier::Active    },
    { ActionClass::ContentDiscovery,   "content_discovery",   ActionTier::Active    },
    { ActionClass::AuthTesting,        "auth_testing",        ActionTier::Active    },

    // 探测未归类工具要执行一个我们还没说清它能干什么的二进制，
    // 所以即使只是 `--help` 也归敏感档：执行未知程序的权限决定，
    // 不应该因为"只是看一眼帮助"而被降级成自动放行。
    { ActionClass::ToolProbe,          "tool_probe",          ActionTier::Sensitive },

    { ActionClass::ExploitVerification,"exploit_verification",ActionTier::Sensitive },
    { ActionClass::CredentialUse,      "credential_use",      ActionTier::Sensitive },
    { ActionClass::WriteAction,        "write_action",        ActionTier::Sensitive },
    { ActionClass::CloudMutation,      "cloud_mutation",      ActionTier::Sensitive },

    { ActionClass::DenialOfService,    "denial_of_service",   ActionTier::Forbidden },
    { ActionClass::DataExfiltration,   "data_exfiltration",   ActionTier::Forbidden },
    { ActionClass::Persistence,        "persistence",         ActionTier::Forbidden },
    { ActionClass::SocialEngineering,  "social_engineering",  ActionTier::Forbidden },
    { ActionClass::Physical,           "physical",            ActionTier::Forbidden },
    { ActionClass::SupplyChain,        "supply_chain",        ActionTier::Forbidden },
    { ActionClass::LlmDataExtraction,  "llm_data_extraction", ActionTier::Forbidden },
    { ActionClass::DestructiveLlmTest, "destructive_llm_test",ActionTier::Forbidden },
};

const ActionInfo* findAction(ActionClass a)
{
    for (const ActionInfo& i : kActions) {
        if (i.cls == a)
            return &i;
    }
    return nullptr;
}

} // namespace

QString actionToString(ActionClass a)
{
    const ActionInfo* i = findAction(a);
    return i ? QString::fromLatin1(i->name) : QStringLiteral("unknown");
}

ActionClass actionFromString(const QString& s)
{
    const QString key = s.trimmed().toLower();
    for (const ActionInfo& i : kActions) {
        if (key == QLatin1String(i.name))
            return i.cls;
    }
    // 未识别的动作名一律归为 Unknown -> 永不授权
    return ActionClass::Unknown;
}

ActionTier actionTier(ActionClass a)
{
    const ActionInfo* i = findAction(a);
    return i ? i->tier : ActionTier::Forbidden;
}

bool actionNeedsScopeGrant(ActionClass a)
{
    switch (a) {
    // 公开数据源查询与本地文件分析不接触目标，不需 scope
    case ActionClass::OsintLookup:
    case ActionClass::AuditStatic:
    case ActionClass::AuditDependency:
    case ActionClass::AuditConfig:

    // 这两个的"目标"是本机上的东西，不是委托资产：
    //   WorkspaceWrite 写的是沙箱里的路径
    //   ToolProbe     探测的是 tools/ 里的二进制
    // 拿它们去过 targetAllowed() 永远会失败，因为工作区路径和本地工具
    // 本来就不在 scope 的目标清单里。
    //
    // 注意这不等于放宽：WorkspaceWrite 的把关点是 AppPaths::resolveInWorkspace()
    // 的路径检查，ToolProbe 仍然要过敏感档与逐条人工确认。
    case ActionClass::WorkspaceWrite:
    case ActionClass::ToolProbe:
        return false;
    default:
        return true;
    }
}

// ------------------------------------------------------------------ 规范化序列化

namespace {

void appendJsonString(const QString& s, QByteArray& out)
{
    out += '"';
    const QByteArray utf8 = s.toUtf8();
    for (char c : utf8) {
        const auto uc = static_cast<unsigned char>(c);
        switch (c) {
        case '"':  out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b";  break;
        case '\f': out += "\\f";  break;
        case '\n': out += "\\n";  break;
        case '\r': out += "\\r";  break;
        case '\t': out += "\\t";  break;
        default:
            if (uc < 0x20) {
                out += "\\u";
                static const char* hex = "0123456789abcdef";
                out += hex[(uc >> 4) & 0xf];
                out += hex[uc & 0xf];
            } else {
                out += c;
            }
        }
    }
    out += '"';
}

void appendCanonical(const QJsonValue& v, QByteArray& out)
{
    switch (v.type()) {
    case QJsonValue::Null:
        out += "null";
        break;
    case QJsonValue::Bool:
        out += v.toBool() ? "true" : "false";
        break;
    case QJsonValue::Double: {
        const double d = v.toDouble();
        if (std::isfinite(d) && d == std::floor(d) && std::abs(d) < 9.0e15) {
            // 整数值按整数输出，避免出现 2.0 / 2e0 之类的差异
            out += QByteArray::number(static_cast<qint64>(d));
        } else {
            out += QByteArray::number(d, 'g', 17);
        }
        break;
    }
    case QJsonValue::String:
        appendJsonString(v.toString(), out);
        break;
    case QJsonValue::Array: {
        out += '[';
        const QJsonArray arr = v.toArray();
        for (int i = 0; i < arr.size(); ++i) {
            if (i)
                out += ',';
            appendCanonical(arr.at(i), out);
        }
        out += ']';
        break;
    }
    case QJsonValue::Object: {
        const QJsonObject obj = v.toObject();
        QStringList keys = obj.keys();
        std::sort(keys.begin(), keys.end());
        out += '{';
        bool first = true;
        for (const QString& k : keys) {
            if (!first)
                out += ',';
            first = false;
            appendJsonString(k, out);
            out += ':';
            appendCanonical(obj.value(k), out);
        }
        out += '}';
        break;
    }
    default:
        out += "null";
        break;
    }
}

QDateTime parseIso(const QString& s)
{
    return QDateTime::fromString(s, Qt::ISODate);
}

QSet<ActionClass> parseActions(const QJsonObject& root, const char* key)
{
    QSet<ActionClass> out;
    const QJsonArray arr = root.value(QLatin1String(key)).toArray();
    for (const QJsonValue& v : arr) {
        const ActionClass a = actionFromString(v.toString());
        // 未识别的动作名直接丢弃 —— 也就是永远拿不到权限
        if (a != ActionClass::Unknown)
            out.insert(a);
    }
    return out;
}

QStringList parseStringList(const QJsonObject& root, const char* key)
{
    QStringList out;
    const QJsonArray arr = root.value(QLatin1String(key)).toArray();
    for (const QJsonValue& v : arr) {
        const QString s = v.toString().trimmed();
        if (!s.isEmpty())
            out.append(s);
    }
    return out;
}

} // namespace

QByteArray Scope::canonicalize(const QJsonObject& root)
{
    QJsonObject body = root;
    body.remove(QStringLiteral("signature"));
    QByteArray out;
    appendCanonical(QJsonValue(body), out);
    return out;
}

// ------------------------------------------------------------------ 加载与验签

Scope Scope::load(const QString& path, const QByteArray& hmacKey, QString* err)
{
    Scope s;

    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        s.loadError = QStringLiteral("无法读取 scope 文件: %1").arg(f.errorString());
        if (err) *err = s.loadError;
        return s;
    }
    const QByteArray raw = f.readAll();
    f.close();

    QJsonParseError pe{};
    const QJsonDocument doc = QJsonDocument::fromJson(raw, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        s.loadError = QStringLiteral("scope 文件不是合法 JSON: %1 (offset %2)")
                          .arg(pe.errorString()).arg(pe.offset);
        if (err) *err = s.loadError;
        return s;
    }

    s.loaded = true;
    const QJsonObject root = doc.object();

    s.canonicalBytes = canonicalize(root);
    s.scopeHash = crypto::sha256(s.canonicalBytes);

    s.scopeVersion     = root.value(QStringLiteral("scope_version")).toString();
    s.engagementId     = root.value(QStringLiteral("engagement_id")).toString();

    const QJsonObject issuedBy = root.value(QStringLiteral("issued_by")).toObject();
    s.org              = issuedBy.value(QStringLiteral("organization")).toString();
    s.contact          = issuedBy.value(QStringLiteral("contact")).toString();
    s.authorizationRef = issuedBy.value(QStringLiteral("authorization_ref")).toString();

    s.issuedAt  = parseIso(root.value(QStringLiteral("issued_at")).toString());
    s.notBefore = parseIso(root.value(QStringLiteral("not_before")).toString());
    s.notAfter  = parseIso(root.value(QStringLiteral("not_after")).toString());

    const QJsonObject targets  = root.value(QStringLiteral("targets")).toObject();
    s.cidrs            = parseStringList(targets, "cidrs");
    s.domains          = parseStringList(targets, "domains");
    s.urls             = parseStringList(targets, "urls");
    s.cloudAccounts    = parseStringList(targets, "cloud_accounts");
    s.llmEndpoints     = parseStringList(targets, "llm_endpoints");
    s.mobileBaseStations = parseStringList(targets, "mobile_base_stations");

    const QJsonObject excluded = root.value(QStringLiteral("excluded")).toObject();
    s.excludedCidrs   = parseStringList(excluded, "cidrs");
    s.excludedDomains = parseStringList(excluded, "domains");
    s.excludedReason  = excluded.value(QStringLiteral("reason")).toString();

    s.permitted        = parseActions(root, "permitted_actions");
    s.denied           = parseActions(root, "denied_actions");
    s.requiresApproval = parseActions(root, "requires_approval");

    const QJsonObject limits = root.value(QStringLiteral("limits")).toObject();
    s.limits.maxConcurrency          = limits.value(QStringLiteral("max_concurrency")).toInt(2);
    s.limits.maxRequestsPerSecond    = limits.value(QStringLiteral("max_requests_per_second")).toInt(5);
    s.limits.maxScanDurationMinutes  = limits.value(QStringLiteral("max_scan_duration_minutes")).toInt(120);
    // 上限收敛，防止 scope 里写一个不合理的大值
    s.limits.maxConcurrency = qBound(1, s.limits.maxConcurrency, 8);
    s.limits.maxRequestsPerSecond = qBound(1, s.limits.maxRequestsPerSecond, 100);

    // 自主度。缺省值 = 不启用多 agent 自主运行时的既有行为，
    // 也就是说：旧的 scope 文件不需要改，行为不变。
    const QJsonObject autonomy = root.value(QStringLiteral("autonomy")).toObject();
    s.autonomy.activeRequiresApproval =
        autonomy.value(QStringLiteral("active_requires_approval")).toBool(false);
    s.autonomy.maxAutonomousActions =
        autonomy.value(QStringLiteral("max_autonomous_actions")).toInt(300);
    s.autonomy.maxAutonomousActions =
        qBound(0, s.autonomy.maxAutonomousActions, 100000);

    // 基本完整性
    if (s.engagementId.isEmpty() || s.org.isEmpty()) {
        s.signatureValid = false;
        s.signatureError = QStringLiteral("缺少 engagement_id 或 issued_by.organization");
        if (err) *err = s.signatureError;
        return s;
    }
    if (!s.notBefore.isValid() || !s.notAfter.isValid()) {
        s.signatureValid = false;
        s.signatureError = QStringLiteral("时间窗字段缺失或格式非法（需 ISO 8601 含时区）");
        if (err) *err = s.signatureError;
        return s;
    }

    // 验签
    const QJsonObject sig = root.value(QStringLiteral("signature")).toObject();
    const QString alg = sig.value(QStringLiteral("alg")).toString();
    const QString value = sig.value(QStringLiteral("value")).toString();

    if (alg.compare(QLatin1String("HMAC-SHA256"), Qt::CaseInsensitive) != 0) {
        s.signatureValid = false;
        s.signatureError = QStringLiteral("不支持的签名算法: %1").arg(alg);
        if (err) *err = s.signatureError;
        return s;
    }

    QByteArray provided;
    if (value.startsWith(QLatin1String("base64:")))
        provided = QByteArray::fromBase64(value.mid(7).toLatin1());
    else if (value.startsWith(QLatin1String("hex:")))
        provided = QByteArray::fromHex(value.mid(4).toLatin1());
    else
        provided = QByteArray::fromHex(value.toLatin1());

    const QByteArray expected = crypto::hmacSha256(hmacKey, s.canonicalBytes);

    if (!crypto::constantTimeEquals(expected, provided)) {
        s.signatureValid = false;
        s.signatureError = QStringLiteral("签名不匹配：文件可能被修改，或使用了错误的密钥");
        if (err) *err = s.signatureError;
        return s;
    }

    s.signatureValid = true;
    return s;
}

// ------------------------------------------------------------------ 判定

bool Scope::isWithinTimeWindow(const QDateTime& now, QString* reason) const
{
    if (!notBefore.isValid() || !notAfter.isValid()) {
        if (reason) *reason = QStringLiteral("时间窗未定义");
        return false;
    }
    if (now < notBefore) {
        if (reason) *reason = QStringLiteral("授权尚未生效，生效时间 %1").arg(notBefore.toString(Qt::ISODate));
        return false;
    }
    if (now > notAfter) {
        if (reason) *reason = QStringLiteral("授权已过期，截止时间 %1").arg(notAfter.toString(Qt::ISODate));
        return false;
    }
    return true;
}

bool Scope::targetAllowed(const QString& hostOrIp, QString* rule) const
{
    const ParsedTarget t = parseTarget(hostOrIp);
    if (t.kind == TargetKind::Invalid) {
        if (rule) *rule = QStringLiteral("target-invalid");
        return false;
    }

    // 域名 / URL 走域名规则
    if (t.kind == TargetKind::Domain || t.kind == TargetKind::Url) {
        const QString h = t.host;

        for (const QString& ex : excludedDomains) {
            if (domainMatches(ex, h)) {
                if (rule) *rule = QStringLiteral("excluded-domain:%1").arg(ex);
                return false;
            }
        }
        for (const QString& d : domains) {
            if (domainMatches(d, h)) {
                if (rule) *rule = QStringLiteral("domain:%1").arg(d);
                return true;
            }
        }
        if (rule) *rule = QStringLiteral("domain-not-listed");
        return false;
    }

    // CIDR 目标：必须被某个允许段**完整包含**，且不与任何排除段重叠。
    //
    // 这里不能退化成"只查网络地址在不在范围内"：
    // 范围是 10.20.30.0/24、目标是 10.20.30.0/16 时，网络地址确实是
    // 10.20.30.0，但实际覆盖面积大 256 倍。这是真实的越权路径。
    if (t.kind == TargetKind::Cidr) {
        QString perr;
        const IpRange inner = parseCidr(t.cidr, &perr);
        if (!inner.valid) {
            if (rule) *rule = QStringLiteral("cidr-invalid");
            return false;
        }

        // 排除段优先：只要有任何重叠就拒
        for (const QString& ex : excludedCidrs) {
            const IpRange exRange = parseCidr(ex);
            if (exRange.valid && cidrOverlaps(exRange, inner)) {
                if (rule) *rule = QStringLiteral("excluded-cidr-overlap:%1").arg(ex);
                return false;
            }
        }

        for (const QString& c : cidrs) {
            const IpRange allowed = parseCidr(c);
            if (allowed.valid && cidrContainsRange(allowed, inner)) {
                if (rule) *rule = QStringLiteral("cidr-contained:%1").arg(c);
                return true;
            }
        }

        if (rule) *rule = QStringLiteral("cidr-not-contained");
        return false;
    }

    // 单地址目标：走网段包含判断
    QHostAddress addr;
    if (t.kind == TargetKind::IpAddress)
        addr = t.address;

    if (addr.isNull()) {
        if (rule) *rule = QStringLiteral("address-unparsable");
        return false;
    }

    for (const QString& ex : excludedCidrs) {
        QString e;
        if (cidrContains(ex, addr, &e)) {
            if (rule) *rule = QStringLiteral("excluded-cidr:%1").arg(ex);
            return false;
        }
    }
    for (const QString& c : cidrs) {
        QString e;
        if (cidrContains(c, addr, &e)) {
            if (rule) *rule = QStringLiteral("cidr:%1").arg(c);
            return true;
        }
    }

    if (rule) *rule = QStringLiteral("address-not-listed");
    return false;
}

QString Scope::describe() const
{
    if (!loaded)
        return QStringLiteral("未加载 scope");
    return QStringLiteral("engagement=%1 org=%2 有效期=%3~%4 targets=%5域/%6网段/排除%7域%8网段")
        .arg(engagementId, org,
             notBefore.toString(Qt::ISODate), notAfter.toString(Qt::ISODate))
        .arg(domains.size()).arg(cidrs.size())
        .arg(excludedDomains.size()).arg(excludedCidrs.size());
}

} // namespace pts
