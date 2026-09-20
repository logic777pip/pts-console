#pragma once

#include <QDateTime>
#include <QJsonObject>
#include <QSet>
#include <QString>
#include <QStringList>

namespace pts {

// ------------------------------------------------------------------ 动作分类

enum class ActionClass {
    Unknown = 0,

    // 被动 / 公开数据（不接触目标）
    OsintLookup,        // RDAP/WHOIS、DNS、CT 日志、ASN、TLS 证书、被动 DNS
    PassiveRecon,       // 目标导向的被动情报

    // 审计：只读分析，不驱动目标。0day 工作止步于此。
    AuditStatic,        // 源码 / 字节码静态分析
    AuditDependency,    // 依赖与组件清单审计
    AuditConfig,        // 配置与 IaC 模板审计
    AuditCloudPosture,  // 云账号姿态只读审计（不改动资源）

    // 沙箱内写入。
    //
    // 它属于只读档但确实是个副作用 —— 之所以敢放进只读档，是因为
    // 写入目标被路径检查硬限在 workspace/ 里，碰不到任何外部东西。
    // 真正把住关的是那个路径检查，不是档位。
    WorkspaceWrite,

    // 主动：向目标发包
    ActiveScan,
    ServiceFingerprint,
    ContentDiscovery,
    AuthTesting,

    // 敏感：需 scope 授权 + 当次人工批准
    ExploitVerification,
    CredentialUse,
    WriteAction,
    CloudMutation,

    // 对**未归类**的工具做只读探测（--help / --version）。
    //
    // 归为敏感档而不是只读档：即使只是 `--help`，它也是在执行一个
    // 我们还没说清能干什么的二进制。执行未知程序的权限决定，
    // 不应该因为"只是看一眼帮助"而被降级成自动放行。
    ToolProbe,

    // 硬性禁止：scope 无法放开
    DenialOfService,
    DataExfiltration,
    Persistence,
    SocialEngineering,
    Physical,
    SupplyChain,
    LlmDataExtraction,
    DestructiveLlmTest,
};

enum class ActionTier {
    ReadOnly,   // 只读，可在只读模式运行
    Active,     // 需 scope 授权
    Sensitive,  // 需 scope 授权 + 当次人工批准
    Forbidden,  // 硬性禁止
};

QString actionToString(ActionClass a);
ActionClass actionFromString(const QString& s);

ActionTier actionTier(ActionClass a);

// 是否需要 scope 显式授权。纯公开数据查询与本地文件分析不需要。
bool actionNeedsScopeGrant(ActionClass a);

// ------------------------------------------------------------------ 范围定义

struct ScopeLimits {
    int maxConcurrency = 2;
    int maxRequestsPerSecond = 5;
    int maxScanDurationMinutes = 120;
};

// 自主度：多 agent 无人值守时的收紧旋钮。
//
// 注意方向 —— 这个结构**只能用来收紧，不能用来放松**：
//   · 敏感层级（Sensitive）恒需当次人工确认，这里没有任何开关能改它；
//   · 硬性禁止（Forbidden）恒拒绝，同上；
//   · 两个默认值都等于"不启用多 agent 自主运行"时的既有行为。
// 也就是说：多写一段 autonomy 只会更严，永远不会更松。
struct ScopeAutonomy {
    // 主动动作（Active 层级）是否也需人工确认。
    // 默认 false —— 与引入多 agent 之前的行为完全一致。
    // 设成 true 就是"连主动扫描也要人点头"。
    bool activeRequiresApproval = false;

    // 自动放行动作的总预算；用完后所有动作退回人工确认。
    // 一个跑飞了的 agent 不该能在没人看的情况下把整个授权范围扫穿 ——
    // 多 agent 并行把这件事从"理论上的担心"变成了"真会发生"。
    // 0 表示不限制（不建议在多 agent 模式下用）。
    int maxAutonomousActions = 300;
};

struct Scope
{
    bool loaded = false;
    bool signatureValid = false;
    QString loadError;
    QString signatureError;

    QString scopeVersion;
    QString engagementId;
    QString org;
    QString contact;
    QString authorizationRef;

    QDateTime issuedAt;
    QDateTime notBefore;
    QDateTime notAfter;

    QStringList cidrs;
    QStringList domains;
    QStringList urls;
    QStringList cloudAccounts;
    QStringList llmEndpoints;
    QStringList mobileBaseStations;

    QStringList excludedCidrs;
    QStringList excludedDomains;
    QString excludedReason;

    QSet<ActionClass> permitted;
    QSet<ActionClass> denied;
    QSet<ActionClass> requiresApproval;

    ScopeLimits limits;
    ScopeAutonomy autonomy;

    QByteArray canonicalBytes; // 参与签名的规范化字节串
    QByteArray scopeHash;      // sha256(canonicalBytes)

    // 读取 + 验签。失败时返回 loaded=true 但 signatureValid=false，
    // 由调用方决定降级为只读模式。
    static Scope load(const QString& path, const QByteArray& hmacKey, QString* err);

    // 规范化：去掉 signature 字段后按紧凑格式序列化。
    // QJsonObject 内部按 key 有序存储，因此输出确定。
    static QByteArray canonicalize(const QJsonObject& root);

    bool isWithinTimeWindow(const QDateTime& now, QString* reason = nullptr) const;

    // 目标是否在允许范围内。命中的规则写入 rule。
    bool targetAllowed(const QString& hostOrIp, QString* rule) const;

    QString describe() const;
};

} // namespace pts
