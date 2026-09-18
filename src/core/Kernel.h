#pragma once

#include "core/AuditChain.h"
#include "core/Scope.h"

#include <QDateTime>
#include <QHash>
#include <QHostAddress>
#include <QObject>
#include <QQueue>
#include <QStringList>

namespace pts {

struct ActionRequest
{
    QString target;          // 单目标（兼容写法）
    ActionClass action = ActionClass::Unknown;
    QString tool;
    QStringList args;

    // 多目标：一条命令可能同时作用于多个目标（如 `nmap a b c`）。
    // 非空时以它为准，且**每一个**目标都必须通过范围校验。
    QStringList targets;
};

struct AuthorizationToken
{
    bool valid = false;
    QString id;
    QString fingerprint;
    QString target;
    ActionClass action = ActionClass::Unknown;
    QString tool;
    QString argsHash;
    QString scopeRef;
    QDateTime issuedAt;
    QDateTime expiresAt;
    QString approvedBy;
};

struct Decision
{
    enum Kind { Allow, NeedsApproval, Deny };

    Kind kind = Deny;
    QString rule;
    QString reason;
    QString pendingId;      // NeedsApproval 时有效
    AuthorizationToken token; // Allow 时有效
};

struct PendingApproval
{
    QString id;
    ActionRequest request;
    QString fingerprint;
    QDateTime createdAt;
    int ttlSeconds = 300;
};

// 授权内核。
//
// 设计要点：内核位于所有执行路径**之下**，而不是之上。适配层拿不到
// AuthorizationToken 就无法启动进程 —— 即使 UI 被绕过、脚本直接调用适配器，
// 依然会被拒绝。
class Kernel : public QObject
{
    Q_OBJECT

public:
    explicit Kernel(QObject* parent = nullptr);
    ~Kernel() override;

    bool initialize(QString* err);
    void setActor(const QString& actor);

    // -------------------------------------------------------------- scope
    bool loadScope(const QString& path, const QByteArray& hmacKey, QString* err);
    void unloadScope(const QString& reason);

    const Scope& scope() const { return m_scope; }
    bool hasValidScope() const;
    bool isReadOnly() const { return m_readOnly; }
    QString readOnlyReason() const { return m_readOnlyReason; }
    bool isLocked() const { return m_locked; }
    QString lockReason() const { return m_lockReason; }

    // -------------------------------------------------------------- 主入口
    Decision request(const ActionRequest& req);

    // 人工批准。当次有效：pending 记录被消费即销毁，不可复用、不可批量。
    Decision approve(const QString& pendingId, const QString& operatorId);
    bool reject(const QString& pendingId, const QString& operatorId, const QString& note);

    // 执行前二次校验：目标解析出的**每一个**地址都必须在范围内。
    // 这是防 DNS 重绑定 / 重定向逃逸的关键一环。
    Decision validateExecution(const AuthorizationToken& token,
                               const QList<QHostAddress>& resolved);

    // 适配器执行结束，释放并发槽位
    void complete(const QString& tokenId, bool success, const QString& note = QString());

    // 心跳：复查时间窗与锁状态。返回 true 表示状态发生变化。
    bool tick();

    // -------------------------------------------------------------- 急停
    void engageKillSwitch(const QString& operatorId, const QString& reason);
    bool releaseKillSwitch(const QString& operatorId, const QByteArray& hmacKey,
                           const QString& scopePath, QString* err);

    // -------------------------------------------------------------- 查询
    int activeCount() const { return m_active.size(); }
    int maxConcurrency() const { return m_scope.loaded ? m_scope.limits.maxConcurrency : 2; }
    QList<PendingApproval> pendingApprovals() const;
    QList<AuthorizationToken> activeTokens() const;

    // 本轮 scope 下已自动放行的动作数。到达 scope 里设定的预算后，
    // 后续动作一律退回人工确认。加载新 scope 时清零。
    int autonomousActions() const { return m_autonomousActions; }

    AuditChain* audit() { return &m_audit; }
    const AuditChain* audit() const { return &m_audit; }

signals:
    void stateChanged();
    void auditAppended();

private:
    Decision deny(const ActionRequest& req, const QString& rule, const QString& reason);
    Decision finishAllow(const ActionRequest& req, const QString& rule, const QString& approvedBy);
    Decision finishTokenlessAllow(const AuthorizationToken& token);
    void revokeAll(const QString& reason);

    // 审计里展示的目标描述（多目标时做截断，避免审计行过长）
    static QString describeTargets(const ActionRequest& req);

    // 从令牌还原一个用于审计的请求。不再走裁决，只为写清"这是哪个动作"。
    // 注意：用具名赋值而不是聚合初始化 —— 聚合初始化在增减字段时
    // 容易静默地绑错位置（targets 就是这么被漏掉的）。
    static ActionRequest requestFromToken(const AuthorizationToken& tok);
    void writeAudit(const QString& decision, const ActionRequest& req, const QString& rule,
                    const QString& reason, bool approvalRequired = false,
                    const QString& approvedBy = QString(),
                    const QDateTime& approvedAt = QDateTime());
    QString fingerprintOf(const QString& target, ActionClass action, const QString& tool,
                          const QString& argsHash, const QString& nonce) const;
    static QString hashArgs(const QStringList& args);
    bool rateLimitOk();
    void persistState();
    void loadState();

    Scope m_scope;
    AuditChain m_audit;

    bool m_readOnly = true;
    QString m_readOnlyReason;
    bool m_locked = false;
    QString m_lockReason;
    QString m_actor = QStringLiteral("operator");

    QHash<QString, PendingApproval> m_pending;
    QHash<QString, AuthorizationToken> m_active;
    QQueue<QDateTime> m_grantTimes;

    // 本轮 scope 下已自动放行的动作数。见 autonomousActions()。
    int m_autonomousActions = 0;
};

} // namespace pts
