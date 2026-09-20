#include "core/Kernel.h"

#include "core/AppPaths.h"
#include "core/Crypto.h"
#include "core/TargetMatcher.h"

#include <QDebug>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTimer>
#include <QUuid>

namespace pts {

namespace {

constexpr int kTokenTtlSeconds  = 300; // 授权令牌有效期
constexpr int kDefaultApprovalTtl = 300;

QString statePath()
{
    return QDir(AppPaths::configDir()).filePath(QStringLiteral("kernel-state.json"));
}

QString auditPath()
{
    return QDir(AppPaths::auditDir()).filePath(QStringLiteral("audit.jsonl"));
}

} // namespace

Kernel::Kernel(QObject* parent)
    : QObject(parent)
{
    m_readOnly = true;
    m_readOnlyReason = QStringLiteral("未加载授权范围");
}

Kernel::~Kernel() = default;

bool Kernel::initialize(QString* err)
{
    if (!AppPaths::ensureRuntimeDirs()) {
        if (err) *err = QStringLiteral("无法创建运行时目录");
        return false;
    }
    if (!m_audit.open(auditPath(), err))
        return false;

    loadState();
    return true;
}

void Kernel::setActor(const QString& actor)
{
    if (!actor.trimmed().isEmpty())
        m_actor = actor.trimmed();
}

// ------------------------------------------------------------------ scope

bool Kernel::hasValidScope() const
{
    return m_scope.loaded && m_scope.signatureValid;
}

bool Kernel::loadScope(const QString& path, const QByteArray& hmacKey, QString* err)
{
    QString loadErr;
    Scope s = Scope::load(path, hmacKey, &loadErr);

    if (!s.loaded || !s.signatureValid) {
        m_scope = s;
        m_readOnly = true;
        m_readOnlyReason = loadErr.isEmpty()
            ? QStringLiteral("scope 加载失败")
            : loadErr;

        writeAudit(QStringLiteral("scope_rejected"), ActionRequest{}, QStringLiteral("scope-invalid"),
                   m_readOnlyReason);
        emit stateChanged();
        emit auditAppended();

        if (err) *err = m_readOnlyReason;
        return false;
    }

    // 时间窗在加载时就要检查：未生效或已过期都不进入活动模式
    QString windowReason;
    if (!s.isWithinTimeWindow(QDateTime::currentDateTime(), &windowReason)) {
        m_scope = s;
        m_readOnly = true;
        m_readOnlyReason = windowReason;
        writeAudit(QStringLiteral("scope_rejected"), ActionRequest{}, QStringLiteral("time-window"),
                   windowReason);
        emit stateChanged();
        emit auditAppended();
        if (err) *err = windowReason;
        return false;
    }

    m_scope = s;
    m_readOnly = false;
    m_readOnlyReason.clear();
    m_autonomousActions = 0;   // 新 scope → 自主放行预算重新起算

    writeAudit(QStringLiteral("scope_loaded"), ActionRequest{}, QStringLiteral("signature-ok"),
               m_scope.describe());
    emit stateChanged();
    emit auditAppended();
    return true;
}

void Kernel::unloadScope(const QString& reason)
{
    revokeAll(reason);
    m_scope = Scope{};
    m_autonomousActions = 0;
    m_readOnly = true;
    m_readOnlyReason = reason.isEmpty() ? QStringLiteral("授权范围已卸载") : reason;
    m_pending.clear();

    writeAudit(QStringLiteral("read_only"), ActionRequest{}, QStringLiteral("scope-unloaded"),
               m_readOnlyReason);
    emit stateChanged();
    emit auditAppended();
}

QString Kernel::describeTargets(const ActionRequest& req)
{    QStringList ts = req.targets;
    if (ts.isEmpty() && !req.target.isEmpty())
        ts.append(req.target);

    if (ts.isEmpty())
        return QString();
    if (ts.size() <= 3)
        return ts.join(QStringLiteral(", "));
    return QStringLiteral("%1 等 %2 个目标").arg(ts.first()).arg(ts.size());
}

ActionRequest Kernel::requestFromToken(const AuthorizationToken& tok)
{
    ActionRequest req;
    req.target = tok.target;
    req.action = tok.action;
    req.tool = tok.tool;
    return req;
}

// ------------------------------------------------------------------ 主入口

Decision Kernel::request(const ActionRequest& req)
{
    // 1. 未识别动作 —— 默认拒绝
    if (req.action == ActionClass::Unknown) {
        return deny(req, QStringLiteral("unknown-action"),
                    QStringLiteral("未识别的动作类别，默认拒绝"));
    }

    // 2. 硬性禁止 —— scope 无法放开
    if (actionTier(req.action) == ActionTier::Forbidden) {
        return deny(req, QStringLiteral("forbidden-tier"),
                    QStringLiteral("动作 %1 属于硬性禁止类别，授权范围无法放开")
                        .arg(actionToString(req.action)));
    }

    // 3. 急停锁定
    if (m_locked) {
        return deny(req, QStringLiteral("locked"),
                    QStringLiteral("系统处于锁定状态：%1").arg(m_lockReason));
    }

    // 4. 只读模式：仅放行不接触目标的公开查询与本地审计
    if (m_readOnly) {
        if (actionTier(req.action) != ActionTier::ReadOnly || actionNeedsScopeGrant(req.action)) {
            return deny(req, QStringLiteral("read-only"),
                        QStringLiteral("当前为只读模式：%1").arg(m_readOnlyReason));
        }
    }

    const bool needsGrant = actionNeedsScopeGrant(req.action);

    // 5. scope 有效性
    if (needsGrant && !hasValidScope()) {
        return deny(req, QStringLiteral("no-valid-scope"),
                    QStringLiteral("需要有效授权范围：%1").arg(m_readOnlyReason));
    }

    // 6. 时间窗
    if (needsGrant) {
        QString windowReason;
        if (!m_scope.isWithinTimeWindow(QDateTime::currentDateTime(), &windowReason)) {
            QTimer::singleShot(0, this, [this, windowReason] {
                unloadScope(windowReason);
            });
            return deny(req, QStringLiteral("time-window"), windowReason);
        }
    }

    // 7. 目标校验（字符串级；解析后的地址在执行前再次校验）
    //
    // 命中的规则必须带进审计：只记 "in-scope" 的话，事后无法回答
    // "这一条到底凭什么被放行"。审计的可追溯性靠的就是这个字段。
    //
    // 多目标命令要求**每一个**目标都在范围内 —— 否则工具会在
    // 操作员没意识到的情况下碰到范围外的资产。
    QString matchedRule = QStringLiteral("no-scope-grant-required");
    if (needsGrant) {
        QStringList targetList = req.targets;
        if (targetList.isEmpty() && !req.target.isEmpty())
            targetList.append(req.target);

        if (targetList.isEmpty()) {
            return deny(req, QStringLiteral("no-target"),
                        QStringLiteral("动作 %1 需要目标，但请求里没有目标")
                            .arg(actionToString(req.action)));
        }

        QStringList rules;
        for (const QString& t : targetList) {
            QString rule;
            if (!m_scope.targetAllowed(t, &rule)) {
                return deny(req, rule,
                            QStringLiteral("目标 %1 不在授权范围内（命中规则：%2）")
                                .arg(t, rule));
            }
            if (!rules.contains(rule))
                rules.append(rule);
        }
        matchedRule = rules.join(QLatin1Char('|'));
    }

    // 8. 动作授权
    if (needsGrant) {
        if (m_scope.denied.contains(req.action)) {
            return deny(req, QStringLiteral("action-denied"),
                        QStringLiteral("动作 %1 在 denied_actions 中")
                            .arg(actionToString(req.action)));
        }
        if (!m_scope.permitted.contains(req.action)) {
            return deny(req, QStringLiteral("action-not-permitted"),
                        QStringLiteral("动作 %1 未在 permitted_actions 中列出（默认拒绝）")
                            .arg(actionToString(req.action)));
        }
    }

    // 9. 是否需要当次人工批准
    //
    // 两条互相独立的理由：
    //   a) 敏感动作 —— 恒需人工确认，任何 scope 都放不开；
    //   b) 自主度收紧 —— 签发方在 scope 里要求连主动动作也确认，
    //      或自动放行预算已耗尽。
    //
    // autonomy 只能收紧：它没有任何开关能让 a 免于确认。
    const bool sensitive = (actionTier(req.action) == ActionTier::Sensitive)
                           || m_scope.requiresApproval.contains(req.action);

    bool approvalRequired = sensitive;
    QString approvalWhy;
    if (sensitive) {
        approvalWhy = QStringLiteral("动作 %1 属敏感类别，需当次人工确认")
                          .arg(actionToString(req.action));
    } else if (m_scope.loaded && m_scope.autonomy.activeRequiresApproval
               && actionTier(req.action) == ActionTier::Active) {
        approvalRequired = true;
        approvalWhy = QStringLiteral("授权范围要求主动动作也需人工确认");
    } else if (m_scope.loaded && m_scope.autonomy.maxAutonomousActions > 0
               && m_autonomousActions >= m_scope.autonomy.maxAutonomousActions) {
        // 预算耗尽后退回人工。注意这不影响敏感动作 —— 它们本来就要确认。
        approvalRequired = true;
        approvalWhy = QStringLiteral("自动放行预算已用完（%1 次），后续动作退回人工确认")
                          .arg(m_scope.autonomy.maxAutonomousActions);
    }

    if (approvalRequired) {
        PendingApproval p;
        p.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
        p.request = req;
        p.createdAt = QDateTime::currentDateTime();
        p.ttlSeconds = kDefaultApprovalTtl;
        p.fingerprint = fingerprintOf(req.target, req.action, req.tool, hashArgs(req.args), p.id);

        m_pending.insert(p.id, p);
        m_grantTimes.clear(); // 需批准的动作打断节奏，重新起算速率

        writeAudit(QStringLiteral("needs_approval"), req, QStringLiteral("approval-required"),
                   approvalWhy, true);

        Decision d;
        d.kind = Decision::NeedsApproval;
        d.rule = QStringLiteral("approval-required");
        d.reason = QStringLiteral("%1（%2 秒内有效）").arg(approvalWhy).arg(p.ttlSeconds);
        d.pendingId = p.id;

        emit stateChanged();
        emit auditAppended();
        return d;
    }

    // 走到这里就是自动放行。计数用于预算控制；不计数的话
    // 预算永远耗不尽，等于没有这个限制。
    if (m_scope.loaded)
        ++m_autonomousActions;

    // 10. 并发上限
    if (needsGrant && m_active.size() >= maxConcurrency()) {
        return deny(req, QStringLiteral("concurrency-limit"),
                    QStringLiteral("并发已达上限 %1，请等待当前任务结束")
                        .arg(maxConcurrency()));
    }

    // 11. 速率
    if (needsGrant && !rateLimitOk()) {
        return deny(req, QStringLiteral("rate-limit"),
                    QStringLiteral("超出速率上限 %1 次/秒")
                        .arg(m_scope.limits.maxRequestsPerSecond));
    }

    return finishAllow(req, matchedRule, QString());
}

Decision Kernel::finishAllow(const ActionRequest& req, const QString& rule,
                             const QString& approvedBy)
{
    AuthorizationToken tok;
    tok.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    tok.target = describeTargets(req);
    tok.action = req.action;
    tok.tool = req.tool;
    tok.argsHash = hashArgs(req.args);
    tok.scopeRef = m_scope.engagementId;
    tok.issuedAt = QDateTime::currentDateTime();
    tok.expiresAt = tok.issuedAt.addSecs(kTokenTtlSeconds);
    tok.approvedBy = approvedBy;
    tok.fingerprint = fingerprintOf(req.target, req.action, req.tool, tok.argsHash, tok.id);
    tok.valid = true;

    const bool counts = actionNeedsScopeGrant(req.action);
    if (counts) {
        m_active.insert(tok.id, tok);
        m_grantTimes.enqueue(tok.issuedAt);
    }

    writeAudit(QStringLiteral("allow"), req, rule,
               approvedBy.isEmpty()
                   ? QStringLiteral("放行，令牌 %1").arg(tok.id.left(8))
                   : QStringLiteral("操作员 %1 批准，令牌 %2").arg(approvedBy, tok.id.left(8)),
               !approvedBy.isEmpty(), approvedBy, tok.issuedAt);

    Decision d;
    d.kind = Decision::Allow;
    d.rule = rule;
    d.token = tok;
    d.reason = QStringLiteral("已放行");
    emit stateChanged();
    emit auditAppended();
    return d;
}

QList<Decision> Kernel::approveMany(const QStringList& pendingIds, const QString& operatorId)
{
    QList<Decision> out;
    out.reserve(pendingIds.size());
    for (const QString& id : pendingIds)
        out.append(approve(id, operatorId));
    return out;
}

void Kernel::auditExternal(const QString& command, const QString& note)
{
    AuditRecord rec;
    rec.ts = QDateTime::currentDateTime();
    rec.actor = m_actor;
    rec.decision = QStringLiteral("raw_shell");
    rec.action = QStringLiteral("raw_shell");
    rec.tool = QStringLiteral("cmd.exe");
    rec.rule = QStringLiteral("out-of-kernel");
    rec.scopeRef = m_scope.loaded ? m_scope.engagementId : QString();

    // 命令行原文写进审计。在这里是必要的：对一条不受范围约束的执行来说，
    // 命令行就是唯一有意义的记录 —— 只存哈希的话，事后没办法回答
    // "当时到底跑了什么"。
    const QString why = note.isEmpty()
                            ? QStringLiteral("不受内核管辖的原始终端命令")
                            : note;
    rec.reason = QStringLiteral("%1  |  %2").arg(why, command.left(600));
    rec.argsHash = QStringLiteral("sha256:")
                 + QString::fromLatin1(crypto::sha256(command.toUtf8()).toHex());

    QString err;
    if (!m_audit.append(rec, &err)) {
        // 审计写不进去是严重问题：一条不受内核管辖的执行如果连记录都留不下，
        // 那就真的没有任何痕迹了。不能静默吞掉。
        qWarning("raw_shell 审计追加失败: %s", qPrintable(err));
    }
    emit auditAppended();
}

Decision Kernel::deny(const ActionRequest& req, const QString& rule, const QString& reason)
{
    writeAudit(QStringLiteral("deny"), req, rule, reason);
    Decision d;
    d.kind = Decision::Deny;
    d.rule = rule;
    d.reason = reason;
    emit auditAppended();
    return d;
}

// ------------------------------------------------------------------ 人工批准

Decision Kernel::approve(const QString& pendingId, const QString& operatorId)
{
    auto it = m_pending.find(pendingId);
    if (it == m_pending.end()) {
        return deny(ActionRequest{}, QStringLiteral("no-such-pending"),
                    QStringLiteral("批准请求不存在、已过期或已被消费"));
    }

    const PendingApproval p = it.value();
    // 立即消费，杜绝复用
    m_pending.erase(it);

    if (p.createdAt.secsTo(QDateTime::currentDateTime()) > p.ttlSeconds) {
        writeAudit(QStringLiteral("rejected"), p.request, QStringLiteral("approval-expired"),
                   QStringLiteral("批准请求已超时"));
        emit stateChanged();
        emit auditAppended();
        return deny(p.request, QStringLiteral("approval-expired"),
                    QStringLiteral("批准请求已超时，需重新发起"));
    }

    if (m_locked) {
        return deny(p.request, QStringLiteral("locked"),
                    QStringLiteral("系统处于锁定状态：%1").arg(m_lockReason));
    }

    // 批准时刻重新走一遍全部校验 —— 期间 scope 可能已过期或被替换
    if (actionTier(p.request.action) == ActionTier::Forbidden) {
        return deny(p.request, QStringLiteral("forbidden-tier"),
                    QStringLiteral("动作类别硬性禁止"));
    }

    const bool needsGrant = actionNeedsScopeGrant(p.request.action);
    QString matchedRule = QStringLiteral("approval-no-scope-grant");
    if (needsGrant) {
        if (!hasValidScope()) {
            return deny(p.request, QStringLiteral("no-valid-scope"),
                        QStringLiteral("批准时授权范围已失效"));
        }
        QString windowReason;
        if (!m_scope.isWithinTimeWindow(QDateTime::currentDateTime(), &windowReason)) {
            return deny(p.request, QStringLiteral("time-window"), windowReason);
        }
        QString targetRule;
        if (!m_scope.targetAllowed(p.request.target, &targetRule)) {
            return deny(p.request, targetRule,
                        QStringLiteral("批准时目标已不在范围内"));
        }
        matchedRule = targetRule;
        if (!m_scope.permitted.contains(p.request.action)) {
            return deny(p.request, QStringLiteral("action-not-permitted"),
                        QStringLiteral("批准时动作已不在允许列表"));
        }
        if (m_active.size() >= maxConcurrency()) {
            return deny(p.request, QStringLiteral("concurrency-limit"),
                        QStringLiteral("批准时并发已达上限"));
        }
    }

    Decision d = finishAllow(p.request, matchedRule, operatorId);
    emit stateChanged();
    return d;
}

bool Kernel::reject(const QString& pendingId, const QString& operatorId, const QString& note)
{
    auto it = m_pending.find(pendingId);
    if (it == m_pending.end())
        return false;

    const PendingApproval p = it.value();
    m_pending.erase(it);

    writeAudit(QStringLiteral("rejected"), p.request, QStringLiteral("operator-rejected"),
               note.isEmpty()
                   ? QStringLiteral("操作员 %1 拒绝").arg(operatorId)
                   : QStringLiteral("操作员 %1 拒绝：%2").arg(operatorId, note));

    emit stateChanged();
    emit auditAppended();
    return true;
}

// ------------------------------------------------------------------ 执行前二次校验

Decision Kernel::validateExecution(const AuthorizationToken& token,
                                   const QList<QHostAddress>& resolved)
{
    if (!token.valid)
        return deny(ActionRequest{}, QStringLiteral("invalid-token"),
                    QStringLiteral("令牌无效"));

    if (QDateTime::currentDateTime() > token.expiresAt) {
        revokeAll(QStringLiteral("令牌过期"));
        return deny(ActionRequest{}, QStringLiteral("token-expired"),
                    QStringLiteral("令牌已过期，需重新申请"));
    }

    if (!m_active.contains(token.id) && actionNeedsScopeGrant(token.action)) {
        return deny(ActionRequest{}, QStringLiteral("token-not-active"),
                    QStringLiteral("令牌不在活动集合中（可能已被撤销）"));
    }

    if (!actionNeedsScopeGrant(token.action) || resolved.isEmpty()) {
        return finishTokenlessAllow(token);
    }

    // 每一个解析地址都必须命中允许网段，且不落在排除段
    for (const QHostAddress& a : resolved) {
        QString rule;
        const QString literal = a.toString();
        if (!m_scope.targetAllowed(literal, &rule)) {
            // 直接撤销该令牌：出现越界地址说明存在重绑定或重定向
            m_active.remove(token.id);
            writeAudit(QStringLiteral("deny"), requestFromToken(token),
                       QStringLiteral("resolved-out-of-scope"),
                       QStringLiteral("目标 %1 解析到 %2，不在授权范围内 —— 已撤销令牌并阻断")
                           .arg(token.target, literal));
            emit stateChanged();
            emit auditAppended();

            Decision d;
            d.kind = Decision::Deny;
            d.rule = QStringLiteral("resolved-out-of-scope");
            d.reason = QStringLiteral("解析地址 %1 越界（%2），已阻断并撤销令牌")
                           .arg(literal, rule);
            return d;
        }
    }

    return finishTokenlessAllow(token);
}

Decision Kernel::finishTokenlessAllow(const AuthorizationToken& token)
{
    Decision d;
    d.kind = Decision::Allow;
    d.rule = QStringLiteral("pre-exec-check-ok");
    d.token = token;
    d.reason = QStringLiteral("执行前校验通过");
    return d;
}

void Kernel::complete(const QString& tokenId, bool success, const QString& note)
{
    if (!m_active.contains(tokenId))
        return;

    const AuthorizationToken tok = m_active.take(tokenId);

    writeAudit(QStringLiteral("token_consumed"), requestFromToken(tok),
               success ? QStringLiteral("success") : QStringLiteral("failure"),
               note.isEmpty() ? QStringLiteral("任务结束") : note);

    emit stateChanged();
    emit auditAppended();
}

// ------------------------------------------------------------------ 心跳

bool Kernel::tick()
{
    if (m_locked)
        return false;

    if (!m_readOnly && m_scope.loaded) {
        QString reason;
        if (!m_scope.isWithinTimeWindow(QDateTime::currentDateTime(), &reason)) {
            unloadScope(reason);
            return true;
        }
    }

    // 清理过期令牌
    const QDateTime now = QDateTime::currentDateTime();
    bool changed = false;
    for (auto it = m_active.begin(); it != m_active.end();) {
        if (now > it.value().expiresAt) {
            it = m_active.erase(it);
            changed = true;
        } else {
            ++it;
        }
    }

    // 清理过期待批准
    for (auto it = m_pending.begin(); it != m_pending.end();) {
        if (it.value().createdAt.secsTo(now) > it.value().ttlSeconds) {
            it = m_pending.erase(it);
            changed = true;
        } else {
            ++it;
        }
    }

    if (changed)
        emit stateChanged();
    return changed;
}

// ------------------------------------------------------------------ 急停

void Kernel::engageKillSwitch(const QString& operatorId, const QString& reason)
{
    m_locked = true;
    m_lockReason = reason.isEmpty()
        ? QStringLiteral("操作员 %1 触发急停").arg(operatorId)
        : reason;

    revokeAll(m_lockReason);
    m_pending.clear();

    writeAudit(QStringLiteral("kill_switch_engaged"), ActionRequest{},
               QStringLiteral("operator-action"), m_lockReason);

    persistState();
    emit stateChanged();
    emit auditAppended();
}

bool Kernel::releaseKillSwitch(const QString& operatorId, const QByteArray& hmacKey,
                               const QString& scopePath, QString* err)
{
    // 解除锁定必须：重新验签 scope + 记录操作员
    QString loadErr;
    const Scope s = Scope::load(scopePath, hmacKey, &loadErr);
    if (!s.loaded || !s.signatureValid) {
        if (err) *err = loadErr.isEmpty()
            ? QStringLiteral("解除锁定失败：scope 验签未通过")
            : loadErr;

        writeAudit(QStringLiteral("kill_switch_release_denied"), ActionRequest{},
                   QStringLiteral("signature-invalid"),
                   QStringLiteral("操作员 %1 尝试解除锁定但验签失败").arg(operatorId));
        emit auditAppended();
        return false;
    }

    QString windowReason;
    if (!s.isWithinTimeWindow(QDateTime::currentDateTime(), &windowReason)) {
        if (err) *err = windowReason;
        writeAudit(QStringLiteral("kill_switch_release_denied"), ActionRequest{},
                   QStringLiteral("time-window"), windowReason);
        emit auditAppended();
        return false;
    }

    m_locked = false;
    m_lockReason.clear();

    writeAudit(QStringLiteral("kill_switch_released"), ActionRequest{},
               QStringLiteral("operator-action"),
               QStringLiteral("操作员 %1 解除锁定").arg(operatorId), true, operatorId,
               QDateTime::currentDateTime());

    persistState();

    // 解除后必须显式重新加载 scope 才进入活动模式
    m_readOnly = true;
    m_readOnlyReason = QStringLiteral("已解除锁定，请重新加载授权范围");
    m_scope = Scope{};

    emit stateChanged();
    emit auditAppended();
    return true;
}

void Kernel::revokeAll(const QString& reason)
{
    if (m_active.isEmpty())
        return;

    const int n = m_active.size();
    m_active.clear();
    m_grantTimes.clear();

    writeAudit(QStringLiteral("tokens_revoked"), ActionRequest{},
               QStringLiteral("revoke-all"),
               QStringLiteral("撤销 %1 个活动令牌：%2").arg(n).arg(reason));
}

// ------------------------------------------------------------------ 内部工具

void Kernel::writeAudit(const QString& decision, const ActionRequest& req, const QString& rule,
                        const QString& reason, bool approvalRequired,
                        const QString& approvedBy, const QDateTime& approvedAt)
{
    AuditRecord r;
    r.actor = m_actor;
    r.decision = decision;
    r.target = describeTargets(req);
    r.action = req.action == ActionClass::Unknown ? QString() : actionToString(req.action);
    r.tool = req.tool;
    r.argsHash = req.args.isEmpty() ? QString() : hashArgs(req.args);
    r.scopeRef = m_scope.engagementId;
    r.rule = rule;
    r.reason = reason;
    r.approvalRequired = approvalRequired;
    r.approvedBy = approvedBy;
    r.approvedAt = approvedAt;

    QString err;
    if (!m_audit.append(r, &err)) {
        // 审计写不进去是个严重状态：宁可停机也不能让动作在无记录情况下继续
        m_locked = true;
        m_lockReason = QStringLiteral("审计写入失败，已锁定：%1").arg(err);
        persistState();
        emit stateChanged();
    }
}

QString Kernel::fingerprintOf(const QString& target, ActionClass action, const QString& tool,
                              const QString& argsHash, const QString& nonce) const
{
    const QString material = QStringList{
        target, actionToString(action), tool, argsHash, nonce,
        QDateTime::currentDateTime().toString(Qt::ISODateWithMs)
    }.join(QLatin1Char('\x1f'));

    return crypto::toHex(crypto::sha256(material.toUtf8()));
}

QString Kernel::hashArgs(const QStringList& args)
{
    if (args.isEmpty())
        return QString();
    return crypto::toHex(crypto::sha256(args.join(QLatin1Char('\x1f')).toUtf8()));
}

bool Kernel::rateLimitOk()
{
    const QDateTime now = QDateTime::currentDateTime();
    const int limit = m_scope.limits.maxRequestsPerSecond;

    while (!m_grantTimes.isEmpty() && m_grantTimes.head().msecsTo(now) > 1000)
        m_grantTimes.dequeue();

    return m_grantTimes.size() < limit;
}

QList<PendingApproval> Kernel::pendingApprovals() const
{
    return m_pending.values();
}

QList<AuthorizationToken> Kernel::activeTokens() const
{
    return m_active.values();
}

// ------------------------------------------------------------------ 状态持久化

void Kernel::persistState()
{
    QJsonObject o;
    o[QStringLiteral("locked")] = m_locked;
    o[QStringLiteral("lock_reason")] = m_lockReason;
    o[QStringLiteral("updated_at")] = QDateTime::currentDateTime().toString(Qt::ISODateWithMs);

    QFile f(statePath());
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate))
        return;
    f.write(QJsonDocument(o).toJson(QJsonDocument::Compact));
    f.close();
}

void Kernel::loadState()
{
    QFile f(statePath());
    if (!f.open(QIODevice::ReadOnly))
        return;

    const QJsonObject o = QJsonDocument::fromJson(f.readAll()).object();
    f.close();

    // 锁定状态跨进程重启保留 —— 否则重启即可绕过急停
    if (o.value(QStringLiteral("locked")).toBool()) {
        m_locked = true;
        m_lockReason = o.value(QStringLiteral("lock_reason")).toString();
        if (m_lockReason.isEmpty())
            m_lockReason = QStringLiteral("锁定状态由上次会话延续");
    }
}

} // namespace pts
