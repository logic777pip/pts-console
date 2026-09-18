#include "threat/FlowAnalyzer.h"

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QSet>

#include <algorithm>
#include <functional>

namespace pts::threat {

QString pathKindToString(PathKind k)
{
    switch (k) {
    case PathKind::PrivilegeEscalation: return QStringLiteral("privilege_escalation");
    case PathKind::UncheckedTransition: return QStringLiteral("unchecked_transition");
    case PathKind::BoundaryCrossing:    return QStringLiteral("boundary_crossing");
    case PathKind::InvariantViolation:  return QStringLiteral("invariant_violation");
    case PathKind::OrderAnomaly:        return QStringLiteral("order_anomaly");
    case PathKind::MissingSafeguard:    return QStringLiteral("missing_safeguard");
    }
    return QStringLiteral("unknown");
}

QString pathKindLabel(PathKind k)
{
    switch (k) {
    case PathKind::PrivilegeEscalation: return QStringLiteral("权限跃迁");
    case PathKind::UncheckedTransition: return QStringLiteral("无保护转换");
    case PathKind::BoundaryCrossing:    return QStringLiteral("跨信任边界");
    case PathKind::InvariantViolation:  return QStringLiteral("不变式冲突");
    case PathKind::OrderAnomaly:        return QStringLiteral("时序异常");
    case PathKind::MissingSafeguard:    return QStringLiteral("保护缺失");
    }
    return QStringLiteral("未知");
}

QString AttackPath::key() const
{
    if (!dedupeKey.isEmpty())
        return dedupeKey;

    return pathKindToString(kind)
         + QLatin1Char('|') + edgeIds.join(QLatin1Char(','))
         + QLatin1Char('|') + invariantId
         + QLatin1Char('|') + (nodeIds.isEmpty() ? QString() : nodeIds.last());
}

namespace {

QString joinLabels(const QStringList& ids, const ThreatModel& m)
{
    QStringList out;
    for (const QString& id : ids) {
        if (const FlowNode* n = m.node(id))
            out.append(n->label.isEmpty() ? id : n->label);
        else
            out.append(id);
    }
    return out.join(QStringLiteral(" → "));
}

QString edgeLabel(const ThreatModel& m, const QString& edgeId)
{
    if (const FlowEdge* e = m.edge(edgeId)) {
        return QStringLiteral("「%1」").arg(e->label.isEmpty() ? e->id : e->label);
    }
    return QStringLiteral("「%1」").arg(edgeId);
}

QString nodeLabel(const ThreatModel& m, const QString& nodeId)
{
    if (const FlowNode* n = m.node(nodeId)) {
        return QStringLiteral("「%1」").arg(n->label.isEmpty() ? n->id : n->label);
    }
    return QStringLiteral("「%1」").arg(nodeId);
}

} // namespace

// ------------------------------------------------------------------ 构造

FlowAnalyzer::FlowAnalyzer(const ThreatModel& model)
    : m_model(model)
{
}

// ------------------------------------------------------------------ 路径枚举

QVector<FlowAnalyzer::Path> FlowAnalyzer::enumeratePaths(int maxDepth, int maxPaths,
                                                         bool* truncated) const
{
    QVector<Path> out;
    if (truncated)
        *truncated = false;

    const QStringList entries = m_model.entryNodeIds();
    if (entries.isEmpty())
        return out;

    QSet<QString> visited;
    Path current;

    std::function<void(const QString&, int)> dfs = [&](const QString& nodeId, int depth) {
        if (out.size() >= maxPaths) {
            if (truncated) *truncated = true;
            return;
        }
        if (depth > maxDepth) {
            // 能从上一跳走到这里，说明这个方向上确实还有更深的路径没展开。
            // 不把这个标出来，报告就会把"只看到了 6 跳以内"说成"没有更深的问题"。
            if (truncated) *truncated = true;
            return;
        }

        visited.insert(nodeId);
        current.nodeIds.append(nodeId);

        if (current.edgeIds.size() >= 1)
            out.append(current);   // 记录当前前缀作为一条候选路径

        for (const FlowEdge& e : m_model.outgoing(nodeId)) {
            if (visited.contains(e.to))
                continue;   // 只走简单路径；环路本身由 OrderAnomaly 单独分析

            current.edgeIds.append(e.id);
            dfs(e.to, depth + 1);
            current.edgeIds.removeLast();

            if (out.size() >= maxPaths) {
                if (truncated) *truncated = true;
                break;
            }
        }

        current.nodeIds.removeLast();
        visited.remove(nodeId);
    };

    for (const QString& entry : entries) {
        current.nodeIds.clear();
        current.edgeIds.clear();
        visited.clear();
        dfs(entry, 0);
        if (out.size() >= maxPaths)
            break;
    }

    return out;
}

bool FlowAnalyzer::entersWithoutStrongAuth(const Path& path, int index) const
{
    // index 指向 nodeIds 中的位置；判断进入它的那一跳
    if (index <= 0 || index - 1 >= path.edgeIds.size())
        return false;

    const FlowEdge* e = m_model.edge(path.edgeIds.at(index - 1));
    return !e || e->authCheck != AuthCheck::Strong;
}

QStringList FlowAnalyzer::collectedDetection(const Path& path) const
{
    QStringList out;
    for (const QString& eid : path.edgeIds) {
        if (const FlowEdge* e = m_model.edge(eid)) {
            for (const QString& d : e->detectionPoints) {
                if (!out.contains(d))
                    out.append(d);
            }
        }
    }
    return out;
}

bool FlowAnalyzer::reachesSink(const Path& path) const
{
    for (const QString& id : path.nodeIds) {
        if (const FlowNode* n = m_model.node(id)) {
            if (n->kind == NodeKind::Sink)
                return true;
        }
    }
    return false;
}

// ------------------------------------------------------------------ 权限跃迁

QVector<AttackPath> FlowAnalyzer::privilegeEscalation(const QVector<Path>& paths) const
{
    QVector<AttackPath> out;

    for (const Path& p : paths) {
        if (p.nodeIds.size() < 2)
            continue;

        const FlowNode* start = m_model.node(p.nodeIds.first());
        if (!start)
            continue;

        int startTrust = start->requiredTrust;
        int maxTrust = startTrust;
        int maxIndex = 0;

        for (int i = 1; i < p.nodeIds.size(); ++i) {
            const FlowNode* n = m_model.node(p.nodeIds.at(i));
            if (!n)
                continue;
            if (n->requiredTrust > maxTrust) {
                maxTrust = n->requiredTrust;
                maxIndex = i;
            }
        }

        if (maxTrust <= startTrust)
            continue;

        if (!entersWithoutStrongAuth(p, maxIndex))
            continue;

        AttackPath ap;
        ap.kind = PathKind::PrivilegeEscalation;
        ap.nodeIds = p.nodeIds.first(maxIndex + 1);
        ap.edgeIds = p.edgeIds.first(maxIndex);

        const FlowEdge* entry = m_model.edge(p.edgeIds.value(maxIndex - 1));

        ap.title = QStringLiteral("以信任级别 %1 的起点抵达需信任级别 %2 的节点")
                       .arg(startTrust).arg(maxTrust);

        ap.reasoning = QStringLiteral(
            "起点 %1 的信任级别为 %2（角色：%3），沿 %4 抵达 %5，"
            "该节点声明需要信任级别 %6。进入它的那一跳 %7 在模型里标记为 %8 —— "
            "不是强鉴权。若服务端确实只在登录时判角色、而没有在这一跳重新校验"
            "主体对目标对象的归属，则低权限主体可以走到这里。")
            .arg(nodeLabel(m_model, p.nodeIds.first()))
            .arg(startTrust)
            .arg(start->actorRole.isEmpty() ? QStringLiteral("未标注") : start->actorRole)
            .arg(joinLabels(p.nodeIds, m_model))
            .arg(nodeLabel(m_model, p.nodeIds.at(maxIndex)))
            .arg(maxTrust)
            .arg(entry ? edgeLabel(m_model, entry->id) : QStringLiteral("(缺失)"))
            .arg(entry ? authCheckToString(entry->authCheck) : QStringLiteral("unknown"));

        ap.falsification = QStringLiteral(
            "在 %1 处，若服务端确实做了对象级/状态级归属校验（而不只是判登录），"
            "或中间件统一拦截了越权的目标标识，则该假设不成立。"
            "确认方式：读该处理函数的授权中间件，或手工构造越权的目标标识观察是否被拒。")
            .arg(entry ? edgeLabel(m_model, entry->id) : QStringLiteral("该转换"));

        if (entry) {
            ap.preconditions = entry->preconditions;
            for (const QString& d : entry->detectionPoints)
                ap.detection.append(d);
        }
        ap.detection.append(QStringLiteral(
            "在 %1 记录发起主体与目标对象归属，两者不匹配即告警")
            .arg(nodeLabel(m_model, p.nodeIds.at(maxIndex))));

        ap.verificationIdea = QStringLiteral(
            "用起点角色对应的账号，按 %1 逐步操作，观察第 %2 步是否被拒绝。"
            "全程只使用自己名下与另一测试账号名下的对象标识做对比，不触碰真实用户数据。")
            .arg(joinLabels(p.nodeIds, m_model))
            .arg(maxIndex + 1);

        ap.severity = reachesSink(p) ? 5 : 4;
        // 按"目标节点 + 进入它的那一跳"去重：同一处鉴权缺口会让很多条
        // 路径都命中它，逐条报出来只会淹没真正的信号。
        const QString entryEdgeId = p.edgeIds.value(maxIndex - 1);
        ap.dedupeKey = QStringLiteral("privesc|") + p.nodeIds.at(maxIndex)
                     + QLatin1Char('|') + entryEdgeId;
        out.append(ap);
    }

    return out;
}

// ------------------------------------------------------------------ 无保护转换

QVector<AttackPath> FlowAnalyzer::uncheckedTransitions() const
{
    QVector<AttackPath> out;

    for (const FlowEdge& e : m_model.edges) {
        const bool noAuth = (e.authCheck == AuthCheck::None);
        const bool unknownAuth = (e.authCheck == AuthCheck::Unknown);
        const bool noDetection = e.detectionPoints.isEmpty();

        if (!noAuth && !(unknownAuth && noDetection))
            continue;

        AttackPath ap;
        ap.kind = PathKind::UncheckedTransition;
        ap.edgeIds.append(e.id);
        ap.nodeIds << e.from << e.to;

        const bool toSink = [&] {
            const FlowNode* n = m_model.node(e.to);
            return n && n->kind == NodeKind::Sink;
        }();

        if (noAuth) {
            ap.title = QStringLiteral("转换无鉴权：%1").arg(e.display());
            ap.reasoning = QStringLiteral(
                "转换 %1（%2 → %3）在模型里标记为 auth_check=none，"
                "%4。若该转换确实完全没有服务端校验，"
                "则任何能触发 %3 的调用方都能执行这一步。")
                .arg(edgeLabel(m_model, e.id),
                     nodeLabel(m_model, e.from),
                     nodeLabel(m_model, e.to),
                     noDetection ? QStringLiteral("且没有任何蓝方检测点")
                                 : QStringLiteral("但有检测点，能被发现却无法被阻断"));
            ap.severity = noDetection ? (toSink ? 5 : 4) : 3;
        } else {
            ap.title = QStringLiteral("转换鉴权状态未确认：%1").arg(e.display());
            ap.reasoning = QStringLiteral(
                "转换 %1（%2 → %3）的 auth_check 是 unknown，"
                "且没有声明任何检测点。\n"
                "这里按最坏情况处理，但要注意：unknown 与 none 不是一回事 —— "
                "unknown 表示\"还没查过\"，需要补全模型或读代码确认。")
                .arg(edgeLabel(m_model, e.id),
                     nodeLabel(m_model, e.from),
                     nodeLabel(m_model, e.to));
            ap.severity = toSink ? 4 : 3;
        }

        ap.falsification = noAuth
            ? QStringLiteral("若该转换实际上有鉴权（例如被中间件、网关或框架注解统一拦截），"
                             "则 auth_check 的标注有误，该假设不成立。")
            : QStringLiteral("若读代码或抓包后确认该转换有强鉴权，则改为 strong 并重新推演。");

        ap.preconditions = e.preconditions;
        ap.detection = e.detectionPoints;
        if (noDetection) {
            ap.detection.append(QStringLiteral(
                "为 %1 增加服务端审计：记录发起主体、目标对象、时间与结果")
                .arg(edgeLabel(m_model, e.id)));
            ap.detection.append(QStringLiteral(
                "若暂时无法加鉴权，先在反向代理层记录该路径的请求，"
                "用于评估真实调用方分布"));
        }

        ap.verificationIdea = QStringLiteral(
            "先读 %1 对应处理函数的鉴权链路（这条不需要发包）；"
            "确需实测时，用无权限会话调用一次并观察是否被拒，"
            "只发一次、不做批量探测。")
            .arg(edgeLabel(m_model, e.id));

        out.append(ap);
    }

    return out;
}

// ------------------------------------------------------------------ 跨信任边界

QVector<AttackPath> FlowAnalyzer::boundaryCrossings(const QVector<Path>& paths) const
{
    QVector<AttackPath> out;

    for (const Path& p : paths) {
        for (int i = 0; i < p.nodeIds.size(); ++i) {
            const FlowNode* n = m_model.node(p.nodeIds.at(i));
            if (!n || n->kind != NodeKind::Boundary)
                continue;

            // 进入边界的这一跳有没有重校验
            if (i > 0 && entersWithoutStrongAuth(p, i)) {
                const FlowEdge* e = m_model.edge(p.edgeIds.at(i - 1));

                AttackPath ap;
                ap.kind = PathKind::BoundaryCrossing;
                ap.nodeIds = p.nodeIds.first(i + 1);
                ap.edgeIds = p.edgeIds.first(i);
                ap.title = QStringLiteral("跨越信任边界时未重校验：%1").arg(n->label);

                ap.reasoning = QStringLiteral(
                    "路径 %1 经过边界 %2，进入边界的那一跳 %3 不是强鉴权。"
                    "跨边界时若不重新校验主体身份，上游传入的身份断言就会被直接信任 —— "
                    "上游一旦可控（或被绕过），越权就成立。")
                    .arg(joinLabels(ap.nodeIds, m_model),
                         nodeLabel(m_model, n->id),
                         e ? edgeLabel(m_model, e->id) : QStringLiteral("(缺失)"));

                ap.falsification = QStringLiteral(
                    "若边界处的服务在入口做了主体重校验（例如重新解析会话而不信任上游 header），"
                    "则该假设不成立。确认方式：读边界服务的鉴权入口。");

                if (e) {
                    ap.preconditions = e->preconditions;
                    ap.detection = e->detectionPoints;
                }
                ap.detection.append(QStringLiteral(
                    "在 %1 记录完整调用上下文（调用方、被调用方、声明的发起主体），"
                    "对跨边界调用的主体不一致率做告警").arg(nodeLabel(m_model, n->id)));

                ap.verificationIdea = QStringLiteral(
                    "确认边界处是否重新解析身份（读配置/代码即可，无需发包）。"
                    "若确需实测，只做一次，且不做身份篡改的批量尝试。");

                ap.severity = reachesSink(p) ? 5 : 4;
                // 按"边界节点 + 进入它的那一跳"去重，理由同权限跃迁。
                ap.dedupeKey = QStringLiteral("boundary|") + n->id
                             + QLatin1Char('|') + (e ? e->id : QString());
                out.append(ap);
                break;   // 同一路径只报一次边界问题
            }
        }
    }

    return out;
}

// ------------------------------------------------------------------ 不变式冲突

QVector<AttackPath> FlowAnalyzer::invariantRisks(const QVector<Path>& paths) const
{
    QVector<AttackPath> out;

    for (const Invariant& inv : m_model.invariants) {
        if (inv.relatedNodes.size() < 2)
            continue;

        // 同一个不变式往往被多条路径命中，其中短的常常就是长的前缀 ——
        // 若 A 的可疑步集合是 B 的子集，A 能说明的东西 B 全都包含了，
        // A 就只是噪声。先收集，最后只留"极大"的那几条。
        struct Cand
        {
            AttackPath ap;
            QSet<QString> riskyIds;
        };
        QVector<Cand> cand;

        for (const Path& p : paths) {
            // 这条路径覆盖了几个相关节点
            QVector<int> hitIndexes;
            for (int i = 0; i < p.nodeIds.size(); ++i) {
                if (inv.relatedNodes.contains(p.nodeIds.at(i)))
                    hitIndexes.append(i);
            }
            if (hitIndexes.size() < 2)
                continue;

            // 两个相关节点之间有没有"可回退/可重复/异步"的步
            QStringList riskySteps;
            QSet<QString> riskyIds;
            for (int i = hitIndexes.first() + 1; i <= hitIndexes.last(); ++i) {
                const FlowEdge* e = m_model.edge(p.edgeIds.at(i - 1));
                if (!e)
                    continue;
                if (e->reversible) {
                    riskySteps.append(QStringLiteral("%1（可回退）").arg(edgeLabel(m_model, e->id)));
                    riskyIds.insert(e->id + QStringLiteral(":rev"));
                }
                if (e->repeatable) {
                    riskySteps.append(QStringLiteral("%1（可重复提交）").arg(edgeLabel(m_model, e->id)));
                    riskyIds.insert(e->id + QStringLiteral(":rep"));
                }
                if (e->async_) {
                    riskySteps.append(QStringLiteral("%1（异步，存在竞态窗口）").arg(edgeLabel(m_model, e->id)));
                    riskyIds.insert(e->id + QStringLiteral(":asy"));
                }
            }
            if (riskySteps.isEmpty())
                continue;

            AttackPath ap;
            ap.kind = PathKind::InvariantViolation;
            ap.invariantId = inv.id;
            ap.nodeIds = p.nodeIds.first(hitIndexes.last() + 1);
            ap.edgeIds = p.edgeIds.first(hitIndexes.last());
            ap.title = QStringLiteral("可能使不变式不成立：%1").arg(inv.statement);

            ap.reasoning = QStringLiteral(
                "不变式「%1」涉及节点 %2。\n"
                "路径 %3 依次经过了其中 %4 个，且在它们之间存在以下步态：%5。\n"
                "若这些步态在服务端没有被前置状态断言拦住，"
                "那么按这个顺序操作就可能让不变式在中途被破坏而系统不察觉。")
                .arg(inv.statement,
                     inv.relatedNodes.join(QStringLiteral(", ")),
                     joinLabels(ap.nodeIds, m_model))
                .arg(hitIndexes.size())
                .arg(riskySteps.join(QStringLiteral("；")));

            ap.falsification = QStringLiteral(
                "按该序列在测试账号上手工走一遍，每一步之后检查「%1」是否仍然成立。"
                "若每一步之后不变式都保持成立（例如服务端在状态转换处有前置断言），"
                "则该假设不成立。").arg(inv.statement);

            for (const QString& eid : ap.edgeIds) {
                if (const FlowEdge* e = m_model.edge(eid)) {
                    const QStringList merged = e->preconditions;
                    for (const QString& pc : merged) {
                        if (!ap.preconditions.contains(pc))
                            ap.preconditions.append(pc);
                    }
                    for (const QString& d : e->detectionPoints) {
                        if (!ap.detection.contains(d))
                            ap.detection.append(d);
                    }
                }
            }

            if (!inv.relatedData.isEmpty()) {
                ap.detection.append(QStringLiteral(
                    "为 %1 增加不可变审计：每次变更记录 before/after 与发起主体，"
                    "使不变式被破坏时可回溯").arg(inv.relatedData.join(QStringLiteral("、"))));
            }
            ap.detection.append(QStringLiteral(
                "在状态转换处加前置状态断言，违反即拒绝并告警"));

            ap.verificationIdea = QStringLiteral(
                "构造一条覆盖该序列的最小操作路径，每步之后读一次 %1 的值，"
                "确认是否出现不变式不成立的状态。全部使用自己名下的测试对象。")
                .arg(inv.relatedData.isEmpty() ? QStringLiteral("相关数据")
                                               : inv.relatedData.join(QStringLiteral("、")));

            ap.severity = reachesSink(p) ? 5 : 3;
            ap.dedupeKey = QStringLiteral("inv|") + inv.id
                         + QLatin1Char('|') + QStringList(riskySteps).join(QLatin1Char(','));

            Cand c;
            c.ap = ap;
            c.riskyIds = riskyIds;
            cand.append(c);
        }

        // 集合大的在前，然后丢掉被已有集合包含的（含完全相等）。
        std::stable_sort(cand.begin(), cand.end(), [](const Cand& a, const Cand& b) {
            return a.riskyIds.size() > b.riskyIds.size();
        });

        QVector<QSet<QString>> kept;
        for (const Cand& c : cand) {
            bool subsumed = false;
            for (const QSet<QString>& k : kept) {
                bool subset = true;
                for (const QString& s : c.riskyIds) {
                    if (!k.contains(s)) {
                        subset = false;
                        break;
                    }
                }
                if (subset) {
                    subsumed = true;
                    break;
                }
            }
            if (subsumed)
                continue;
            kept.append(c.riskyIds);
            out.append(c.ap);
        }
    }

    return out;
}

// ------------------------------------------------------------------ 时序异常

QVector<AttackPath> FlowAnalyzer::orderAnomalies(const QVector<Path>& paths) const
{
    QVector<AttackPath> out;

    for (const Path& p : paths) {
        // 只看**终止于**关键动作的路径。不限定的话，同一个 sink 会被
        // 它前面的所有前缀各报一次，结论数量爆炸。
        if (p.nodeIds.isEmpty())
            continue;
        const FlowNode* last = m_model.node(p.nodeIds.last());
        if (!last || last->kind != NodeKind::Sink)
            continue;

        QStringList risky;
        for (const QString& eid : p.edgeIds) {
            const FlowEdge* e = m_model.edge(eid);
            if (!e)
                continue;
            if (e->repeatable)
                risky.append(QStringLiteral("%1（可重复提交）").arg(edgeLabel(m_model, e->id)));
            if (e->reversible)
                risky.append(QStringLiteral("%1（可回退后重做）").arg(edgeLabel(m_model, e->id)));
            if (e->async_)
                risky.append(QStringLiteral("%1（异步，可并发竞争）").arg(edgeLabel(m_model, e->id)));
        }

        // 路径结束时回到过已访问过的状态（模型里标了回边）
        if (risky.isEmpty())
            continue;

        AttackPath ap;
        ap.kind = PathKind::OrderAnomaly;
        ap.nodeIds = p.nodeIds;
        ap.edgeIds = p.edgeIds;
        ap.title = QStringLiteral("抵达关键动作的路径包含可乱序的步：%1")
                       .arg(nodeLabel(m_model, p.nodeIds.last()));

        ap.reasoning = QStringLiteral(
            "路径 %1 最终抵达关键动作 %2，途中包含：%3。\n"
            "若服务端不校验前置状态、也没有幂等键，"
            "这些步就可以被重复提交、乱序执行或在回退后重做，"
            "从而绕过为\"正常顺序\"设计的校验。")
            .arg(joinLabels(p.nodeIds, m_model),
                 nodeLabel(m_model, p.nodeIds.last()),
                 risky.join(QStringLiteral("；")));

        ap.falsification = QStringLiteral(
            "若关键动作所在服务对前置状态做了断言，或请求带幂等键且服务端强制去重，"
            "则该假设不成立。确认方式：读该处理函数的状态校验与幂等实现。");

        for (const QString& eid : p.edgeIds) {
            if (const FlowEdge* e = m_model.edge(eid)) {
                for (const QString& pc : e->preconditions) {
                    if (!ap.preconditions.contains(pc))
                        ap.preconditions.append(pc);
                }
                for (const QString& d : e->detectionPoints) {
                    if (!ap.detection.contains(d))
                        ap.detection.append(d);
                }
            }
        }
        ap.detection.append(QStringLiteral(
            "为 %1 增加前置状态断言与幂等键，拒绝乱序与重复提交")
            .arg(nodeLabel(m_model, p.nodeIds.last())));
        ap.detection.append(QStringLiteral(
            "记录状态跳变序列，对非常规跳转（跳步、回退后前进）告警"));

        ap.verificationIdea = QStringLiteral(
            "用同一会话把路径中的某一步提交两次，观察第二次是否被拒；"
            "再尝试跳过中间步直接触发关键动作。全程只操作自己名下的对象。");

        ap.severity = 4;
        ap.dedupeKey = QStringLiteral("order|") + p.nodeIds.last()
                     + QLatin1Char('|') + QStringList(risky).join(QLatin1Char(','));
        out.append(ap);
    }

    return out;
}

// ------------------------------------------------------------------ 保护缺失

QVector<AttackPath> FlowAnalyzer::missingSafeguards() const
{
    QVector<AttackPath> out;

    // ---- 关键动作缺少强鉴权入口
    for (const FlowNode& n : m_model.nodes) {
        if (n.kind != NodeKind::Sink)
            continue;

        const QVector<FlowEdge> in = m_model.incoming(n.id);
        bool hasStrong = false;
        for (const FlowEdge& e : in) {
            if (e.authCheck == AuthCheck::Strong)
                hasStrong = true;
        }

        if (hasStrong || in.isEmpty())
            continue;

        AttackPath ap;
        ap.kind = PathKind::MissingSafeguard;
        ap.nodeIds << n.id;
        for (const FlowEdge& e : in)
            ap.edgeIds.append(e.id);

        ap.title = QStringLiteral("关键动作没有强鉴权入口：%1").arg(n.label);
        ap.reasoning = QStringLiteral(
            "节点 %1 被标记为关键动作（sink），触及 %2。\n"
            "它的全部 %3 条入边中，没有任何一条被标记为强鉴权。\n"
            "要么确实缺少对象级授权，要么是模型没标全 —— 两者都需要确认。")
            .arg(nodeLabel(m_model, n.id),
                 n.dataTouched.isEmpty() ? QStringLiteral("(未标注数据)")
                                         : n.dataTouched.join(QStringLiteral("、")))
            .arg(in.size());

        ap.falsification = QStringLiteral(
            "若这些入边实际上有强鉴权但模型标注有误，则该假设不成立。"
            "确认方式：读这些转换对应的服务端处理函数。");

        ap.detection.append(QStringLiteral("为该关键动作补齐对象级授权校验"));
        ap.detection.append(QStringLiteral("记录每次关键动作的主体、对象、前后值，做不可变审计"));
        ap.verificationIdea = QStringLiteral(
            "读代码确认鉴权链路；确需实测时用无权限会话单次调用，不做批量探测。");
        ap.severity = 4;

        out.append(ap);
    }

    // ---- 关键资源没有不变式覆盖
    QHash<QString, QStringList> dataToNodes;
    for (const FlowNode& n : m_model.nodes) {
        for (const QString& d : n.dataTouched)
            dataToNodes[d].append(n.id);
    }

    for (auto it = dataToNodes.begin(); it != dataToNodes.end(); ++it) {
        if (it.value().size() < 2)
            continue;

        bool covered = false;
        for (const Invariant& inv : m_model.invariants) {
            if (inv.relatedData.contains(it.key())) {
                covered = true;
                break;
            }
            for (const QString& nid : it.value()) {
                if (inv.relatedNodes.contains(nid))
                    covered = true;
            }
        }
        if (covered)
            continue;

        AttackPath ap;
        ap.kind = PathKind::MissingSafeguard;
        ap.nodeIds = it.value();
        ap.title = QStringLiteral("资源「%1」被多处改动但没有不变式覆盖").arg(it.key());
        ap.reasoning = QStringLiteral(
            "资源 %1 出现在 %2 个节点的 data_touched 里：%3。\n"
            "但没有任何不变式覆盖它。没有不变式就没有判据 —— "
            "推演无法判断这些改动组合起来是否产生了不允许的状态。")
            .arg(it.key())
            .arg(it.value().size())
            .arg(joinLabels(it.value(), m_model));

        ap.falsification = QStringLiteral(
            "若有别的机制保证该资源的完整性（例如数据库约束、单点收口），"
            "且已在模型中体现，则该假设不成立。");

        ap.detection.append(QStringLiteral(
            "为该资源补充业务不变式定义（它必须始终满足什么），"
            "否则所有涉及它的路径都无法判定异常"));
        ap.verificationIdea = QStringLiteral(
            "与业务方确认该资源的不变式，补进模型后重新推演。这一步不需要发包。");
        ap.severity = 2;

        out.append(ap);
    }

    return out;
}

// ------------------------------------------------------------------ 汇总

int FlowAnalyzer::effectiveMaxDepth(int requested, int nodeCount)
{
    if (requested > 0)
        return requested;
    // 简单路径最多经过每个节点一次，所以节点数就是天然的充分上限。
    return qMax(1, nodeCount);
}

AnalysisSummary FlowAnalyzer::analyze(int maxDepth, int maxPaths) const
{
    AnalysisSummary s;
    s.nodeCount = m_model.nodes.size();
    s.edgeCount = m_model.edges.size();
    s.invariantCount = m_model.invariants.size();

    bool truncated = false;
    const QVector<Path> paths =
        enumeratePaths(effectiveMaxDepth(maxDepth, s.nodeCount), maxPaths, &truncated);
    s.enumeratedPaths = paths.size();
    s.truncated = truncated;

    auto merge = [&s](const QVector<AttackPath>& part) {
        for (const AttackPath& ap : part) {
            bool dup = false;
            for (const AttackPath& existing : s.findings) {
                if (existing.key() == ap.key()) {
                    dup = true;
                    break;
                }
            }
            if (!dup)
                s.findings.append(ap);
        }
    };

    // 六项分析共用同一份 paths，不再各自枚举一遍。
    merge(privilegeEscalation(paths));
    merge(boundaryCrossings(paths));
    merge(uncheckedTransitions());
    merge(invariantRisks(paths));
    merge(orderAnomalies(paths));
    merge(missingSafeguards());

    std::stable_sort(s.findings.begin(), s.findings.end(),
                     [](const AttackPath& a, const AttackPath& b) {
        if (a.severity != b.severity)
            return a.severity > b.severity;
        return static_cast<int>(a.kind) < static_cast<int>(b.kind);
    });

    return s;
}

// ------------------------------------------------------------------ 代理上下文

QJsonObject FlowAnalyzer::toAgentContext(const AnalysisSummary& summary) const
{
    QJsonObject root;
    root[QStringLiteral("schema")] = QStringLiteral("pts-threat/1");
    root[QStringLiteral("model")] = m_model.toJson();

    root[QStringLiteral("deterministic_findings")] = [&] {
        QJsonArray arr;
        for (const AttackPath& ap : summary.findings) {
            QJsonObject o;
            o[QStringLiteral("kind")] = pathKindToString(ap.kind);
            o[QStringLiteral("title")] = ap.title;
            o[QStringLiteral("severity")] = ap.severity;
            o[QStringLiteral("path_nodes")] = QJsonArray::fromStringList(ap.nodeIds);
            o[QStringLiteral("path_edges")] = QJsonArray::fromStringList(ap.edgeIds);
            o[QStringLiteral("reasoning")] = ap.reasoning;
            o[QStringLiteral("falsification")] = ap.falsification;

            if (!ap.invariantId.isEmpty())
                o[QStringLiteral("invariant_id")] = ap.invariantId;
            if (!ap.preconditions.isEmpty())
                o[QStringLiteral("preconditions")] = QJsonArray::fromStringList(ap.preconditions);
            if (!ap.detection.isEmpty())
                o[QStringLiteral("known_detection_points")] =
                    QJsonArray::fromStringList(ap.detection);
            if (!ap.verificationIdea.isEmpty())
                o[QStringLiteral("verification_idea")] = ap.verificationIdea;

            // 证据层级与置信度一起给出，避免下游把 L1 结构推断当成已确认事实。
            o[QStringLiteral("evidence_level")] = QStringLiteral("L1");
            o[QStringLiteral("confidence")] = ap.confidence;
            o[QStringLiteral("verified")] = ap.verified;
            arr.append(o);
        }
        return arr;
    }();

    root[QStringLiteral("stats")] = [&] {
        QJsonObject o;
        o[QStringLiteral("nodes")] = summary.nodeCount;
        o[QStringLiteral("edges")] = summary.edgeCount;
        o[QStringLiteral("invariants")] = summary.invariantCount;
        o[QStringLiteral("enumerated_paths")] = summary.enumeratedPaths;
        o[QStringLiteral("truncated")] = summary.truncated;
        return o;
    }();

    root[QStringLiteral("contract")] = QStringLiteral(
        "上面的 deterministic_findings 是图分析算出来的结构性问题，不是漏洞结论 —— "
        "它们只是\"这个形状可疑\"。你的任务是补充机器算不出来的部分：\n"
        "1. 站在一个权限受限的远程攻击者角度，指出该模型里哪些节点/边的语义"
        "被你怀疑，以及为什么（要具体到机制，不是\"输入未过滤\"这种套话）。\n"
        "2. 每条假设必须给出可证伪点：什么观测能推翻它。写不出可证伪点的不要提。\n"
        "3. 同时给出蓝方检测点：如果这条假设成立，防守方在哪一层能观测到。\n"
        "4. 不要生成可利用的代码或载荷。验证方案描述到\"做什么、观察什么\"为止，"
        "由人在授权范围内执行。\n"
        "5. 每条结论默认置信度 low —— 模型本身也是假设，"
        "分析器无法验证实际系统是否如模型所描述。\n"
        "6. 模型的字段语义就是你的前提：边上的 auth_check 是人工标注的，"
        "如果某个标注你认为与现实不符，先把\"标注可能错了\"作为一条假设提出来。");

    if (summary.truncated) {
        root[QStringLiteral("warning")] = QStringLiteral(
            "路径枚举被上限截断，stats.truncated 为 true。"
            "本次结论没有覆盖全部可达路径，不能当作完备结果使用。"
            "可提高 --max-paths 或降低模型规模后重跑。");
    }

    return root;
}

} // namespace pts::threat
