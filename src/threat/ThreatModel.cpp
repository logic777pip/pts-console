#include "threat/ThreatModel.h"

#include <QFile>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QSet>

namespace pts::threat {

QString nodeKindToString(NodeKind k)
{
    switch (k) {
    case NodeKind::Entry:    return QStringLiteral("entry");
    case NodeKind::Action:   return QStringLiteral("action");
    case NodeKind::Decision: return QStringLiteral("decision");
    case NodeKind::State:    return QStringLiteral("state");
    case NodeKind::Sink:     return QStringLiteral("sink");
    case NodeKind::Boundary: return QStringLiteral("boundary");
    }
    return QStringLiteral("action");
}

NodeKind nodeKindFromString(const QString& s)
{
    const QString k = s.trimmed().toLower();
    if (k == QLatin1String("entry"))    return NodeKind::Entry;
    if (k == QLatin1String("decision")) return NodeKind::Decision;
    if (k == QLatin1String("state"))    return NodeKind::State;
    if (k == QLatin1String("sink"))     return NodeKind::Sink;
    if (k == QLatin1String("boundary")) return NodeKind::Boundary;
    return NodeKind::Action;
}

QString authCheckToString(AuthCheck a)
{
    switch (a) {
    case AuthCheck::None:    return QStringLiteral("none");
    case AuthCheck::Weak:    return QStringLiteral("weak");
    case AuthCheck::Strong:  return QStringLiteral("strong");
    case AuthCheck::Unknown: return QStringLiteral("unknown");
    }
    return QStringLiteral("unknown");
}

AuthCheck authCheckFromString(const QString& s)
{
    const QString k = s.trimmed().toLower();
    if (k == QLatin1String("none"))   return AuthCheck::None;
    if (k == QLatin1String("weak"))   return AuthCheck::Weak;
    if (k == QLatin1String("strong")) return AuthCheck::Strong;
    return AuthCheck::Unknown;
}

// ------------------------------------------------------------------ 查询

const FlowNode* ThreatModel::node(const QString& id) const
{
    for (const FlowNode& n : nodes) {
        if (n.id == id)
            return &n;
    }
    return nullptr;
}

const FlowEdge* ThreatModel::edge(const QString& id) const
{
    for (const FlowEdge& e : edges) {
        if (e.id == id)
            return &e;
    }
    return nullptr;
}

QVector<FlowEdge> ThreatModel::outgoing(const QString& nodeId) const
{
    QVector<FlowEdge> out;
    for (const FlowEdge& e : edges) {
        if (e.from == nodeId)
            out.append(e);
    }
    return out;
}

QVector<FlowEdge> ThreatModel::incoming(const QString& nodeId) const
{
    QVector<FlowEdge> out;
    for (const FlowEdge& e : edges) {
        if (e.to == nodeId)
            out.append(e);
    }
    return out;
}

QStringList ThreatModel::entryNodeIds() const
{
    QStringList out;
    for (const FlowNode& n : nodes) {
        if (n.kind == NodeKind::Entry)
            out.append(n.id);
    }
    // 没有显式入口时，把没有入边的节点当作入口 —— 图不完整时也能跑
    if (out.isEmpty()) {
        for (const FlowNode& n : nodes) {
            if (incoming(n.id).isEmpty())
                out.append(n.id);
        }
    }
    return out;
}

QStringList ThreatModel::sinkNodeIds() const
{
    QStringList out;
    for (const FlowNode& n : nodes) {
        if (n.kind == NodeKind::Sink)
            out.append(n.id);
    }
    return out;
}

QStringList ThreatModel::validate() const
{
    QStringList problems;

    QSet<QString> ids;
    for (const FlowNode& n : nodes) {
        if (n.id.isEmpty()) {
            problems.append(QStringLiteral("存在 id 为空的节点"));
            continue;
        }
        if (ids.contains(n.id))
            problems.append(QStringLiteral("节点 id 重复: %1").arg(n.id));
        ids.insert(n.id);
    }

    QSet<QString> edgeIds;
    for (const FlowEdge& e : edges) {
        if (e.id.isEmpty())
            problems.append(QStringLiteral("存在 id 为空的边"));
        else if (edgeIds.contains(e.id))
            problems.append(QStringLiteral("边 id 重复: %1").arg(e.id));
        edgeIds.insert(e.id);

        if (!ids.contains(e.from))
            problems.append(QStringLiteral("边 %1 的起点不存在: %2").arg(e.id, e.from));
        if (!ids.contains(e.to))
            problems.append(QStringLiteral("边 %1 的终点不存在: %2").arg(e.id, e.to));
    }

    if (entryNodeIds().isEmpty())
        problems.append(QStringLiteral("没有入口节点，推演无法开始"));

    if (invariants.isEmpty()) {
        problems.append(QStringLiteral(
            "没有声明任何业务不变式。没有不变式就没有判据 —— "
            "推演只能列出结构异常，无法判断哪条路径真正有问题"));
    }

    return problems;
}

// ------------------------------------------------------------------ 序列化

namespace {

QStringList stringsOf(const QJsonValue& v)
{
    QStringList out;
    if (v.isArray()) {
        for (const QJsonValue& item : v.toArray()) {
            const QString s = item.toString().trimmed();
            if (!s.isEmpty())
                out.append(s);
        }
    } else if (v.isString()) {
        const QString s = v.toString().trimmed();
        if (!s.isEmpty())
            out.append(s);
    }
    return out;
}

QJsonArray toArray(const QStringList& list)
{
    return QJsonArray::fromStringList(list);
}

} // namespace

ThreatModel ThreatModel::fromJson(const QJsonObject& root)
{
    ThreatModel m;

    m.name = root.value(QStringLiteral("name")).toString().trimmed();
    m.description = root.value(QStringLiteral("description")).toString().trimmed();
    m.engagementId = root.value(QStringLiteral("engagement_id")).toString().trimmed();
    m.version = root.value(QStringLiteral("version")).toString(QStringLiteral("1.0"));

    for (const QJsonValue& v : root.value(QStringLiteral("nodes")).toArray()) {
        const QJsonObject o = v.toObject();

        FlowNode n;
        n.id = o.value(QStringLiteral("id")).toString().trimmed();
        n.label = o.value(QStringLiteral("label")).toString().trimmed();
        n.description = o.value(QStringLiteral("description")).toString().trimmed();
        n.kind = nodeKindFromString(o.value(QStringLiteral("kind")).toString());
        n.actorRole = o.value(QStringLiteral("actor_role")).toString().trimmed();
        n.requiredTrust = o.value(QStringLiteral("required_trust")).toInt(0);
        n.dataTouched = stringsOf(o.value(QStringLiteral("data_touched")));

        if (n.label.isEmpty())
            n.label = n.id;

        if (n.isValid())
            m.nodes.append(n);
    }

    for (const QJsonValue& v : root.value(QStringLiteral("edges")).toArray()) {
        const QJsonObject o = v.toObject();

        FlowEdge e;
        e.id = o.value(QStringLiteral("id")).toString().trimmed();
        e.from = o.value(QStringLiteral("from")).toString().trimmed();
        e.to = o.value(QStringLiteral("to")).toString().trimmed();
        e.label = o.value(QStringLiteral("label")).toString().trimmed();
        e.condition = o.value(QStringLiteral("condition")).toString().trimmed();
        e.authCheck = authCheckFromString(o.value(QStringLiteral("auth_check")).toString());
        e.preconditions = stringsOf(o.value(QStringLiteral("preconditions")));
        e.detectionPoints = stringsOf(o.value(QStringLiteral("detection_points")));
        e.reversible = o.value(QStringLiteral("reversible")).toBool(false);
        e.repeatable = o.value(QStringLiteral("repeatable")).toBool(false);
        e.async_ = o.value(QStringLiteral("async")).toBool(false);

        if (e.isValid())
            m.edges.append(e);
    }

    for (const QJsonValue& v : root.value(QStringLiteral("invariants")).toArray()) {
        const QJsonObject o = v.toObject();

        Invariant inv;
        inv.id = o.value(QStringLiteral("id")).toString().trimmed();
        inv.statement = o.value(QStringLiteral("statement")).toString().trimmed();
        inv.relatedNodes = stringsOf(o.value(QStringLiteral("related_nodes")));
        inv.relatedData = stringsOf(o.value(QStringLiteral("related_data")));

        if (!inv.statement.isEmpty())
            m.invariants.append(inv);
    }

    return m;
}

QJsonObject ThreatModel::toJson() const
{
    QJsonArray nodeArr;
    for (const FlowNode& n : nodes) {
        QJsonObject o;
        o[QStringLiteral("id")] = n.id;
        o[QStringLiteral("label")] = n.label;
        o[QStringLiteral("description")] = n.description;
        o[QStringLiteral("kind")] = nodeKindToString(n.kind);
        o[QStringLiteral("actor_role")] = n.actorRole;
        o[QStringLiteral("required_trust")] = n.requiredTrust;
        o[QStringLiteral("data_touched")] = toArray(n.dataTouched);
        nodeArr.append(o);
    }

    QJsonArray edgeArr;
    for (const FlowEdge& e : edges) {
        QJsonObject o;
        o[QStringLiteral("id")] = e.id;
        o[QStringLiteral("from")] = e.from;
        o[QStringLiteral("to")] = e.to;
        o[QStringLiteral("label")] = e.label;
        o[QStringLiteral("condition")] = e.condition;
        o[QStringLiteral("auth_check")] = authCheckToString(e.authCheck);
        o[QStringLiteral("preconditions")] = toArray(e.preconditions);
        o[QStringLiteral("detection_points")] = toArray(e.detectionPoints);
        o[QStringLiteral("reversible")] = e.reversible;
        o[QStringLiteral("repeatable")] = e.repeatable;
        o[QStringLiteral("async")] = e.async_;
        edgeArr.append(o);
    }

    QJsonArray invArr;
    for (const Invariant& inv : invariants) {
        QJsonObject o;
        o[QStringLiteral("id")] = inv.id;
        o[QStringLiteral("statement")] = inv.statement;
        o[QStringLiteral("related_nodes")] = toArray(inv.relatedNodes);
        o[QStringLiteral("related_data")] = toArray(inv.relatedData);
        invArr.append(o);
    }

    QJsonObject root;
    root[QStringLiteral("version")] = version;
    root[QStringLiteral("name")] = name;
    root[QStringLiteral("description")] = description;
    root[QStringLiteral("engagement_id")] = engagementId;
    root[QStringLiteral("nodes")] = nodeArr;
    root[QStringLiteral("edges")] = edgeArr;
    root[QStringLiteral("invariants")] = invArr;
    return root;
}

ThreatModel ThreatModel::fromFile(const QString& path, QString* error)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        if (error) *error = QStringLiteral("无法读取 %1: %2").arg(path, f.errorString());
        return {};
    }
    const QByteArray raw = f.readAll();
    f.close();

    QJsonParseError pe{};
    const QJsonDocument doc = QJsonDocument::fromJson(raw, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        if (error) *error = QStringLiteral("不是合法 JSON 对象: %1").arg(pe.errorString());
        return {};
    }

    return fromJson(doc.object());
}

bool ThreatModel::toFile(const QString& path, QString* error) const
{
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (error) *error = QStringLiteral("无法写入 %1: %2").arg(path, f.errorString());
        return false;
    }
    f.write(QJsonDocument(toJson()).toJson(QJsonDocument::Indented));
    f.close();
    return true;
}

} // namespace pts::threat
