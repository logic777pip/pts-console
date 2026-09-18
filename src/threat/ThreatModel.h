#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace pts::threat {

// ------------------------------------------------------------------ 图元素

enum class NodeKind {
    Entry,      // 入口（用户可发起的起点）
    Action,     // 业务动作
    Decision,   // 判定点
    State,      // 状态
    Sink,       // 关键动作：改钱、改权限、导出数据
    Boundary,   // 信任边界（角色/租户/系统之间）
};

QString nodeKindToString(NodeKind k);
NodeKind nodeKindFromString(const QString& s);

// 转换上的鉴权强度。
//
// Unknown 与 None 要分开：Unknown 表示"还没查过"，
// 分析时按最坏情况处理但会标注出来，不与"确认没有鉴权"混为一谈。
enum class AuthCheck {
    None,       // 确认没有鉴权
    Weak,       // 有，但只判登录不判对象归属之类
    Strong,     // 有，且覆盖到对象级/状态级
    Unknown,    // 未确认
};

QString authCheckToString(AuthCheck a);
AuthCheck authCheckFromString(const QString& s);

struct FlowNode
{
    QString id;
    QString label;
    QString description;
    NodeKind kind = NodeKind::Action;

    QString actorRole;         // 预期由哪个角色触发
    int requiredTrust = 0;     // 0=匿名 1=普通用户 2=特权 3=管理
    QStringList dataTouched;   // 触及的关键数据/资源标识

    bool isValid() const { return !id.isEmpty(); }
};

struct FlowEdge
{
    QString id;
    QString from;
    QString to;
    QString label;             // 这一步做什么
    QString condition;         // 触发条件

    AuthCheck authCheck = AuthCheck::Unknown;
    QStringList preconditions; // 前置条件（假设成立需要什么）
    QStringList detectionPoints;   // 蓝方能观测到什么

    // 步态属性。默认**都是 false** —— 必须由模型作者显式声明。
    // 默认 true 的话几乎每条路径都会触发"可乱序"告警，把真正的信号溟没掉。
    // 默认 false 的含义是"假定服务端拒绝了这种情况"，也就是把怀疑
    // 集中到作者明确标记为可疑的地方。
    bool reversible = false;   // 该步是否可撤销/回退
    bool repeatable = false;   // 该步是否可重复提交
    bool async_ = false;       // 是否异步（存在竞态窗口）

    QString display() const { return label.isEmpty() ? id : label; }
    bool isValid() const { return !id.isEmpty() && !from.isEmpty() && !to.isEmpty(); }
};

// 业务不变式：必须始终成立的规则。
// 推演的价值一半来自这里 —— 没有不变式，"这条路径有没有问题"就没有判据。
struct Invariant
{
    QString id;
    QString statement;
    QStringList relatedNodes;
    QStringList relatedData;
};

struct ThreatModel
{
    QString name;
    QString description;
    QString engagementId;
    QString version = QStringLiteral("1.0");

    QVector<FlowNode> nodes;
    QVector<FlowEdge> edges;
    QVector<Invariant> invariants;

    // ---- 查询
    const FlowNode* node(const QString& id) const;
    const FlowEdge* edge(const QString& id) const;
    QVector<FlowEdge> outgoing(const QString& nodeId) const;
    QVector<FlowEdge> incoming(const QString& nodeId) const;
    QStringList entryNodeIds() const;
    QStringList sinkNodeIds() const;

    // ---- 校验（结构问题，不是安全问题）
    QStringList validate() const;

    // ---- 序列化
    static ThreatModel fromJson(const QJsonObject& root);
    QJsonObject toJson() const;

    static ThreatModel fromFile(const QString& path, QString* error = nullptr);
    bool toFile(const QString& path, QString* error = nullptr) const;
};

} // namespace pts::threat
