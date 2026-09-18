#pragma once

#include "threat/ThreatModel.h"

#include <QString>
#include <QStringList>
#include <QVector>

namespace pts::threat {

// 推演结论的类别。
//
// 注意：这里产出的全部是**假设**，不是已验证漏洞。
// 分析器只能做结构推断（这是它擅长的：穷举、找降级、找缺失），
// 它没有任何办法验证实际系统是否真的如模型所描述。
// 所以每一条都带可证伪点，且默认置信度为 low，由人复核后升级。
enum class PathKind {
    PrivilegeEscalation,   // 低权限起点抵达高信任节点，且途中无强鉴权
    UncheckedTransition,   // 转换无鉴权且无检测点
    BoundaryCrossing,      // 跨越信任边界但边界处未重校验
    InvariantViolation,    // 可能使某条业务不变式不成立
    OrderAnomaly,          // 可乱序 / 重复 / 回退重做
    MissingSafeguard,      // 关键动作缺少应有的保护
};

QString pathKindToString(PathKind k);
QString pathKindLabel(PathKind k);

struct AttackPath
{
    PathKind kind = PathKind::UncheckedTransition;
    QString title;

    QStringList nodeIds;
    QStringList edgeIds;

    QString reasoning;          // 为什么可疑（结构化推演，不是"感觉不安全"）
    QString falsification;      // 可证伪点：什么观测能推翻它
    QStringList preconditions;  // 假设成立需要的前置条件
    QStringList detection;      // 蓝方检测点（已有的 + 建议补充的）
    QString verificationIdea;   // 建议的验证方案（描述，非代码）

    QString invariantId;        // 与哪条不变式相关
    int severity = 1;           // 1..5，影响面
    QString confidence = QStringLiteral("low");   // 默认 low，人工复核后升级
    bool verified = false;
    bool excluded = false;      // 操作员判定为不成立
    QString operatorNote;

    // 去重键。
    //
    // 路径类结论不能用整条路径做键：同一个关键动作会被几十条不同路径
    // 命中，逐条报出来只会淹没真正的信号。这里由分析器填"可疑步集合"，
    // 同一个问题只报一次。
    QString dedupeKey;

    QString key() const;
};

struct AnalysisSummary
{
    int nodeCount = 0;
    int edgeCount = 0;
    int invariantCount = 0;
    int enumeratedPaths = 0;
    bool truncated = false;     // 路径枚举是否因上限被截断
    QVector<AttackPath> findings;
};

// 全流程业务时序推演。
//
// 做的是确定性图分析：穷举可达路径、检测鉴权等级降级、找无检测点的转换、
// 找不变式冲突、找缺失的保护。不做的是"想象攻击者会怎么想" ——
// 那部分交给 AI 代理，它提出的假设通过同一套结构提交进来被渲染和复核。
class FlowAnalyzer
{
public:
    // 枚举出来的候选路径（节点序列 + 转换序列）。
    //
    // 提前声明在这里，因为下面每一项分析都以它为输入 —— 六项分析
    // 共用同一份路径集合，结论才能彼此一致、互相参照。
    struct Path
    {
        QStringList nodeIds;
        QStringList edgeIds;
    };

    explicit FlowAnalyzer(const ThreatModel& model);

    // maxDepth <= 0 表示按图规模自适应：简单路径不会超过节点数，
    // 所以默认取节点数就不会漏掉深路径。固定默认值是危险的 ——
    // 它会在不报错的情况下静默漏掉更长但完全可达的路径。
    AnalysisSummary analyze(int maxDepth = 0, int maxPaths = 4000) const;

    static int effectiveMaxDepth(int requested, int nodeCount);

    // 分项，便于界面按需开关
    QVector<AttackPath> privilegeEscalation(const QVector<Path>& paths) const;
    QVector<AttackPath> uncheckedTransitions() const;
    QVector<AttackPath> boundaryCrossings(const QVector<Path>& paths) const;
    QVector<AttackPath> invariantRisks(const QVector<Path>& paths) const;
    QVector<AttackPath> orderAnomalies(const QVector<Path>& paths) const;
    QVector<AttackPath> missingSafeguards() const;

    // 供 AI 代理消费的上下文：模型 + 确定性发现
    QJsonObject toAgentContext(const AnalysisSummary& summary) const;

private:
    QVector<Path> enumeratePaths(int maxDepth, int maxPaths, bool* truncated) const;

    // 路径上是否出现"信任跃迁"：进入某节点的跳没有强鉴权
    bool entersWithoutStrongAuth(const Path& path, int index) const;

    // 沿路径收集蓝方检测点
    QStringList collectedDetection(const Path& path) const;

    // 该路径是否抵达关键动作
    bool reachesSink(const Path& path) const;

    const ThreatModel& m_model;
};

} // namespace pts::threat
