#pragma once

#include "threat/FlowAnalyzer.h"
#include "threat/ThreatModel.h"

#include <QGraphicsView>
#include <QHash>
#include <QSet>

class QGraphicsScene;

namespace pts {

class GraphNodeItem;
class GraphEdgeItem;

// 威胁模型的可视化。
//
// 只画模型里显式声明了的东西 —— 图上每一条线都对应 JSON 里的一条边，
// 没有边的地方就真的没有线。分析结论是叠加在上面的高亮层，不是图本身。
// 这一点是刻意的：图被误读成"系统实际长这样"的代价，比图不好看要大得多。
class ThreatGraphView : public QGraphicsView
{
    Q_OBJECT

public:
    explicit ThreatGraphView(QWidget* parent = nullptr);

    void setModel(const threat::ThreatModel& model);
    void setFindings(const QVector<threat::AttackPath>& findings);

    // 高亮一条结论覆盖的节点与转换，其余淡出。
    // 节点为空表示取消高亮。
    void highlightPath(const QStringList& nodeIds, const QStringList& edgeIds);
    void clearHighlight();

    void setShowEdgeLabels(bool on);
    void setShowDetectionPoints(bool on);
    void setShowOnlySuspicious(bool on);

    void zoomIn();
    void zoomOut();
    void fitAll();

    // 导出当前视图为 PNG。失败时返回 false 并填 error。
    bool savePng(const QString& path, QString* error);

signals:
    void nodeActivated(const QString& nodeId);
    void backgroundClicked();

protected:
    void wheelEvent(QWheelEvent* e) override;
    void mousePressEvent(QMouseEvent* e) override;

private:
    void rebuild();
    void refreshEmphasis();
    QString nodeAt(const QPoint& viewPos) const;

    threat::ThreatModel m_model;
    QVector<threat::AttackPath> m_findings;
    QGraphicsScene* m_scene = nullptr;

    QHash<QString, GraphNodeItem*> m_nodes;
    QHash<QString, GraphEdgeItem*> m_edges;

    // 出现在任一推演结论里的节点 / 转换。用来在"只看可疑"模式下过滤。
    QSet<QString> m_hotNodes;
    QSet<QString> m_hotEdges;

    QSet<QString> m_hlNodes;
    QSet<QString> m_hlEdges;
    bool m_hasHighlight = false;
    QString m_selectedNode;

    bool m_showEdgeLabels = true;
    bool m_showDetection = true;
    bool m_onlySuspicious = false;
};

} // namespace pts
