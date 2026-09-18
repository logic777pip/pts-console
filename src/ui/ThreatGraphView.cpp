#include "ui/ThreatGraphView.h"

#include <QApplication>
#include <QDir>
#include <QFont>
#include <QFontMetrics>
#include <QGraphicsItem>
#include <QGraphicsScene>
#include <QImage>
#include <QLineF>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPolygonF>
#include <QQueue>
#include <QStyleOptionGraphicsItem>
#include <QWheelEvent>
#include <QtMath>

#include <cmath>
#include <utility>

namespace pts {

namespace {

// 布局尺寸
constexpr qreal kNodeW = 178.0;
constexpr qreal kNodeH = 56.0;
constexpr qreal kGapX = 116.0;
constexpr qreal kGapY = 30.0;

QColor nodeFill(threat::NodeKind k)
{
    switch (k) {
    case threat::NodeKind::Entry:    return QColor(32, 74, 52);
    case threat::NodeKind::Action:   return QColor(32, 56, 92);
    case threat::NodeKind::Decision: return QColor(64, 46, 92);
    case threat::NodeKind::State:    return QColor(52, 56, 64);
    case threat::NodeKind::Sink:     return QColor(96, 38, 42);
    case threat::NodeKind::Boundary: return QColor(96, 64, 24);
    }
    return QColor(52, 56, 64);
}

QColor nodeBorder(threat::NodeKind k)
{
    switch (k) {
    case threat::NodeKind::Entry:    return QColor(96, 186, 130);
    case threat::NodeKind::Action:   return QColor(96, 148, 216);
    case threat::NodeKind::Decision: return QColor(158, 126, 224);
    case threat::NodeKind::State:    return QColor(148, 158, 172);
    case threat::NodeKind::Sink:     return QColor(224, 118, 118);
    case threat::NodeKind::Boundary: return QColor(228, 168, 82);
    }
    return QColor(148, 158, 172);
}

QString nodeKindLabel(threat::NodeKind k)
{
    switch (k) {
    case threat::NodeKind::Entry:    return QStringLiteral("入口");
    case threat::NodeKind::Action:   return QStringLiteral("动作");
    case threat::NodeKind::Decision: return QStringLiteral("判定");
    case threat::NodeKind::State:    return QStringLiteral("状态");
    case threat::NodeKind::Sink:     return QStringLiteral("关键动作");
    case threat::NodeKind::Boundary: return QStringLiteral("信任边界");
    }
    return QStringLiteral("节点");
}

// 边的标签字体。paint() 与标签尺寸估算必须用同一个字体，
// 否则避让算出来的矩形与实际画出来的对不上，还是会压在一起。
QFont edgeLabelFont()
{
    QFont f = QApplication::font();
    f.setPointSizeF(qMax(7.5, f.pointSizeF() - 1.5));
    f.setBold(false);
    return f;
}

// 鉴权强度直接用线型表达：实线=强，虚线=弱，点线=未确认，红色点线=确认无鉴权。
// 这样一眼就能看出"哪一跳是在裸奔"，不用去点开每条边。
QPen authPen(threat::AuthCheck a)
{
    QPen pen;
    switch (a) {
    case threat::AuthCheck::Strong:
        pen = QPen(QColor(104, 152, 112), 1.8);
        pen.setStyle(Qt::SolidLine);
        break;
    case threat::AuthCheck::Weak:
        pen = QPen(QColor(176, 156, 92), 1.8);
        pen.setStyle(Qt::DashLine);
        break;
    case threat::AuthCheck::Unknown:
        pen = QPen(QColor(198, 132, 76), 1.8);
        pen.setStyle(Qt::DotLine);
        break;
    case threat::AuthCheck::None:
        pen = QPen(QColor(226, 92, 92), 2.2);
        pen.setStyle(Qt::DotLine);
        break;
    }
    return pen;
}

// 回边（目标在源左边或同一列）从下方绕行，避免直接穿过节点。
QPainterPath routeEdge(const QRectF& from, const QRectF& to)
{
    QPainterPath path;
    if (to.center().x() > from.center().x() + 8.0) {
        const QPointF p1(from.right(), from.center().y());
        const QPointF p2(to.left(), to.center().y());
        const qreal dx = (p2.x() - p1.x()) * 0.5;
        path.moveTo(p1);
        path.cubicTo(p1 + QPointF(dx, 0), p2 - QPointF(dx, 0), p2);
        return path;
    }

    if (qFuzzyCompare(from.center().x(), to.center().x())
        && from.top() != to.top()) {
        // 同一列内的回边，从左侧绕
        const qreal x = qMin(from.left(), to.left()) - 34.0;
        path.moveTo(from.left(), from.center().y());
        path.cubicTo(QPointF(x, from.center().y()),
                     QPointF(x, to.center().y()),
                     QPointF(to.left(), to.center().y()));
        return path;
    }

    const QPointF p1(from.center().x(), from.bottom());
    const QPointF p2(to.center().x(), to.bottom());
    const qreal drop = qMax(from.bottom(), to.bottom()) + 38.0;
    path.moveTo(p1);
    path.cubicTo(QPointF(p1.x(), drop), QPointF(p2.x(), drop), p2);
    return path;
}

} // namespace

// ------------------------------------------------------------------ 节点

class GraphNodeItem : public QGraphicsItem
{
public:
    explicit GraphNodeItem(const threat::FlowNode& n) : m_node(n) {}

    QRectF boundingRect() const override
    {
        // 多留边距，供高亮柔光与选中描边使用
        return QRectF(-6, -6, kNodeW + 12, kNodeH + 12);
    }

    void paint(QPainter* p, const QStyleOptionGraphicsItem*, QWidget*) override
    {
        p->setRenderHint(QPainter::Antialiasing, true);

        const QRectF r(0, 0, kNodeW, kNodeH);

        QColor border = nodeBorder(m_node.kind);
        qreal width = m_node.kind == threat::NodeKind::Boundary ? 2.4 : 1.6;

        if (m_hot) {
            border = QColor(232, 148, 64);
            width = qMax(width, 2.2);
        }
        if (m_highlighted) {
            border = QColor(122, 220, 255);
            width = 3.0;
        }
        if (m_selected) {
            border = QColor(255, 255, 255);
            width = 3.0;
        }

        if (m_highlighted || m_selected) {
            p->setPen(Qt::NoPen);
            p->setBrush(m_selected ? QColor(255, 255, 255, 38) : QColor(122, 220, 255, 52));
            p->drawRoundedRect(r.adjusted(-5, -5, 5, 5), 11, 11);
        }

        QPen pen(border, width);
        if (m_node.kind == threat::NodeKind::Boundary)
            pen.setStyle(Qt::DashLine);
        p->setPen(pen);
        p->setBrush(nodeFill(m_node.kind));
        p->drawRoundedRect(r, 8, 8);

        // 标题
        QFont f = p->font();
        f.setBold(true);
        f.setPointSizeF(qMax(8.0, f.pointSizeF()));
        p->setFont(f);
        p->setPen(QColor(240, 244, 248));

        const QString title = m_node.label.isEmpty() ? m_node.id : m_node.label;
        QFontMetrics fm(f);
        const QRectF titleRect(11, 6, kNodeW - 22, 21);
        p->drawText(titleRect, Qt::AlignLeft | Qt::AlignVCenter,
                    fm.elidedText(title, Qt::ElideRight, int(titleRect.width())));

        // 副标题：类型 · 信任级别 · 角色
        QFont sf = f;
        sf.setBold(false);
        sf.setPointSizeF(qMax(7.5, f.pointSizeF() - 1.5));
        p->setFont(sf);
        p->setPen(QColor(170, 182, 196));

        QStringList meta;
        meta << nodeKindLabel(m_node.kind);
        if (m_node.requiredTrust > 0)
            meta << QStringLiteral("信任 %1").arg(m_node.requiredTrust);
        if (!m_node.actorRole.isEmpty())
            meta << m_node.actorRole;

        QFontMetrics sfm(sf);
        const QRectF metaRect(11, 29, kNodeW - 22, 18);
        p->drawText(metaRect, Qt::AlignLeft | Qt::AlignVCenter,
                    sfm.elidedText(meta.join(QStringLiteral(" · ")), Qt::ElideRight,
                                   int(metaRect.width())));

        if (m_node.kind == threat::NodeKind::Sink) {
            p->setPen(QPen(QColor(214, 122, 122), 2));
            p->drawLine(QPointF(r.left() + 11, r.bottom() - 5),
                        QPointF(r.right() - 11, r.bottom() - 5));
        }
    }

    QString id() const { return m_node.id; }

    void setEmphasis(bool hot, bool highlighted, bool selected)
    {
        if (m_hot == hot && m_highlighted == highlighted && m_selected == selected)
            return;
        m_hot = hot;
        m_highlighted = highlighted;
        m_selected = selected;
        update();
    }

private:
    threat::FlowNode m_node;
    bool m_hot = false;
    bool m_highlighted = false;
    bool m_selected = false;
};

// ------------------------------------------------------------------ 转换

class GraphEdgeItem : public QGraphicsItem
{
public:
    GraphEdgeItem(const threat::FlowEdge& e, const QPainterPath& path)
        : m_edge(e), m_path(path)
    {
        m_anchor = path.pointAtPercent(0.5);
        m_labelCenter = m_anchor;
    }

    // 标签所占的矩形尺寸。避让计算要用它。
    QSizeF labelSize() const
    {
        const QFontMetrics fm(edgeLabelFont());
        const QString text = m_edge.label.isEmpty() ? m_edge.id : m_edge.label;
        const QRectF r = fm.boundingRect(text);
        return QSizeF(r.width() + 14, r.height() + 7);
    }

    void setLabelCenter(const QPointF& p)
    {
        m_labelCenter = p;
    }

    void setAnchor(const QPointF& p)
    {
        m_anchor = p;
    }

    QRectF boundingRect() const override
    {
        // 标签可以被避让算法挪到离路径较远的地方，所以要单独并进来；
        // 下方多留一段给检测点标记。
        const QSizeF sz = labelSize();
        QRectF lb(m_labelCenter, QSizeF(1, 1));
        lb.adjust(-sz.width() / 2.0 - 8, -sz.height() / 2.0 - 8,
                  sz.width() / 2.0 + 8, sz.height() / 2.0 + 30);
        return m_path.boundingRect().united(lb).adjusted(-8, -8, 8, 8);
    }

    void paint(QPainter* p, const QStyleOptionGraphicsItem*, QWidget*) override
    {
        p->setRenderHint(QPainter::Antialiasing, true);

        QPen pen = authPen(m_edge.authCheck);
        if (m_suspicious) {
            pen = QPen(QColor(238, 132, 72), 2.4);
            pen.setStyle(Qt::SolidLine);
        }
        if (m_highlighted) {
            pen = QPen(QColor(122, 220, 255), 2.8);
            pen.setStyle(Qt::SolidLine);
        }

        p->setPen(pen);
        p->setBrush(Qt::NoBrush);
        p->drawPath(m_path);

        // 箭头
        const qreal angleDeg = m_path.angleAtPercent(1.0);
        const QPointF tip = m_path.pointAtPercent(1.0);
        const qreal rad = qDegreesToRadians(angleDeg);
        const QPointF dir(std::cos(rad), -std::sin(rad));
        const QPointF back = tip - dir * 12.0;
        const QPointF side(-dir.y(), dir.x());

        QPolygonF head;
        head << tip << (back + side * 5.0) << (back - side * 5.0);
        p->setPen(Qt::NoPen);
        p->setBrush(pen.color());
        p->drawPolygon(head);

        if (m_showLabel) {
            QFont f = edgeLabelFont();
            f.setBold(m_suspicious || m_highlighted);
            p->setFont(f);

            const QString text = m_edge.label.isEmpty() ? m_edge.id : m_edge.label;
            QFontMetrics fm(f);
            const QString shown = fm.elidedText(text, Qt::ElideRight, 150);
            const QRectF tr = fm.boundingRect(shown).adjusted(-6, -3, 6, 3);
            QRectF box(m_labelCenter.x() - tr.width() / 2.0,
                       m_labelCenter.y() - tr.height() / 2.0,
                       tr.width(), tr.height());

            p->setPen(Qt::NoPen);
            p->setBrush(QColor(16, 18, 22, 226));
            p->drawRoundedRect(box, 4, 4);

            p->setPen(m_highlighted ? QColor(122, 220, 255)
                                    : (m_suspicious ? QColor(238, 176, 120)
                                                    : QColor(178, 188, 200)));
            p->drawText(box, Qt::AlignCenter, shown);

            // 标签被避让挪远了就画一条引线指回它所属的边。
            // 不画的话，一个被推开的标签很容易被看成相邻那条边的标签 ——
            // 在一个用来判断风险的图上，这种误读的代价很高。
            if (QLineF(m_anchor, m_labelCenter).length() > 16.0) {
                const QPointF from = m_anchor;
                const QPointF to(box.center().x(),
                                 m_labelCenter.y() > m_anchor.y() ? box.top() : box.bottom());
                QPen lead(m_highlighted ? QColor(122, 220, 255, 150)
                                        : QColor(150, 160, 172, 110), 1.0);
                lead.setStyle(Qt::DotLine);
                p->setPen(lead);
                p->drawLine(from, to);
            }
        }

        // 检测点标记。"可疑但没有检测点"是最该被看见的一种组合，
        // 所以这里给它一个明确的红色标记，而不是仅仅不画绿点。
        if (m_showDetection) {
            const QPointF dot(m_labelCenter.x(), m_labelCenter.y() + 16);
            if (!m_edge.detectionPoints.isEmpty()) {
                p->setPen(Qt::NoPen);
                p->setBrush(QColor(96, 198, 126));
                p->drawEllipse(dot, 3.4, 3.4);

                if (m_edge.detectionPoints.size() > 1) {
                    QFont nf = p->font();
                    nf.setPointSizeF(qMax(6.5, nf.pointSizeF() - 1.0));
                    p->setFont(nf);
                    p->setPen(QColor(140, 200, 160));
                    p->drawText(QRectF(dot.x() + 5, dot.y() - 7, 22, 14),
                                Qt::AlignLeft | Qt::AlignVCenter,
                                QString::number(m_edge.detectionPoints.size()));
                }
            } else if (m_suspicious) {
                p->setPen(QPen(QColor(240, 96, 96), 1.6));
                p->setBrush(Qt::NoBrush);
                p->drawEllipse(dot, 4.0, 4.0);
            }
        }
    }

    QString id() const { return m_edge.id; }

    void setEmphasis(bool suspicious, bool highlighted)
    {
        if (m_suspicious == suspicious && m_highlighted == highlighted)
            return;
        m_suspicious = suspicious;
        m_highlighted = highlighted;
        update();
    }

    void setShowLabel(bool on)
    {
        if (m_showLabel == on)
            return;
        m_showLabel = on;
        prepareGeometryChange();
        update();
    }

    void setShowDetection(bool on)
    {
        if (m_showDetection == on)
            return;
        m_showDetection = on;
        update();
    }

private:
    threat::FlowEdge m_edge;
    QPainterPath m_path;
    QPointF m_anchor;        // 路径上的取点位置，画引线用
    QPointF m_labelCenter;
    bool m_suspicious = false;
    bool m_highlighted = false;
    bool m_showLabel = true;
    bool m_showDetection = true;
};

// ------------------------------------------------------------------ 视图

ThreatGraphView::ThreatGraphView(QWidget* parent)
    : QGraphicsView(parent)
{
    m_scene = new QGraphicsScene(this);
    setScene(m_scene);
    setRenderHint(QPainter::Antialiasing, true);
    setDragMode(QGraphicsView::ScrollHandDrag);
    setTransformationAnchor(QGraphicsView::AnchorUnderMouse);
    setViewportUpdateMode(QGraphicsView::SmartViewportUpdate);
    setBackgroundBrush(QColor(17, 19, 23));
    setFrameShape(QFrame::NoFrame);
}

void ThreatGraphView::setModel(const threat::ThreatModel& model)
{
    m_model = model;
    m_selectedNode.clear();
    m_hlNodes.clear();
    m_hlEdges.clear();
    m_hasHighlight = false;
    rebuild();
}

void ThreatGraphView::setFindings(const QVector<threat::AttackPath>& findings)
{
    m_findings = findings;

    m_hotNodes.clear();
    m_hotEdges.clear();
    for (const threat::AttackPath& ap : findings) {
        if (ap.excluded)
            continue;
        for (const QString& n : ap.nodeIds)
            m_hotNodes.insert(n);
        for (const QString& e : ap.edgeIds)
            m_hotEdges.insert(e);
    }

    refreshEmphasis();
}

void ThreatGraphView::rebuild()
{
    m_scene->clear();
    m_nodes.clear();
    m_edges.clear();

    if (m_model.nodes.isEmpty()) {
        m_scene->setSceneRect(QRectF(0, 0, 400, 240));
        return;
    }

    // ---- 分层：从入口节点做 BFS，深度即列号
    QHash<QString, int> depth;
    QQueue<QString> queue;
    for (const QString& id : m_model.entryNodeIds()) {
        depth.insert(id, 0);
        queue.enqueue(id);
    }
    while (!queue.isEmpty()) {
        const QString cur = queue.dequeue();
        for (const threat::FlowEdge& e : m_model.outgoing(cur)) {
            if (!depth.contains(e.to)) {
                depth.insert(e.to, depth.value(cur) + 1);
                queue.enqueue(e.to);
            }
        }
    }

    int maxDepth = 0;
    for (auto it = depth.constBegin(); it != depth.constEnd(); ++it)
        maxDepth = qMax(maxDepth, it.value());

    // 入口不可达的节点单独放到最后一列，而不是悄悄丢掉 ——
    // "图上没有"和"模型里没有"是两回事，前者会让人误判。
    int orphanDepth = maxDepth + 1;
    bool hasOrphan = false;
    for (const threat::FlowNode& n : m_model.nodes) {
        if (!depth.contains(n.id)) {
            depth.insert(n.id, orphanDepth);
            hasOrphan = true;
        }
    }
    if (hasOrphan)
        ++maxDepth;

    // ---- 分列，列内保持模型声明顺序
    QHash<int, QVector<QString>> columns;
    for (const threat::FlowNode& n : m_model.nodes)
        columns[depth.value(n.id)].append(n.id);

    QHash<QString, QRectF> rects;
    for (auto it = columns.constBegin(); it != columns.constEnd(); ++it) {
        const QVector<QString>& ids = it.value();
        const qreal total = ids.size() * kNodeH + (ids.size() - 1) * kGapY;
        // 每列垂直居中，整体看起来更平衡
        const qreal y0 = -total / 2.0;
        for (int i = 0; i < ids.size(); ++i) {
            rects.insert(ids.at(i),
                         QRectF(it.key() * kGapX, y0 + i * (kNodeH + kGapY), kNodeW, kNodeH));
        }
    }

    // ---- 建节点
    for (const threat::FlowNode& n : m_model.nodes) {
        auto* item = new GraphNodeItem(n);
        item->setPos(rects.value(n.id).topLeft());
        item->setZValue(10);
        m_scene->addItem(item);
        m_nodes.insert(n.id, item);
    }

    // ---- 建边
    //
    // 标签避让：先把节点占据的区域当作障碍放进去，再给每条边的标签找一个
    // 不重叠的落点。不做这件事的话，边一多标签就会互相压在一起，
    // 图上只剩一团彩色方块，导出成报告插图之后完全读不出来。
    QVector<QRectF> taken;
    for (auto it = rects.constBegin(); it != rects.constEnd(); ++it)
        taken.append(it.value().adjusted(-6, -6, 6, 6));

    int edgeIndex = 0;
    for (const threat::FlowEdge& e : m_model.edges) {
        if (!rects.contains(e.from) || !rects.contains(e.to))
            continue;   // 悬空边由模型校验单独报出，图上不画

        const QPainterPath path = routeEdge(rects.value(e.from), rects.value(e.to));
        auto* item = new GraphEdgeItem(e, path);

        // 同一区间的边沿路径错开取点，先天然散开一批，
        // 剩下的重叠再交给下面的避让处理。
        const QPointF anchor = path.pointAtPercent(0.44 + 0.1 * (edgeIndex % 3));
        const QSizeF sz = item->labelSize();

        QRectF box(anchor.x() - sz.width() / 2.0, anchor.y() - sz.height() / 2.0,
                   sz.width(), sz.height());

        // 依次尝试原位 / 上移 / 下移 / 更远，取第一个不撞的位置
        const qreal steps[] = { 0.0, -19.0, 19.0, -38.0, 38.0, -58.0, 58.0, -80.0, 80.0 };
        for (const qreal dy : steps) {
            const QRectF candidate = box.translated(0, dy);
            bool hit = false;
            for (const QRectF& r : taken) {
                if (r.intersects(candidate)) {
                    hit = true;
                    break;
                }
            }
            if (!hit) {
                box = candidate;
                break;
            }
        }

        item->setAnchor(anchor);
        item->setLabelCenter(box.center());
        // 连同下方的检测点标记一起占位，避免标签盖住标记。
        taken.append(box.adjusted(-5, -3, 5, 18));

        item->setZValue(1);
        m_scene->addItem(item);
        m_edges.insert(e.id, item);
        ++edgeIndex;
    }

    m_scene->setSceneRect(m_scene->itemsBoundingRect().adjusted(-40, -40, 40, 40));

    for (auto it = m_edges.constBegin(); it != m_edges.constEnd(); ++it) {
        it.value()->setShowLabel(m_showEdgeLabels);
        it.value()->setShowDetection(m_showDetection);
    }

    refreshEmphasis();
    fitAll();
}

void ThreatGraphView::refreshEmphasis()
{
    for (auto it = m_nodes.constBegin(); it != m_nodes.constEnd(); ++it) {
        const QString& id = it.key();
        const bool hot = m_hotNodes.contains(id);
        const bool hl = m_hasHighlight && m_hlNodes.contains(id);
        const bool selected = (id == m_selectedNode);

        GraphNodeItem* item = it.value();
        item->setEmphasis(hot, hl, selected);
        item->setOpacity(m_hasHighlight && !hl ? 0.22 : 1.0);
        item->setVisible(!m_onlySuspicious || hot || selected);
    }

    for (auto it = m_edges.constBegin(); it != m_edges.constEnd(); ++it) {
        const QString& id = it.key();
        const bool sus = m_hotEdges.contains(id);
        const bool hl = m_hasHighlight && m_hlEdges.contains(id);

        GraphEdgeItem* item = it.value();
        item->setEmphasis(sus, hl);
        item->setOpacity(m_hasHighlight && !hl ? 0.12 : 1.0);
        item->setVisible(!m_onlySuspicious || sus);
    }
}

void ThreatGraphView::highlightPath(const QStringList& nodeIds, const QStringList& edgeIds)
{
    m_hlNodes.clear();
    m_hlEdges.clear();
    for (const QString& n : nodeIds)
        m_hlNodes.insert(n);
    for (const QString& e : edgeIds)
        m_hlEdges.insert(e);

    m_hasHighlight = !m_hlNodes.isEmpty();
    refreshEmphasis();

    if (m_hasHighlight) {
        QRectF box;
        bool first = true;
        for (auto it = m_nodes.constBegin(); it != m_nodes.constEnd(); ++it) {
            if (!m_hlNodes.contains(it.key()))
                continue;
            const QRectF r = it.value()->sceneBoundingRect();
            box = first ? r : box.united(r);
            first = false;
        }
        if (!first) {
            // 只有当目标区域已经跑出可见范围时才移动视口。
            // 每点一条结论就强制缩放，会把操作员刚刚调好的视角冲掉 ——
            // 在需要反复对照图与结论的场景里，这种"自作聪明"很烦人。
            const QRectF visible = mapToScene(viewport()->rect()).boundingRect();
            if (!visible.contains(box))
                fitInView(box.adjusted(-70, -70, 70, 70), Qt::KeepAspectRatio);
        }
    }
}

void ThreatGraphView::clearHighlight()
{
    if (!m_hasHighlight)
        return;
    m_hlNodes.clear();
    m_hlEdges.clear();
    m_hasHighlight = false;
    refreshEmphasis();
    fitAll();
}

void ThreatGraphView::setShowEdgeLabels(bool on)
{
    m_showEdgeLabels = on;
    for (GraphEdgeItem* e : std::as_const(m_edges))
        e->setShowLabel(on);
}

void ThreatGraphView::setShowDetectionPoints(bool on)
{
    m_showDetection = on;
    for (GraphEdgeItem* e : std::as_const(m_edges))
        e->setShowDetection(on);
}

void ThreatGraphView::setShowOnlySuspicious(bool on)
{
    m_onlySuspicious = on;
    refreshEmphasis();
}

void ThreatGraphView::zoomIn()
{
    scale(1.18, 1.18);
}

void ThreatGraphView::zoomOut()
{
    scale(1.0 / 1.18, 1.0 / 1.18);
}

void ThreatGraphView::fitAll()
{
    if (m_scene->items().isEmpty())
        return;
    fitInView(m_scene->itemsBoundingRect().adjusted(-30, -30, 30, 30), Qt::KeepAspectRatio);
}

void ThreatGraphView::wheelEvent(QWheelEvent* e)
{
    if (!(e->modifiers() & Qt::ControlModifier)) {
        QGraphicsView::wheelEvent(e);
        return;
    }
    // Ctrl + 滚轮缩放；不带 Ctrl 时保持默认的滚动行为。
    if (e->angleDelta().y() > 0)
        zoomIn();
    else
        zoomOut();
    e->accept();
}

QString ThreatGraphView::nodeAt(const QPoint& viewPos) const
{
    QGraphicsItem* item = itemAt(viewPos);
    if (auto* node = dynamic_cast<GraphNodeItem*>(item))
        return node->id();
    return QString();
}

void ThreatGraphView::mousePressEvent(QMouseEvent* e)
{
    const QString id = nodeAt(e->pos());
    if (id.isEmpty()) {
        if (!m_selectedNode.isEmpty()) {
            m_selectedNode.clear();
            refreshEmphasis();
        }
        emit backgroundClicked();
    } else {
        m_selectedNode = id;
        refreshEmphasis();
        emit nodeActivated(id);
    }
    QGraphicsView::mousePressEvent(e);
}

bool ThreatGraphView::savePng(const QString& path, QString* error)
{
    if (m_scene->items().isEmpty()) {
        if (error)
            *error = QStringLiteral("当前没有可导出的图");
        return false;
    }

    const QRectF source = m_scene->itemsBoundingRect().adjusted(-24, -24, 24, 24);
    const QSize base = source.size().toSize();
    if (base.width() <= 0 || base.height() <= 0) {
        if (error)
            *error = QStringLiteral("图形范围无效");
        return false;
    }

    // 2 倍分辨率导出，文档里放大看仍然清晰；同时限制最大像素，
    // 避免超大模型直接把内存吃光。
    qreal factor = 2.0;
    const qreal maxDim = 7000.0;
    if (base.width() * factor > maxDim || base.height() * factor > maxDim)
        factor = qMin(maxDim / base.width(), maxDim / base.height());
    factor = qBound(0.4, factor, 2.0);

    const QSize target(qMax(1, int(base.width() * factor)),
                       qMax(1, int(base.height() * factor)));

    QImage image(target, QImage::Format_ARGB32_Premultiplied);
    if (image.isNull()) {
        if (error)
            *error = QStringLiteral("无法分配导出图像（%1×%2）")
                         .arg(target.width()).arg(target.height());
        return false;
    }
    image.fill(QColor(17, 19, 23));

    QPainter painter(&image);
    painter.setRenderHint(QPainter::Antialiasing, true);
    painter.setRenderHint(QPainter::TextAntialiasing, true);
    m_scene->render(&painter, QRectF(QPointF(0, 0), QSizeF(target)), source);
    painter.end();

    if (!image.save(path, "PNG")) {
        if (error)
            *error = QStringLiteral("写入文件失败：%1").arg(QDir::toNativeSeparators(path));
        return false;
    }
    return true;
}

} // namespace pts
