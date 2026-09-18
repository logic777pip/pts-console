#include "ui/MapView.h"

#include <QMouseEvent>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPainter>
#include <QPixmap>
#include <QUrl>
#include <QWheelEvent>

#include <cmath>

namespace pts {

namespace {

constexpr int kTileSize = 256;
constexpr int kMinZoom = 1;
constexpr int kMaxZoom = 18;

// 瓦片源可按内网/离线需求替换（config/tiles.json），默认用 OSM。
// 注意：OSM 公共瓦片有使用政策限制，正式评估建议指向自建瓦片服务。
constexpr const char* kTileTemplate = "https://tile.openstreetmap.org/%1/%2/%3.png";

constexpr double kPi = 3.14159265358979323846;

} // namespace

size_t MapView::tileHash(const TileKey& k)
{
    return (static_cast<size_t>(k.z) << 56)
         ^ (static_cast<size_t>(k.x) << 28)
         ^ static_cast<size_t>(k.y);
}

MapView::MapView(QWidget* parent)
    : QWidget(parent)
    , m_net(new QNetworkAccessManager(this))
{
    setMinimumSize(480, 360);
    setMouseTracking(true);
    setFocusPolicy(Qt::StrongFocus);
}

void MapView::setCenter(double lat, double lon)
{
    m_centerLat = qBound(-85.0, lat, 85.0);
    m_centerLon = lon;
    while (m_centerLon > 180.0) m_centerLon -= 360.0;
    while (m_centerLon < -180.0) m_centerLon += 360.0;
    update();
}

void MapView::setZoom(int z)
{
    m_zoom = qBound(kMinZoom, z, kMaxZoom);
    update();
}

void MapView::clearMarkers()
{
    m_markers.clear();
    update();
}

void MapView::addMarker(const MapMarker& marker)
{
    m_markers.append(marker);
    update();
}

void MapView::fitToMarkers()
{
    if (m_markers.isEmpty())
        return;

    if (m_markers.size() == 1) {
        setCenter(m_markers.first().lat, m_markers.first().lon);
        setZoom(11);
        return;
    }

    double minLat = 90, maxLat = -90, minLon = 180, maxLon = -180;
    for (const MapMarker& m : m_markers) {
        minLat = qMin(minLat, m.lat);
        maxLat = qMax(maxLat, m.lat);
        minLon = qMin(minLon, m.lon);
        maxLon = qMax(maxLon, m.lon);
    }
    setCenter((minLat + maxLat) / 2.0, (minLon + maxLon) / 2.0);

    const double span = qMax(maxLat - minLat, maxLon - minLon);
    int z = 12;
    if (span > 0.01) z = 11;
    if (span > 0.05) z = 10;
    if (span > 0.2)  z = 8;
    if (span > 1.0)  z = 6;
    if (span > 5.0)  z = 5;
    if (span > 20.0) z = 4;
    if (span > 60.0) z = 2;
    setZoom(z);
}

// ------------------------------------------------------------------ 坐标换算

QPointF MapView::lonLatToWorld(double lon, double lat, int z) const
{
    const double n = std::pow(2.0, z);
    const double x = (lon + 180.0) / 360.0 * n;

    const double latRad = qBound(-85.05112878, lat, 85.05112878) * kPi / 180.0;
    const double y = (1.0 - std::log(std::tan(latRad) + 1.0 / std::cos(latRad)) / kPi) / 2.0 * n;
    return QPointF(x, y);
}

QPointF MapView::worldToLonLat(const QPointF& world, int z) const
{
    const double n = std::pow(2.0, z);
    const double lon = world.x() / n * 360.0 - 180.0;

    const double y = world.y() / n;
    const double latRad = std::atan(std::sinh(kPi * (1.0 - 2.0 * y)));
    const double lat = latRad * 180.0 / kPi;
    return QPointF(lon, lat);
}

// ------------------------------------------------------------------ 瓦片

void MapView::requestTile(const TileKey& key)
{
    const size_t h = tileHash(key);
    if (m_tiles.contains(h) || m_inFlight.contains(h))
        return;

    const QUrl url(QString::fromLatin1(kTileTemplate)
                       .arg(key.z).arg(key.x).arg(key.y));

    QNetworkRequest req(url);
    req.setHeader(QNetworkRequest::UserAgentHeader,
                  QStringLiteral("pts-console/0.1 (authorized-assessment)"));
    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
                     QNetworkRequest::NoLessSafeRedirectPolicy);
    req.setTransferTimeout(12000);

    m_inFlight.insert(h);

    QNetworkReply* reply = m_net->get(req);
    connect(reply, &QNetworkReply::finished, this, [this, reply, h] {
        reply->deleteLater();
        m_inFlight.remove(h);

        if (reply->error() != QNetworkReply::NoError) {
            m_status = QStringLiteral("瓦片获取失败: %1").arg(reply->errorString());
            update();
            return;
        }

        QPixmap pm;
        if (pm.loadFromData(reply->readAll())) {
            m_tiles.insert(h, pm);
            // 控制内存占用：超过 400 张就整体丢弃重来
            if (m_tiles.size() > 400)
                m_tiles.clear();
        }
        update();
    });
}

// ------------------------------------------------------------------ 绘制

void MapView::paintEvent(QPaintEvent*)
{
    QPainter painter(this);
    painter.fillRect(rect(), QColor(28, 32, 38));

    const QPointF centerWorld = lonLatToWorld(m_centerLon, m_centerLat, m_zoom);
    // 视口像素 -> 世界瓦片坐标的偏移
    const QPointF topLeftWorld = centerWorld
        - QPointF(width() / 2.0, height() / 2.0) / kTileSize;

    const int tileCount = static_cast<int>(std::pow(2.0, m_zoom));
    const int firstX = static_cast<int>(std::floor(topLeftWorld.x()));
    const int firstY = static_cast<int>(std::floor(topLeftWorld.y()));
    const int lastX = static_cast<int>(std::floor(topLeftWorld.x() + width() / double(kTileSize)));
    const int lastY = static_cast<int>(std::floor(topLeftWorld.y() + height() / double(kTileSize)));

    for (int tx = firstX; tx <= lastX; ++tx) {
        for (int ty = firstY; ty <= lastY; ++ty) {
            if (ty < 0 || ty >= tileCount)
                continue;

            // 经度方向环绕
            int wrapped = tx % tileCount;
            if (wrapped < 0)
                wrapped += tileCount;

            const QRect target(
                static_cast<int>(std::round((tx - topLeftWorld.x()) * kTileSize)),
                static_cast<int>(std::round((ty - topLeftWorld.y()) * kTileSize)),
                kTileSize, kTileSize);

            const TileKey key{ m_zoom, wrapped, ty };
            const size_t h = tileHash(key);

            if (m_tiles.contains(h)) {
                painter.drawPixmap(target, m_tiles.value(h));
            } else {
                painter.fillRect(target, QColor(36, 41, 48));
                requestTile(key);
            }
        }
    }

    for (const MapMarker& m : m_markers)
        drawMarker(painter, m);

    // 视野信息
    painter.setPen(QColor(180, 190, 200));
    painter.drawText(QRect(8, 8, width() - 16, 20), Qt::AlignLeft | Qt::AlignVCenter,
                     QStringLiteral("中心 %1, %2   缩放 %3")
                         .arg(m_centerLat, 0, 'f', 4)
                         .arg(m_centerLon, 0, 'f', 4)
                         .arg(m_zoom));

    if (!m_status.isEmpty()) {
        painter.setPen(QColor(230, 160, 90));
        painter.drawText(QRect(8, height() - 26, width() - 16, 20),
                         Qt::AlignLeft | Qt::AlignVCenter, m_status);
    }
}

void MapView::drawMarker(QPainter& painter, const MapMarker& m)
{
    const QPointF centerWorld = lonLatToWorld(m_centerLon, m_centerLat, m_zoom);
    const QPointF world = lonLatToWorld(m.lon, m.lat, m_zoom);

    const QPointF screen = (world - centerWorld) * kTileSize
                           + QPointF(width() / 2.0, height() / 2.0);

    if (!rect().adjusted(-40, -40, 40, 40).contains(screen.toPoint()))
        return;

    painter.setRenderHint(QPainter::Antialiasing, true);

    const QColor c = m.color.isValid() ? m.color : QColor(220, 80, 80);

    // 外圈光晕
    painter.setBrush(QColor(c.red(), c.green(), c.blue(), 60));
    painter.setPen(Qt::NoPen);
    painter.drawEllipse(screen, 12.0, 12.0);

    // 实心点
    painter.setBrush(c);
    painter.setPen(QPen(QColor(255, 255, 255, 200), 1.5));
    painter.drawEllipse(screen, 5.0, 5.0);

    if (!m.label.isEmpty()) {
        const QFontMetrics fm(painter.font());
        const QRect textRect = fm.boundingRect(m.label);

        const QPoint labelPos(static_cast<int>(screen.x()) + 10,
                              static_cast<int>(screen.y()) - 6);

        painter.setBrush(QColor(20, 24, 30, 210));
        painter.setPen(Qt::NoPen);
        painter.drawRoundedRect(QRect(labelPos.x() - 4, labelPos.y() - 2,
                                      textRect.width() + 8, textRect.height() + 4), 3, 3);

        painter.setPen(QColor(235, 240, 245));
        painter.drawText(labelPos, m.label);
    }
}

// ------------------------------------------------------------------ 交互

void MapView::mousePressEvent(QMouseEvent* event)
{
    if (event->button() == Qt::LeftButton) {
        m_dragging = true;
        m_lastMousePos = event->pos();
        setCursor(Qt::ClosedHandCursor);
    }
}

void MapView::mouseMoveEvent(QMouseEvent* event)
{
    if (!m_dragging) {
        // 悬停时给出光标下的经纬度
        const QPointF centerWorld = lonLatToWorld(m_centerLon, m_centerLat, m_zoom);
        const QPointF world = centerWorld
            + QPointF(event->pos().x() - width() / 2.0, event->pos().y() - height() / 2.0)
              / kTileSize;
        const QPointF ll = worldToLonLat(world, m_zoom);
        setToolTip(QStringLiteral("%1, %2").arg(ll.y(), 0, 'f', 5).arg(ll.x(), 0, 'f', 5));
        return;
    }

    const QPoint delta = event->pos() - m_lastMousePos;
    m_lastMousePos = event->pos();

    const QPointF centerWorld = lonLatToWorld(m_centerLon, m_centerLat, m_zoom);
    const QPointF moved = centerWorld - QPointF(delta.x(), delta.y()) / kTileSize;
    const QPointF ll = worldToLonLat(moved, m_zoom);

    setCenter(ll.y(), ll.x());
}

void MapView::mouseReleaseEvent(QMouseEvent* event)
{
    if (event->button() == Qt::LeftButton) {
        m_dragging = false;
        setCursor(Qt::ArrowCursor);
    }
}

void MapView::wheelEvent(QWheelEvent* event)
{
    const int steps = event->angleDelta().y() / 120;
    if (steps == 0)
        return;

    // 以鼠标位置为锚点缩放
    const QPointF centerWorld = lonLatToWorld(m_centerLon, m_centerLat, m_zoom);
    const QPointF anchorWorld = centerWorld
        + QPointF(event->position().x() - width() / 2.0,
                  event->position().y() - height() / 2.0) / kTileSize;
    const QPointF anchorLL = worldToLonLat(anchorWorld, m_zoom);

    const int newZoom = qBound(kMinZoom, m_zoom + steps, kMaxZoom);
    if (newZoom == m_zoom)
        return;

    m_zoom = newZoom;

    // 保持锚点不动
    const QPointF anchorWorldNew = lonLatToWorld(anchorLL.x(), anchorLL.y(), m_zoom);
    const QPointF newCenter = anchorWorldNew
        - QPointF(event->position().x() - width() / 2.0,
                  event->position().y() - height() / 2.0) / kTileSize;
    const QPointF ll = worldToLonLat(newCenter, m_zoom);

    m_centerLat = qBound(-85.0, ll.y(), 85.0);
    m_centerLon = ll.x();

    update();
}

} // namespace pts
