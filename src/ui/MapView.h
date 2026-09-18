#pragma once

#include <QColor>
#include <QHash>
#include <QNetworkAccessManager>
#include <QPixmap>
#include <QPointF>
#include <QSet>
#include <QWidget>

class QNetworkReply;

namespace pts {

struct MapMarker
{
    double lat = 0.0;
    double lon = 0.0;
    QString label;
    QString detail;
    QColor color;
};

// 地图视图。
//
// 自己抓瓦片 + QPainter 绘制，不引入 QtWebEngine ——
// WebEngine 会让便携包多出上百 MB，而这里只需要平移/缩放/打点。
class MapView : public QWidget
{
    Q_OBJECT

public:
    explicit MapView(QWidget* parent = nullptr);

    void setCenter(double lat, double lon);
    void setZoom(int z);

    int zoom() const { return m_zoom; }
    double centerLat() const { return m_centerLat; }
    double centerLon() const { return m_centerLon; }

    void clearMarkers();
    void addMarker(const MapMarker& marker);

    // 根据标记自动缩放到合适视野
    void fitToMarkers();

protected:
    void paintEvent(QPaintEvent* event) override;
    void mousePressEvent(QMouseEvent* event) override;
    void mouseMoveEvent(QMouseEvent* event) override;
    void mouseReleaseEvent(QMouseEvent* event) override;
    void wheelEvent(QWheelEvent* event) override;

private:
    struct TileKey {
        int z = 0, x = 0, y = 0;
        bool operator==(const TileKey& o) const { return z == o.z && x == o.x && y == o.y; }
    };
    static size_t tileHash(const TileKey& k);

    QPointF lonLatToWorld(double lon, double lat, int z) const;
    QPointF worldToLonLat(const QPointF& world, int z) const;
    void requestTile(const TileKey& key);
    void drawMarker(QPainter& painter, const MapMarker& m);

    QNetworkAccessManager* m_net = nullptr;
    QHash<size_t, QPixmap> m_tiles;
    QSet<size_t> m_inFlight;

    double m_centerLat = 39.9042;   // 默认北京
    double m_centerLon = 116.4074;
    int m_zoom = 4;

    QList<MapMarker> m_markers;

    bool m_dragging = false;
    QPoint m_lastMousePos;
    QString m_status;
};

} // namespace pts
