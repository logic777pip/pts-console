#pragma once

#include <QWidget>

class QComboBox;
class QLineEdit;
class QPushButton;
class QTextEdit;

namespace pts {

class Kernel;
class OsintService;

// OSINT 情报面板。
//
// 每个查询都先经过内核的 OsintLookup 判定 —— 这类查询只打第三方公开数据源、
// 不接触评估目标，因此在只读模式下也放行；但仍然会进审计链。
class OsintPanel : public QWidget
{
    Q_OBJECT

public:
    explicit OsintPanel(Kernel* kernel, QWidget* parent = nullptr);

    void appendLine(const QString& text);

signals:
    // 得到经纬度后通知地图打点
    void located(double lat, double lon, const QString& label);

private:
    void runQuery();
    void clearOutput();

    Kernel* m_kernel = nullptr;
    OsintService* m_service = nullptr;

    QComboBox* m_kind = nullptr;
    QLineEdit* m_input = nullptr;
    QPushButton* m_runButton = nullptr;
    QTextEdit* m_output = nullptr;
};

} // namespace pts
