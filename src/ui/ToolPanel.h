#pragma once

#include "tools/ToolRegistry.h"

#include <QWidget>

class QLabel;
class QPushButton;
class QTextEdit;
class QTreeWidget;

namespace pts {

class Kernel;
class ProcessRunner;

// 工具页签：列出 tools/ 目录里扫描到的工具，提供人工调用的快捷入口。
class ToolPanel : public QWidget
{
    Q_OBJECT

public:
    ToolPanel(Kernel* kernel, ToolRegistry* registry, QWidget* parent = nullptr);

    void refresh();

signals:
    // 把填好的命令送到控制台页签
    void sendToConsole(const QString& command);

private:
    const ToolDescriptor* selectedTool() const;
    void releaseVersionProbe();
    void onSelectionChanged();
    void onRescan();
    void onProbeVersion();
    void onMakeManifest();
    void onSendToConsole();
    void setStatus(const QString& text, bool warn = false);

    Kernel* m_kernel = nullptr;
    ToolRegistry* m_registry = nullptr;
    ProcessRunner* m_probeRunner = nullptr;

    QTreeWidget* m_tree = nullptr;
    QTextEdit* m_details = nullptr;
    QLabel* m_status = nullptr;
    QPushButton* m_probeButton = nullptr;
    QPushButton* m_manifestButton = nullptr;
    QPushButton* m_sendButton = nullptr;

    QString m_probingId;
};

} // namespace pts
