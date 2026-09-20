#pragma once

#include "tools/ToolRegistry.h"

#include <QWidget>

class QComboBox;
class QLabel;
class QPushButton;
class QTextEdit;
class QTreeWidget;

namespace pts {

class Kernel;
class LlmClient;
class ProcessRunner;

// 工具页签：列出 tools/ 目录里扫描到的工具，提供人工调用的快捷入口。
class ToolPanel : public QWidget
{
    Q_OBJECT

public:
    ToolPanel(Kernel* kernel, ToolRegistry* registry, LlmClient* llm,
              QWidget* parent = nullptr);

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

    // AI 归类：探测 --help → 模型提议 → 人工确认 → 写 tool.json。
    //
    // 中间的"人工确认"不能省。动作类别决定这个工具能碰什么，
    // 而硬性禁止表检查的正是**声明的类别** —— 让模型自己写清单，
    // 等于给它一条把任意工具包装成只读工具的路径。
    void onClassify();
    void requestClassification(const QString& helpOutput);
    void applyClassification(const QString& actionClass, const QString& reasoning);
    bool writeClassifiedManifest(const ToolDescriptor& d, const QString& actionClass,
                                 const QString& reasoning, QString* err);
    static QStringList selectableClasses();
    void onSendToConsole();
    void setStatus(const QString& text, bool warn = false);

    Kernel* m_kernel = nullptr;
    ToolRegistry* m_registry = nullptr;
    LlmClient* m_llm = nullptr;
    ProcessRunner* m_probeRunner = nullptr;

    QTreeWidget* m_tree = nullptr;
    QTextEdit* m_details = nullptr;
    QLabel* m_status = nullptr;
    QPushButton* m_probeButton = nullptr;
    QPushButton* m_manifestButton = nullptr;
    QPushButton* m_classifyButton = nullptr;
    QPushButton* m_sendButton = nullptr;

    QString m_probingId;

    // 归类流程的状态。与版本探测复用同一个 runner，但用这个字段区分
    // 输出该往哪走 —— 两条流程的输出处理完全不同。
    QString m_classifyId;
    QString m_classifyHelp;
    QString m_classifyTag;
};

} // namespace pts
