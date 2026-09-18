#pragma once

#include <QWidget>

class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;

namespace pts {

class Kernel;
class ProcessRunner;
class RagClient;
class ToolRegistry;

namespace audit { class Pipeline; }

// 漏洞审计流水线面板。
//
// 跑的是本地只读审计工具（静态分析 / 依赖 / 配置 / 密钥扫描），
// 不向任何网络目标发包。所有阶段仍然经过内核裁决并进审计链。
//
// 关键口径：工具报出来的是**线索**，不是**已验证漏洞**。
// 它们处在证据分层 L1–L2，需要人工复核后才能升级置信度 ——
// 所以这里所有条目的 verified 一律为 false。
class AuditPanel : public QWidget
{
    Q_OBJECT

public:
    AuditPanel(Kernel* kernel, ToolRegistry* registry, ProcessRunner* runner,
               RagClient* rag, QWidget* parent = nullptr);

private:
    void buildUi();
    void refreshStages();
    void onBrowse();
    void onStart();
    void onStop();
    void onExportReport();
    void onExportToRag();
    void onFindingSelectionChanged();
    void refreshFindings();

    Kernel* m_kernel = nullptr;
    ToolRegistry* m_registry = nullptr;
    RagClient* m_rag = nullptr;
    audit::Pipeline* m_pipeline = nullptr;

    QLineEdit* m_target = nullptr;
    QPushButton* m_startButton = nullptr;
    QPushButton* m_stopButton = nullptr;
    QTableWidget* m_stageTable = nullptr;
    QTableWidget* m_findingTable = nullptr;
    QLabel* m_status = nullptr;
    QLabel* m_detail = nullptr;
};

} // namespace pts
