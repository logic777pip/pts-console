#pragma once

#include "threat/FlowAnalyzer.h"
#include "threat/ThreatModel.h"

#include <QHash>
#include <QWidget>

class QCheckBox;
class QLabel;
class QPushButton;
class QTableWidget;
class QTextBrowser;

namespace pts {

class RagClient;
class ThreatGraphView;

// 威胁建模推演面板。
//
// 这里**不联网、不出网、不调用任何工具**。整个推演是对一份本地 JSON 模型
// 做图分析，跑在进程内。把它单独放在一个页签里，就是为了让"这一步不会
// 碰任何东西"这件事在界面上是可见的。
//
// 口径（界面上也照实写出来）：
//   · 输出全部是假设，默认置信度 low，不是漏洞结论；
//   · 分析器无法验证实际系统是否如模型所描述 —— 模型错则结论跟着错；
//   · 结论要进知识库，必须先由人工标记为已确认。
class ThreatPanel : public QWidget
{
    Q_OBJECT

public:
    explicit ThreatPanel(RagClient* rag, QWidget* parent = nullptr);

private:
    void buildUi();
    void loadModelFile(const QString& path);
    void runAnalysis();
    void refreshTable();
    void showDetail(int row);

    void onLoad();
    void onExportPng();
    void onExportMarkdown();
    void onSendToRag();
    void onMarkVerified();
    void onToggleExcluded();
    void onEditNote();

    QString buildMarkdown() const;
    threat::AttackPath* currentFinding();

    RagClient* m_rag = nullptr;

    ThreatGraphView* m_graph = nullptr;
    QTableWidget* m_table = nullptr;
    QTextBrowser* m_detail = nullptr;
    QLabel* m_status = nullptr;
    QLabel* m_banner = nullptr;
    QCheckBox* m_labelsBox = nullptr;
    QCheckBox* m_detectionBox = nullptr;
    QCheckBox* m_onlySuspiciousBox = nullptr;
    QPushButton* m_analyzeButton = nullptr;

    threat::ThreatModel m_model;
    threat::AnalysisSummary m_summary;
    QVector<threat::AttackPath> m_findings;
    QString m_modelPath;
    bool m_dirty = false;   // 模型改过但没重新推演

    // 操作员判定。按结论的稳定键保存，重新推演后仍然保留 ——
    // 人工复核的结论不该因为重跑一次分析就被抹掉。
    QHash<QString, int> m_verdict;    // 0/缺省=未复核 1=已确认 2=已排除
    QHash<QString, QString> m_notes;
};

} // namespace pts
