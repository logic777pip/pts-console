#pragma once

#include "audit/Finding.h"
#include "core/Kernel.h"

#include <QObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace pts {

class Kernel;
class ProcessRunner;
class ToolRegistry;

namespace audit {

// 一个审计阶段 = 调一个本地审计工具 + 用对应解析器解读它的输出。
//
// 这些工具全部属于 AuditStatic / AuditDependency / AuditConfig ——
// 本地只读，不接触任何网络目标，因此不需要 scope 授权，但仍然进审计链。
struct Stage
{
    QString toolId;
    QStringList args;          // <TARGET> 会被替换为目标路径
    QString parser;            // semgrep / bandit / trivy / checkov / gitleaks / pip-audit
    QString outputFileArg;     // 若工具用 -r <file> 写报告，这里放该参数名
    bool enabled = true;
    QString skippedReason;     // 预检不通过时填，便于界面解释为什么没跑
};

class Pipeline : public QObject
{
    Q_OBJECT

public:
    Pipeline(Kernel* kernel, ToolRegistry* registry, ProcessRunner* runner,
             QObject* parent = nullptr);

    // 按当前登记表构建默认阶段；工具不存在或未声明的阶段会被标为跳过。
    QVector<Stage> buildDefaultStages(const QString& targetPath) const;

    void start(const QString& targetPath, const QVector<Stage>& stages);
    void stop();

    bool isRunning() const { return m_running; }
    const QVector<Finding>& findings() const { return m_findings; }
    QString evidenceDir() const { return m_evidenceDir; }
    QString targetPath() const { return m_targetPath; }

signals:
    void stageStarted(const QString& toolId, int index, int total);
    void stageFinished(const QString& toolId, int findingCount, const QString& note);
    void stageSkipped(const QString& toolId, const QString& reason);
    void logLine(const QString& text);
    void finished(int totalFindings, int stagesRun);
    void findingsChanged();

private:
    void runNextStage();
    void finishCurrentStage(const QString& note);
    void writeEvidence(const QString& toolId, const QByteArray& data);

    Kernel* m_kernel = nullptr;
    ToolRegistry* m_registry = nullptr;
    ProcessRunner* m_runner = nullptr;

    QString m_targetPath;
    QString m_evidenceDir;
    QVector<Stage> m_stages;
    int m_index = 0;
    int m_stagesRun = 0;
    bool m_running = false;

    QByteArray m_buffer;       // 当前阶段的原始输出
    QString m_currentTool;
    QString m_currentParser;
    QString m_currentOutputFile;   // 工具写文件时，从这里读解析输入
    QString m_currentOutAbsPath;
    QVector<Finding> m_findings;
};

} // namespace audit
} // namespace pts
