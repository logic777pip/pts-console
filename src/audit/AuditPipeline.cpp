#include "audit/AuditPipeline.h"

#include "core/AppPaths.h"
#include "tools/ProcessRunner.h"
#include "tools/ToolRegistry.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>

namespace pts::audit {

namespace {

constexpr int kStageTimeoutMs = 30 * 60 * 1000;   // 单阶段最长 30 分钟

QString sanitizeForFileName(const QString& s)
{
    QString out = s;
    out.replace(QRegularExpression(QStringLiteral("[^A-Za-z0-9_.-]")), QStringLiteral("_"));
    return out;
}

} // namespace

Pipeline::Pipeline(Kernel* kernel, ToolRegistry* registry, ProcessRunner* runner,
                   QObject* parent)
    : QObject(parent)
    , m_kernel(kernel)
    , m_registry(registry)
    , m_runner(runner)
{
    connect(m_runner, &ProcessRunner::output, this, [this](const QString& text, bool) {
        m_buffer.append(text.toUtf8());
    });

    connect(m_runner, &ProcessRunner::blocked, this, [this](const QString& rule,
                                                            const QString& reason) {
        finishCurrentStage(QStringLiteral("被内核拒绝：%1（规则 %2）").arg(reason, rule));
    });

    connect(m_runner, &ProcessRunner::done, this, [this](int exitCode, const QString& err) {
        QString note;
        if (!err.isEmpty())
            note = err;
        else if (exitCode != 0)
            // 很多审计工具"发现问题"就返回非零，这不是失败
            note = QStringLiteral("退出码 %1（发现问题时返回非零属正常）").arg(exitCode);
        else
            note = QStringLiteral("完成");
        finishCurrentStage(note);
    });
}

// ------------------------------------------------------------------ 阶段构建

QVector<Stage> Pipeline::buildDefaultStages(const QString& targetPath) const
{
    const QFileInfo target(targetPath);
    const QString toolsDir = m_registry->toolsDir();

    auto make = [&](const char* id, const QStringList& args, const char* parser,
                    const QString& outArg = QString()) -> Stage {
        Stage s;
        s.toolId = QString::fromLatin1(id);
        s.args = args;
        s.parser = QString::fromLatin1(parser);
        s.outputFileArg = outArg;

        const ToolDescriptor* d = m_registry->find(s.toolId);
        if (!d) {
            s.enabled = false;
            s.skippedReason = QStringLiteral("未在 tools/ 中登记");
        } else if (!d->declared()) {
            s.enabled = false;
            s.skippedReason = QStringLiteral("未声明动作类别，需添加 tool.json");
        } else if (d->path.isEmpty()) {
            s.enabled = false;
            s.skippedReason = QStringLiteral("找不到可执行文件");
        }
        return s;
    };

    QVector<Stage> stages;

    // ---- 静态分析
    {
        // semgrep 的 --config auto 会去 semgrep 官方规则库取规则（需要外网）。
        // 如果 tools/semgrep/rules 存在，优先用本地规则，避免评估环境里
        // 因为拿不到规则而整个阶段空转。
        const QString localRules = QDir(toolsDir).filePath(QStringLiteral("semgrep/rules"));
        const QString ruleArg = QDir(localRules).exists() ? localRules : QStringLiteral("auto");

        Stage s = make("semgrep",
                       { QStringLiteral("--json"), QStringLiteral("--quiet"),
                         QStringLiteral("--config"), ruleArg, QStringLiteral("<TARGET>") },
                       "semgrep");
        stages.append(s);
    }

    stages.append(make("bandit",
                       { QStringLiteral("-r"), QStringLiteral("-f"), QStringLiteral("json"),
                         QStringLiteral("<TARGET>") },
                       "bandit"));

    // ---- 依赖与配置
    stages.append(make("trivy",
                       { QStringLiteral("fs"), QStringLiteral("-f"), QStringLiteral("json"),
                         QStringLiteral("--quiet"),
                         QStringLiteral("--scanners"), QStringLiteral("vuln,misconfig,secret"),
                         QStringLiteral("<TARGET>") },
                       "trivy"));

    stages.append(make("checkov",
                       { QStringLiteral("-d"), QStringLiteral("<TARGET>"),
                         QStringLiteral("-o"), QStringLiteral("json"),
                         QStringLiteral("--quiet"), QStringLiteral("--compact") },
                       "checkov"));

    stages.append(make("gitleaks",
                       { QStringLiteral("detect"), QStringLiteral("--no-banner"),
                         QStringLiteral("--source"), QStringLiteral("<TARGET>"),
                         QStringLiteral("-f"), QStringLiteral("json"),
                         QStringLiteral("-r") },
                       "gitleaks",
                       QStringLiteral("-r")));

    // ---- Python 依赖：需要 requirements.txt
    {
        QString reqPath = target.isDir()
            ? QDir(targetPath).filePath(QStringLiteral("requirements.txt"))
            : targetPath;

        if (!QFileInfo::exists(reqPath)) {
            Stage s;
            s.toolId = QStringLiteral("pip-audit");
            s.parser = QStringLiteral("pip-audit");
            const ToolDescriptor* d = m_registry->find(s.toolId);
            s.enabled = false;
            s.skippedReason = d
                ? QStringLiteral("未找到 requirements.txt（pip-audit 需要依赖清单）")
                : QStringLiteral("未在 tools/ 中登记");
            stages.append(s);
        } else {
            stages.append(make("pip-audit",
                               { QStringLiteral("-f"), QStringLiteral("json"),
                                 QStringLiteral("-r"), reqPath },
                               "pip-audit"));
        }
    }

    return stages;
}

// ------------------------------------------------------------------ 执行

void Pipeline::start(const QString& targetPath, const QVector<Stage>& stages)
{
    if (m_running)
        return;

    m_targetPath = QFileInfo(targetPath).absoluteFilePath();
    m_stages = stages;
    m_index = 0;
    m_stagesRun = 0;
    m_findings.clear();
    m_running = true;

    const QString stamp = QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss"));
    m_evidenceDir = QDir(AppPaths::resultsDir())
                        .filePath(QStringLiteral("audit/%1").arg(stamp));
    QDir().mkpath(m_evidenceDir);

    emit logLine(QStringLiteral("审计目标: %1").arg(m_targetPath));
    emit logLine(QStringLiteral("证据目录: %1").arg(m_evidenceDir));
    emit logLine(QStringLiteral("阶段数: %1").arg(stages.size()));
    emit logLine(QString());

    runNextStage();
}

void Pipeline::runNextStage()
{
    if (!m_running)
        return;

    while (m_index < m_stages.size() && !m_stages.at(m_index).enabled) {
        const Stage& s = m_stages.at(m_index);
        emit stageSkipped(s.toolId, s.skippedReason);
        emit logLine(QStringLiteral("[跳过] %1 —— %2").arg(s.toolId, s.skippedReason));
        ++m_index;
    }

    if (m_index >= m_stages.size()) {
        m_running = false;
        m_findings = dedupe(m_findings);
        emit findingsChanged();
        emit finished(m_findings.size(), m_stagesRun);
        return;
    }

    const Stage& s = m_stages.at(m_index);
    m_currentTool = s.toolId;
    m_currentParser = s.parser;
    m_buffer.clear();
    m_currentOutputFile.clear();

    const ToolDescriptor* d = m_registry->find(s.toolId);
    if (!d || d->path.isEmpty()) {
        finishCurrentStage(QStringLiteral("工具不可用"));
        return;
    }

    // ---- 参数展开
    QStringList args;
    QString outPath;
    for (const QString& a : s.args) {
        if (a == QLatin1String("<TARGET>")) {
            args.append(m_targetPath);
        } else if (a == QLatin1String("-r") && !s.outputFileArg.isEmpty()) {
            // 用文件写报告的工具（gitleaks）：指定我们自己的证据路径
            outPath = QDir(m_evidenceDir)
                          .filePath(QStringLiteral("%1.json")
                                        .arg(sanitizeForFileName(s.toolId)));
            args.append(a);
            args.append(outPath);
        } else {
            args.append(a);
        }
    }
    m_currentOutAbsPath = outPath;

    emit stageStarted(s.toolId, m_index + 1, m_stages.size());
    emit logLine(QStringLiteral("[%1/%2] %3")
                     .arg(m_index + 1).arg(m_stages.size()).arg(s.toolId));

    // ---- 经内核放行。这些工具是本地只读审计，动作类别由登记表给出。
    ActionRequest req;
    req.target = m_targetPath;
    req.action = d->action;
    req.tool = d->id;
    req.args = args;

    const Decision dec = m_kernel->request(req);
    if (dec.kind != Decision::Allow) {
        if (dec.kind == Decision::NeedsApproval) {
            // 审计阶段不该出现敏感动作；真出现了就停下等人处理，不自动批准
            finishCurrentStage(QStringLiteral("动作类别 %1 需要人工批准，已跳过该阶段")
                                   .arg(actionToString(d->action)));
        } else {
            finishCurrentStage(QStringLiteral("被内核拒绝：%1（规则 %2）")
                                   .arg(dec.reason, dec.rule));
        }
        return;
    }

    ++m_stagesRun;
    m_runner->start(dec.token, d->path, args, /*targets=*/{}, kStageTimeoutMs);
}

void Pipeline::finishCurrentStage(const QString& note)
{
    if (!m_running)
        return;

    // 解析输入：工具写文件就从文件读，否则用 stdout
    QByteArray payload = m_buffer;
    if (!m_currentOutAbsPath.isEmpty()) {
        QFile f(m_currentOutAbsPath);
        if (f.open(QIODevice::ReadOnly)) {
            payload = f.readAll();
            f.close();
        }
    }

    // 归档原始输出，便于人工复核
    writeEvidence(m_currentTool, payload);

    QString evidenceRef = QDir(AppPaths::resultsDir())
                              .relativeFilePath(QDir(m_evidenceDir)
                                  .filePath(QStringLiteral("%1.raw")
                                                .arg(sanitizeForFileName(m_currentTool))));

    QString parseError;
    const QVector<Finding> found = parseByKind(m_currentParser, payload,
                                               m_currentTool, evidenceRef, &parseError);

    if (!parseError.isEmpty())
        emit logLine(QStringLiteral("       %1").arg(parseError));

    m_findings.append(found);

    emit stageFinished(m_currentTool, found.size(), note);
    emit logLine(QStringLiteral("       %1 条线索；%2").arg(found.size()).arg(note));
    emit logLine(QString());

    ++m_index;
    runNextStage();
}

void Pipeline::writeEvidence(const QString& toolId, const QByteArray& data)
{
    if (m_evidenceDir.isEmpty() || data.isEmpty())
        return;

    const QString name = QStringLiteral("%1.raw").arg(sanitizeForFileName(toolId));
    QFile f(QDir(m_evidenceDir).filePath(name));
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate))
        return;
    f.write(data);
    f.close();
}

void Pipeline::stop()
{
    if (!m_running)
        return;

    m_running = false;
    emit logLine(QStringLiteral("已由操作员停止"));
    m_runner->kill();

    m_findings = dedupe(m_findings);
    emit findingsChanged();
    emit finished(m_findings.size(), m_stagesRun);
}

} // namespace pts::audit
