// pts-threat —— 威胁建模推演引擎命令行工具
//
// 不联网、不接触任何目标。纯本地图分析。
//
//   pts-threat --model <file>              人类可读的推演报告
//   pts-threat --model <file> --json       输出给 AI 代理消费的上下文 JSON
//   pts-threat --model <file> --validate   只做结构校验
//
// 退出码：0 = 正常完成；1 = 模型有结构问题；2 = 参数或文件错误

#include "core/AppPaths.h"
#include "core/Console.h"
#include "threat/FlowAnalyzer.h"
#include "threat/ThreatModel.h"
#include "ui/ThreatGraphView.h"

#include <QApplication>
#include <QCommandLineParser>
#include <QDir>
#include <QJsonDocument>
#include <QTextStream>

#ifdef Q_OS_WIN
#  include <windows.h>
#endif

using namespace pts;
using namespace pts::threat;

namespace {

using pts::console::out;
using pts::console::err;

int fail(const QString& msg)
{
    err() << "错误: " << msg << Qt::endl;
    return 2;
}

// --png 要建图元，就必须用 QApplication；而 QApplication 又必须有平台插件。
//
// 这里在构造 app 之前先扫一遍原始参数，**只有确实要出图时**才把它固定到
// offscreen。无条件固定是错的：精简部署里不一定带了 offscreen 插件，
// 那样连纯文本报告都启动不了（Qt 找不到平台插件会直接 abort）。
bool wantsPng(int argc, char** argv)
{
    for (int i = 1; i < argc; ++i) {
        const QString a = QString::fromLocal8Bit(argv[i]);
        if (a == QLatin1String("--png") || a == QLatin1String("-png"))
            return true;
        if (a.startsWith(QLatin1String("--png=")) || a.startsWith(QLatin1String("-png=")))
            return true;
    }
    return false;
}

QString severityBar(int sev)
{
    QString bar;
    for (int i = 0; i < 5; ++i)
        bar += (i < sev) ? QLatin1Char('#') : QLatin1Char('.');
    return bar;
}

QString joinLabels(const QStringList& ids, const ThreatModel& m)
{
    QStringList out;
    for (const QString& id : ids) {
        if (const FlowNode* n = m.node(id))
            out.append(n->label.isEmpty() ? id : n->label);
        else
            out.append(id);
    }
    return out.join(QStringLiteral(" → "));
}

int cmdValidate(const ThreatModel& m)
{
    out() << "模型    : " << m.name << Qt::endl;
    out() << "节点    : " << m.nodes.size() << Qt::endl;
    out() << "转换    : " << m.edges.size() << Qt::endl;
    out() << "不变式  : " << m.invariants.size() << Qt::endl;
    out() << Qt::endl;

    const QStringList problems = m.validate();
    if (problems.isEmpty()) {
        out() << "结构校验: 通过" << Qt::endl;
        return 0;
    }

    out() << "结构问题:" << Qt::endl;
    for (const QString& p : problems)
        out() << "  · " << p << Qt::endl;
    return 1;
}

int cmdReport(const ThreatModel& m, int depth, int maxPaths)
{
    FlowAnalyzer analyzer(m);
    const AnalysisSummary s = analyzer.analyze(depth, maxPaths);

    out() << "======================================================================" << Qt::endl;
    out() << "  威胁建模推演：全流程业务时序推演" << Qt::endl;
    out() << "======================================================================" << Qt::endl;
    out() << "模型      : " << m.name << Qt::endl;
    if (!m.description.isEmpty())
        out() << "说明      : " << m.description << Qt::endl;
    out() << "规模      : " << s.nodeCount << " 节点 / " << s.edgeCount
          << " 转换 / " << s.invariantCount << " 不变式" << Qt::endl;
    out() << "枚举路径  : " << s.enumeratedPaths << Qt::endl;
    out() << "枚举深度  : " << FlowAnalyzer::effectiveMaxDepth(depth, s.nodeCount)
          << (depth > 0 ? QString() : QStringLiteral("（按图规模自适应）")) << Qt::endl;
    out() << "推演结论  : " << s.findings.size() << " 条" << Qt::endl;
    out() << Qt::endl;

    out() << "!! 以下全部是**假设**，不是已验证漏洞。" << Qt::endl;
    out() << "   分析器只能做结构推断，它没有任何办法验证实际系统是否如模型所描述。" << Qt::endl;
    out() << "   每条都带可证伪点，默认置信度 low，需人工复核后才能升级。" << Qt::endl;
    out() << Qt::endl;

    if (s.truncated) {
        // 这里必须显眼地说出来。截断意味着"没找到"不等于"不存在"，
        // 把不完整的结果当成完整结果是最危险的误读方式。
        out() << "## 注意：路径枚举被上限截断，本次结果不完整" << Qt::endl;
        out() << "   未覆盖全部可达路径，不能据此断言某个问题不存在。" << Qt::endl;
        out() << "   提高 --max-paths / --max-depth 后重跑。" << Qt::endl;
        out() << Qt::endl;
    }

    const QStringList problems = m.validate();
    if (!problems.isEmpty()) {
        out() << "结构问题（先修这些，否则推演结论不可靠）:" << Qt::endl;
        for (const QString& p : problems)
            out() << "  · " << p << Qt::endl;
        out() << Qt::endl;
    }

    int index = 0;
    for (const AttackPath& ap : s.findings) {
        ++index;

        out() << "----------------------------------------------------------------------" << Qt::endl;
        out() << QStringLiteral("[%1] %2  %3")
                     .arg(index, 2)
                     .arg(severityBar(ap.severity))
                     .arg(pathKindLabel(ap.kind)) << Qt::endl;
        out() << QStringLiteral("     %1").arg(ap.title) << Qt::endl;
        out() << Qt::endl;

        if (!ap.nodeIds.isEmpty())
            out() << "路径      : " << joinLabels(ap.nodeIds, m) << Qt::endl;
        if (!ap.edgeIds.isEmpty())
            out() << "涉及转换  : " << ap.edgeIds.join(QStringLiteral(", ")) << Qt::endl;

        out() << Qt::endl << "推演      : " << ap.reasoning << Qt::endl;

        if (!ap.falsification.isEmpty())
            out() << Qt::endl << "可证伪点  : " << ap.falsification << Qt::endl;

        if (!ap.preconditions.isEmpty()) {
            out() << Qt::endl << "前置条件  :" << Qt::endl;
            for (const QString& pc : ap.preconditions)
                out() << "  · " << pc << Qt::endl;
        }

        if (!ap.detection.isEmpty()) {
            out() << Qt::endl << "蓝方检测点:" << Qt::endl;
            for (const QString& d : ap.detection)
                out() << "  · " << d << Qt::endl;
        }

        if (!ap.verificationIdea.isEmpty())
            out() << Qt::endl << "验证方案  : " << ap.verificationIdea << Qt::endl;

        out() << Qt::endl;
        out() << QStringLiteral("证据层级  : L1（结构推断）  置信度: %1  已验证: %2")
                     .arg(ap.confidence,
                          ap.verified ? QStringLiteral("是") : QStringLiteral("否")) << Qt::endl;
    }

    out() << "======================================================================" << Qt::endl;
    return problems.isEmpty() ? 0 : 1;
}

} // namespace

int main(int argc, char** argv)
{
    // 只有确实要出图时才走 offscreen，其余情况保持默认平台。
    if (wantsPng(argc, argv) && !qEnvironmentVariableIsSet("QT_QPA_PLATFORM"))
        qputenv("QT_QPA_PLATFORM", "offscreen");

#ifdef Q_OS_WIN
    // offscreen 平台不带系统字体库。不显式指定字体目录的话，图本身是对的，
    // 但所有文字会渲染成方块 —— 导出的图直接没法看。
    if (qgetenv("QT_QPA_PLATFORM") == QByteArray("offscreen")
        && !qEnvironmentVariableIsSet("QT_QPA_FONTDIR")) {
        const QString fonts = QDir::fromNativeSeparators(
            QString::fromLocal8Bit(qgetenv("SystemRoot"))) + QStringLiteral("/Fonts");
        if (QDir(fonts).exists())
            qputenv("QT_QPA_FONTDIR", QDir::toNativeSeparators(fonts).toLocal8Bit());
    }
#endif

    QApplication app(argc, argv);

#ifdef Q_OS_WIN
    pts::console::initUtf8();
#endif

    QCoreApplication::setApplicationName(QStringLiteral("pts-threat"));
    QCoreApplication::setApplicationVersion(QStringLiteral("0.1.0"));

    QCommandLineParser p;
    p.setApplicationDescription(QStringLiteral(
        "威胁建模推演引擎。纯本地图分析，不联网、不接触目标。"));
    p.addHelpOption();
    p.addVersionOption();

    QCommandLineOption optModel({ QStringLiteral("m"), QStringLiteral("model") },
        QStringLiteral("威胁模型 JSON 文件"), QStringLiteral("file"));
    QCommandLineOption optJson(QStringLiteral("json"),
        QStringLiteral("输出给 AI 代理消费的上下文 JSON"));
    QCommandLineOption optValidate(QStringLiteral("validate"),
        QStringLiteral("只做结构校验，不做推演"));
    QCommandLineOption optPng(QStringLiteral("png"),
        QStringLiteral("同时把模型图导出为 PNG（无头渲染）"), QStringLiteral("file"));
    QCommandLineOption optDepth(QStringLiteral("max-depth"),
        QStringLiteral("路径枚举最大深度（0 = 按图规模自适应，默认）"), QStringLiteral("n"),
        QStringLiteral("0"));
    QCommandLineOption optPaths(QStringLiteral("max-paths"),
        QStringLiteral("路径枚举上限（默认 4000）"), QStringLiteral("n"),
        QStringLiteral("4000"));

    p.addOption(optModel);
    p.addOption(optJson);
    p.addOption(optValidate);
    p.addOption(optPng);
    p.addOption(optDepth);
    p.addOption(optPaths);
    
    {
        const int rc = pts::console::parseCommon(p);
        if (rc >= 0)
            return rc;
    }

    if (!p.isSet(optModel)) {
        pts::console::printHelp(p, 1);
        return 2;
    }

    QString loadErr;
    const ThreatModel model = ThreatModel::fromFile(p.value(optModel), &loadErr);
    if (!loadErr.isEmpty())
        return fail(loadErr);

    if (model.nodes.isEmpty())
        return fail(QStringLiteral("模型里没有节点"));

    if (p.isSet(optValidate))
        return cmdValidate(model);

    const int depth = qBound(0, p.value(optDepth).toInt(), 64);
    const int maxPaths = qBound(10, p.value(optPaths).toInt(), 200000);

    FlowAnalyzer analyzer(model);
    const AnalysisSummary summary = analyzer.analyze(depth, maxPaths);

    // 出图是一步副作用，不是一种模式 —— 可以同时出图和出报告。
    if (p.isSet(optPng)) {
        ThreatGraphView view;
        view.setModel(model);
        view.setFindings(summary.findings);

        QString pngError;
        if (!view.savePng(p.value(optPng), &pngError))
            return fail(pngError);

        // 提示走 stderr，stdout 留给数据，便于管道组合。
        err() << "已导出图: " << QDir::toNativeSeparators(p.value(optPng)) << Qt::endl;
    }

    if (p.isSet(optJson)) {
        out() << QJsonDocument(analyzer.toAgentContext(summary))
                     .toJson(QJsonDocument::Indented);
        return 0;
    }

    return cmdReport(model, depth, maxPaths);
}
