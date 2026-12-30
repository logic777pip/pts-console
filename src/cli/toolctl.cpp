// pts-toolctl —— 工具发现与代理目录输出
//
// 这是给 AI 代理用的接口：代理通过它拿到"当前环境下有什么工具可用、
// 各自属于哪一档权限、当前授权范围允许做什么"。
//
//   pts-toolctl --catalog --tools-dir <dir> [--scope <file> --key <file>]
//       输出 JSON（工具清单 + 当前授权约束），供代理消费
//
//   pts-toolctl --list --tools-dir <dir>
//       人类可读的工具列表
//
//   pts-toolctl --explain --tools-dir <dir> "<命令>"
//       只做解析，说明这条命令会被内核怎么判（不执行）
//
// 注意：本工具不执行任何外部命令。--explain 也只是本地解析与范围判定。

#include "core/AppPaths.h"
#include "core/Console.h"
#include "core/Kernel.h"
#include "core/Scope.h"
#include "tools/CommandParser.h"
#include "tools/ToolRegistry.h"

#include <QCommandLineParser>
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTextStream>

#ifdef Q_OS_WIN
#  include <windows.h>
#endif

using namespace pts;

namespace {

using pts::console::out;
using pts::console::err;

int fail(const QString& msg)
{
    err() << "错误: " << msg << Qt::endl;
    return 2;
}

QByteArray loadKey(const QString& path, QString* error)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        if (error) *error = QStringLiteral("无法读取密钥 %1: %2").arg(path, f.errorString());
        return {};
    }
    const QByteArray key = QByteArray::fromHex(f.readAll().trimmed());
    f.close();
    if (key.size() < 32) {
        if (error) *error = QStringLiteral("密钥文件内容不是合法的十六进制串，或长度不足 32 字节");
        return {};
    }
    return key;
}

// 把当前授权范围也塞进给代理的目录里 —— 代理需要同时知道
// "有什么工具" 和 "现在允许做什么"，否则会提一堆注定被拒的方案。
QJsonObject scopeSummary(const Scope& s)
{
    QJsonObject o;
    o[QStringLiteral("engagement_id")] = s.engagementId;
    o[QStringLiteral("organization")] = s.org;
    o[QStringLiteral("authorization_ref")] = s.authorizationRef;
    o[QStringLiteral("valid_from")] = s.notBefore.toString(Qt::ISODate);
    o[QStringLiteral("valid_until")] = s.notAfter.toString(Qt::ISODate);
    o[QStringLiteral("excluded_reason")] = s.excludedReason;

    o[QStringLiteral("allowed_cidrs")] = QJsonArray::fromStringList(s.cidrs);
    o[QStringLiteral("allowed_domains")] = QJsonArray::fromStringList(s.domains);
    o[QStringLiteral("allowed_urls")] = QJsonArray::fromStringList(s.urls);
    o[QStringLiteral("allowed_cloud_accounts")] = QJsonArray::fromStringList(s.cloudAccounts);
    o[QStringLiteral("allowed_llm_endpoints")] = QJsonArray::fromStringList(s.llmEndpoints);
    o[QStringLiteral("excluded_cidrs")] = QJsonArray::fromStringList(s.excludedCidrs);
    o[QStringLiteral("excluded_domains")] = QJsonArray::fromStringList(s.excludedDomains);

    QStringList permitted;
    for (ActionClass a : s.permitted)
        permitted << actionToString(a);
    permitted.sort();
    o[QStringLiteral("permitted_actions")] = QJsonArray::fromStringList(permitted);

    QStringList needsApproval;
    for (ActionClass a : s.requiresApproval)
        needsApproval << actionToString(a);
    needsApproval.sort();
    o[QStringLiteral("requires_approval")] = QJsonArray::fromStringList(needsApproval);

    QJsonObject limits;
    limits[QStringLiteral("max_concurrency")] = s.limits.maxConcurrency;
    limits[QStringLiteral("max_requests_per_second")] = s.limits.maxRequestsPerSecond;
    limits[QStringLiteral("max_scan_duration_minutes")] = s.limits.maxScanDurationMinutes;
    o[QStringLiteral("limits")] = limits;

    return o;
}

int cmdCatalog(const QString& toolsDir, const QString& scopePath, const QString& keyPath)
{
    ToolRegistry reg;
    const int n = reg.discover(toolsDir);

    if (n == 0) {
        err() << "警告: 在 " << QDir::toNativeSeparators(toolsDir)
              << " 下没有登记到任何工具" << Qt::endl;
    }
    for (const QString& w : reg.warnings())
        err() << "警告: " << w << Qt::endl;

    QJsonObject root = QJsonDocument::fromJson(reg.describeForAgent()).object();

    if (!scopePath.isEmpty()) {
        if (keyPath.isEmpty())
            return fail(QStringLiteral("--scope 需要配合 --key 使用"));

        QString keyErr;
        const QByteArray key = loadKey(keyPath, &keyErr);
        if (key.isEmpty())
            return fail(keyErr);

        QString loadErr;
        const Scope s = Scope::load(scopePath, key, &loadErr);

        QJsonObject sc;
        if (!s.loaded || !s.signatureValid) {
            sc[QStringLiteral("active")] = false;
            sc[QStringLiteral("reason")] = loadErr.isEmpty() ? s.signatureError : loadErr;
            sc[QStringLiteral("note")] = QStringLiteral(
                "当前没有有效授权范围。应用处于只读模式，只能做公开数据查询与本地文件审计。");
        } else {
            QString windowReason;
            const bool inWindow = s.isWithinTimeWindow(QDateTime::currentDateTime(), &windowReason);
            sc = scopeSummary(s);
            sc[QStringLiteral("active")] = inWindow;
            if (!inWindow)
                sc[QStringLiteral("reason")] = windowReason;
        }
        root[QStringLiteral("scope")] = sc;
    } else {
        QJsonObject sc;
        sc[QStringLiteral("active")] = false;
        sc[QStringLiteral("reason")] = QStringLiteral("未提供 --scope");
        root[QStringLiteral("scope")] = sc;
    }

    out() << QJsonDocument(root).toJson(QJsonDocument::Indented);
    return 0;
}

int cmdList(const QString& toolsDir)
{
    ToolRegistry reg;
    const int n = reg.discover(toolsDir);

    out() << "工具目录: " << QDir::toNativeSeparators(toolsDir) << Qt::endl;
    out() << "登记数量: " << n << Qt::endl << Qt::endl;

    QString currentCategory;
    for (const ToolDescriptor& d : reg.all()) {
        if (d.category != currentCategory) {
            currentCategory = d.category;
            out() << "[" << currentCategory << "]" << Qt::endl;
        }

        QString tier;
        if (!d.declared())
            tier = QStringLiteral("未声明 -> 不可执行");
        else if (actionTier(d.action) == ActionTier::Sensitive)
            tier = QStringLiteral("需当次批准");
        else if (actionNeedsScopeGrant(d.action))
            tier = QStringLiteral("需在范围内");
        else
            tier = QStringLiteral("本地只读");

        out() << QStringLiteral("  %1").arg(d.displayName, -18)
              << QStringLiteral("%1").arg(d.declared() ? actionToString(d.action) : QStringLiteral("-"), -20)
              << tier << Qt::endl;
        out() << QStringLiteral("      %1").arg(QDir::toNativeSeparators(d.path)) << Qt::endl;

        if (!d.description.isEmpty())
            out() << QStringLiteral("      %1").arg(d.description) << Qt::endl;
        if (!d.declared())
            out() << QStringLiteral("      !! 需要 tool.json 声明 action_class 后才能执行") << Qt::endl;
        if (!d.version.isEmpty())
            out() << QStringLiteral("      版本: %1").arg(d.version) << Qt::endl;
    }

    for (const QString& w : reg.warnings())
        out() << Qt::endl << "警告: " << w << Qt::endl;

    return 0;
}

int cmdExplain(const QString& toolsDir, const QString& commandLine,
               const QString& scopePath, const QString& keyPath)
{
    ToolRegistry reg;
    reg.discover(toolsDir);

    CommandParser parser(&reg);
    const ParsedCommand pc = parser.parse(commandLine);

    out() << "命令    : " << commandLine << Qt::endl;

    if (!pc.ok) {
        out() << "解析结果: 拒绝" << Qt::endl;
        out() << "原因    : " << pc.error << Qt::endl;
        return 1;
    }

    out() << "工具    : " << pc.toolId << Qt::endl;
    out() << "动作类别: " << actionToString(pc.action) << Qt::endl;
    out() << "目标    : "
          << (pc.targets.isEmpty() ? QStringLiteral("(无，本地动作)")
                                   : pc.targets.join(QStringLiteral(", ")))
          << Qt::endl;
    out() << "解析结果: 通过" << Qt::endl;

    if (scopePath.isEmpty()) {
        out() << Qt::endl << "未提供 --scope，跳过授权判定。" << Qt::endl;
        return 0;
    }

    QString keyErr;
    const QByteArray key = loadKey(keyPath, &keyErr);
    if (key.isEmpty())
        return fail(keyErr);

    QString loadErr;
    const Scope s = Scope::load(scopePath, key, &loadErr);
    if (!s.loaded || !s.signatureValid) {
        out() << Qt::endl << "授权判定: 拒绝（scope 无效）" << Qt::endl;
        out() << "原因    : " << (loadErr.isEmpty() ? s.signatureError : loadErr) << Qt::endl;
        return 1;
    }

    QString windowReason;
    if (!s.isWithinTimeWindow(QDateTime::currentDateTime(), &windowReason)) {
        out() << Qt::endl << "授权判定: 拒绝（时间窗）" << Qt::endl;
        out() << "原因    : " << windowReason << Qt::endl;
        return 1;
    }

    if (actionNeedsScopeGrant(pc.action)) {
        if (!s.permitted.contains(pc.action)) {
            out() << Qt::endl << "授权判定: 拒绝" << Qt::endl;
            out() << "原因    : 动作 " << actionToString(pc.action)
                  << " 不在 permitted_actions 中" << Qt::endl;
            return 1;
        }

        QStringList targets = pc.targets;
        for (const QString& t : targets) {
            QString rule;
            if (!s.targetAllowed(t, &rule)) {
                out() << Qt::endl << "授权判定: 拒绝" << Qt::endl;
                out() << "原因    : 目标 " << t << " 不在范围内（规则 " << rule << "）" << Qt::endl;
                return 1;
            }
        }
    }

    out() << Qt::endl << "授权判定: 放行" << Qt::endl;
    if (actionTier(pc.action) == ActionTier::Sensitive || s.requiresApproval.contains(pc.action))
        out() << "注意    : 该动作属敏感类别，实际执行时需要操作员当次确认" << Qt::endl;

    return 0;
}

} // namespace

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);

#ifdef Q_OS_WIN
    pts::console::initUtf8();
#endif

    QCoreApplication::setApplicationName(QStringLiteral("pts-toolctl"));
    QCoreApplication::setApplicationVersion(QStringLiteral("0.1.0"));

    QCommandLineParser p;
    p.setApplicationDescription(QStringLiteral(
        "工具发现与代理目录输出。不执行任何外部命令。"));
    p.addHelpOption();
    p.addVersionOption();

    QCommandLineOption optCatalog(QStringLiteral("catalog"),
        QStringLiteral("输出给 AI 代理消费的 JSON（工具清单 + 授权约束）"));
    QCommandLineOption optList(QStringLiteral("list"),
        QStringLiteral("输出人类可读的工具列表"));
    QCommandLineOption optExplain(QStringLiteral("explain"),
        QStringLiteral("只解析并判定一条命令，不执行"), QStringLiteral("command"));
    QCommandLineOption optToolsDir({QStringLiteral("d"), QStringLiteral("tools-dir")},
        QStringLiteral("工具目录"), QStringLiteral("dir"));
    QCommandLineOption optScope({QStringLiteral("s"), QStringLiteral("scope")},
        QStringLiteral("授权范围文件"), QStringLiteral("file"));
    QCommandLineOption optKey({QStringLiteral("k"), QStringLiteral("key")},
        QStringLiteral("签名密钥文件"), QStringLiteral("file"));

    p.addOption(optCatalog);
    p.addOption(optList);
    p.addOption(optExplain);
    p.addOption(optToolsDir);
    p.addOption(optScope);
    p.addOption(optKey);
    
    {
        const int rc = pts::console::parseCommon(p);
        if (rc >= 0)
            return rc;
    }

    // 默认工具目录：可执行文件旁边的 tools/
    AppPaths::initialize();
    QString toolsDir = p.value(optToolsDir);
    if (toolsDir.isEmpty())
        toolsDir = AppPaths::toolsDir();

    if (p.isSet(optCatalog))
        return cmdCatalog(toolsDir, p.value(optScope), p.value(optKey));
    if (p.isSet(optList))
        return cmdList(toolsDir);
    if (p.isSet(optExplain))
        return cmdExplain(toolsDir, p.value(optExplain), p.value(optScope), p.value(optKey));

    pts::console::printHelp(p, 1);
    return 1;
}
