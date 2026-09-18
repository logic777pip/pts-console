#include "audit/Finding.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QSet>

namespace pts::audit {

namespace {

QString str(const QJsonObject& o, const char* key)
{
    return o.value(QLatin1String(key)).toString().trimmed();
}

int num(const QJsonObject& o, const char* key, int fallback = 0)
{
    const QJsonValue v = o.value(QLatin1String(key));
    if (v.isDouble())
        return v.toInt();
    if (v.isString()) {
        bool ok = false;
        const int n = v.toString().toInt(&ok);
        return ok ? n : fallback;
    }
    return fallback;
}

QStringList stringsOf(const QJsonValue& v)
{
    QStringList out;
    if (v.isArray()) {
        for (const QJsonValue& item : v.toArray()) {
            const QString s = item.toString().trimmed();
            if (!s.isEmpty())
                out.append(s);
        }
    } else if (v.isString()) {
        const QString s = v.toString().trimmed();
        if (!s.isEmpty())
            out.append(s);
    }
    return out;
}

QString normalizeSeverity(const QString& raw)
{
    const QString s = raw.trimmed().toUpper();
    if (s.isEmpty())
        return QStringLiteral("UNKNOWN");

    // 各工具用词不同，这里只做展示层归一，原词仍保留在 severity 里
    if (s == QLatin1String("CRITICAL") || s == QLatin1String("BLOCKER"))
        return s;
    if (s == QLatin1String("HIGH") || s == QLatin1String("ERROR")
        || s == QLatin1String("SEVERE"))
        return QStringLiteral("HIGH");
    if (s == QLatin1String("MEDIUM") || s == QLatin1String("WARNING")
        || s == QLatin1String("MODERATE"))
        return QStringLiteral("MEDIUM");
    if (s == QLatin1String("LOW") || s == QLatin1String("NOTE")
        || s == QLatin1String("INFO"))
        return QStringLiteral("LOW");
    return s;
}

} // namespace

int severityRank(const QString& severity)
{
    const QString s = normalizeSeverity(severity);
    if (s == QLatin1String("CRITICAL")) return 5;
    if (s == QLatin1String("HIGH"))     return 4;
    if (s == QLatin1String("MEDIUM"))   return 3;
    if (s == QLatin1String("LOW"))      return 2;
    if (s == QLatin1String("UNKNOWN"))  return 1;
    return 0;
}

// ------------------------------------------------------------------ semgrep

QVector<Finding> parseSemgrep(const QByteArray& json, const QString& tool,
                              const QString& evidenceRef)
{
    QVector<Finding> out;
    const QJsonObject root = QJsonDocument::fromJson(json).object();

    for (const QJsonValue& v : root.value(QStringLiteral("results")).toArray()) {
        const QJsonObject r = v.toObject();
        const QJsonObject extra = r.value(QStringLiteral("extra")).toObject();
        const QJsonObject meta = extra.value(QStringLiteral("metadata")).toObject();

        Finding f;
        f.tool = tool;
        f.ruleId = str(r, "check_id");
        f.file = str(r, "path");
        f.line = num(r.value(QStringLiteral("start")).toObject(), "line");
        f.message = str(extra, "message");
        // semgrep 用 INFO/WARNING/ERROR
        f.severity = normalizeSeverity(str(extra, "severity"));
        f.category = meta.value(QStringLiteral("category")).toString();
        if (f.category.isEmpty())
            f.category = QStringLiteral("静态分析");
        f.title = f.ruleId.section(QLatin1Char('.'), -1);
        if (f.title.isEmpty())
            f.title = f.message.left(80);
        f.remediation = meta.value(QStringLiteral("fix")).toString();
        f.evidenceRef = evidenceRef;
        f.raw = r;

        for (const QString& t : stringsOf(meta.value(QStringLiteral("technology"))))
            f.tags.append(t);

        f.id = Finding::makeId(f.tool, f.ruleId, f.file, f.line);

        // semgrep 静态分析结论属于 L1-L2：存在可疑模式，不等于可利用
        f.confidence = QStringLiteral("medium");
        f.verified = false;
        out.append(f);
    }
    return out;
}

// ------------------------------------------------------------------ bandit

QVector<Finding> parseBandit(const QByteArray& json, const QString& tool,
                             const QString& evidenceRef)
{
    QVector<Finding> out;
    const QJsonObject root = QJsonDocument::fromJson(json).object();

    for (const QJsonValue& v : root.value(QStringLiteral("results")).toArray()) {
        const QJsonObject r = v.toObject();

        Finding f;
        f.tool = tool;
        f.ruleId = str(r, "test_id");
        f.file = str(r, "filename");
        f.line = num(r, "line_number");
        f.message = str(r, "issue_text");
        f.severity = normalizeSeverity(str(r, "issue_severity"));
        f.category = QStringLiteral("静态分析");
        f.title = str(r, "test_name");
        if (f.title.isEmpty())
            f.title = f.ruleId;
        f.evidenceRef = evidenceRef;
        f.raw = r;

        const int cwe = num(r.value(QStringLiteral("issue_cwe")).toObject(), "id");
        if (cwe > 0)
            f.tags.append(QStringLiteral("CWE-%1").arg(cwe));

        const QString banditConf = normalizeSeverity(str(r, "issue_confidence"));
        f.tags.append(QStringLiteral("bandit-confidence:%1").arg(banditConf));

        f.id = Finding::makeId(f.tool, f.ruleId, f.file, f.line);
        f.confidence = QStringLiteral("medium");
        f.verified = false;
        out.append(f);
    }
    return out;
}

// ------------------------------------------------------------------ trivy

QVector<Finding> parseTrivy(const QByteArray& json, const QString& tool,
                            const QString& evidenceRef)
{
    QVector<Finding> out;
    const QJsonObject root = QJsonDocument::fromJson(json).object();

    for (const QJsonValue& rv : root.value(QStringLiteral("Results")).toArray()) {
        const QJsonObject res = rv.toObject();
        const QString target = str(res, "Target");

        for (const QJsonValue& vv : res.value(QStringLiteral("Vulnerabilities")).toArray()) {
            const QJsonObject o = vv.toObject();

            Finding f;
            f.tool = tool;
            f.ruleId = str(o, "VulnerabilityID");
            f.file = target;
            f.line = 0;
            f.severity = normalizeSeverity(str(o, "Severity"));
            f.category = QStringLiteral("依赖");
            f.title = str(o, "Title");
            if (f.title.isEmpty())
                f.title = f.ruleId;

            const QString pkg = str(o, "PkgName");
            const QString installed = str(o, "InstalledVersion");
            const QString fixed = str(o, "FixedVersion");
            f.message = QStringLiteral("组件 %1 版本 %2").arg(pkg, installed);
            if (!fixed.isEmpty())
                f.message += QStringLiteral("，修复版本 %1").arg(fixed);
            const QString desc = str(o, "Description");
            if (!desc.isEmpty())
                f.message += QStringLiteral("。%1").arg(desc.left(400));

            if (!fixed.isEmpty())
                f.remediation = QStringLiteral("升级 %1 到 %2 或更高").arg(pkg, fixed);

            if (!pkg.isEmpty())
                f.tags.append(pkg);
            f.tags.append(QStringLiteral("installed:%1").arg(installed));
            if (!fixed.isEmpty())
                f.tags.append(QStringLiteral("fixed:%1").arg(fixed));

            f.evidenceRef = evidenceRef;
            f.raw = o;
            f.id = Finding::makeId(f.tool, f.ruleId, target + QLatin1Char(':') + pkg, 0);

            // 依赖清单匹配出的 CVE 是"版本落在受影响区间"的推断，
            // 属于 L1。是否真的可利用要单独确认 —— 这正是
            // skills/vulnerability-discovery.md 里禁止的
            // "仅凭版本号关联 CVE"，所以这里明确标 medium 且不置 verified。
            f.confidence = QStringLiteral("medium");
            f.verified = false;
            out.append(f);
        }

        for (const QJsonValue& mv : res.value(QStringLiteral("Misconfigurations")).toArray()) {
            const QJsonObject o = mv.toObject();

            Finding f;
            f.tool = tool;
            f.ruleId = str(o, "ID");
            f.file = target;
            f.severity = normalizeSeverity(str(o, "Severity"));
            f.category = QStringLiteral("配置");
            f.title = str(o, "Title");
            if (f.title.isEmpty())
                f.title = f.ruleId;
            f.message = str(o, "Message");
            if (f.message.isEmpty())
                f.message = str(o, "Description").left(400);
            f.remediation = str(o, "Resolution");
            f.evidenceRef = evidenceRef;
            f.raw = o;
            f.id = Finding::makeId(f.tool, f.ruleId, target, 0);
            f.confidence = QStringLiteral("medium");
            f.verified = false;
            out.append(f);
        }
    }
    return out;
}

// ------------------------------------------------------------------ checkov

QVector<Finding> parseCheckov(const QByteArray& json, const QString& tool,
                              const QString& evidenceRef)
{
    QVector<Finding> out;

    QJsonDocument doc = QJsonDocument::fromJson(json);
    QJsonObject root = doc.object();

    // checkov 在某些版本里输出数组（多框架）
    if (doc.isArray()) {
        const QJsonArray arr = doc.array();
        if (!arr.isEmpty())
            root = arr.first().toObject();
    }

    const QJsonObject results = root.value(QStringLiteral("results")).toObject();

    for (const QJsonValue& v : results.value(QStringLiteral("failed_checks")).toArray()) {
        const QJsonObject o = v.toObject();

        Finding f;
        f.tool = tool;
        f.ruleId = str(o, "check_id");
        f.file = str(o, "file_path");
        f.severity = normalizeSeverity(str(o, "severity"));
        if (f.severity == QLatin1String("UNKNOWN"))
            f.severity = QStringLiteral("MEDIUM");   // checkov 很多检查不带严重度
        f.category = QStringLiteral("配置");
        f.title = str(o, "check_name");
        if (f.title.isEmpty())
            f.title = f.ruleId;

        const QJsonArray range = o.value(QStringLiteral("file_line_range")).toArray();
        if (range.size() >= 1)
            f.line = range.at(0).toInt();

        const QString resource = str(o, "resource");
        f.message = resource.isEmpty()
            ? str(o, "check_name")
            : QStringLiteral("资源 %1：%2").arg(resource, str(o, "check_name"));
        f.remediation = str(o, "guideline");

        const QString bcId = str(o, "bc_check_id");
        if (!bcId.isEmpty())
            f.tags.append(bcId);

        f.evidenceRef = evidenceRef;
        f.raw = o;
        f.id = Finding::makeId(f.tool, f.ruleId, f.file, f.line);
        f.confidence = QStringLiteral("medium");
        f.verified = false;
        out.append(f);
    }
    return out;
}

// ------------------------------------------------------------------ gitleaks

QVector<Finding> parseGitleaks(const QByteArray& json, const QString& tool,
                               const QString& evidenceRef)
{
    QVector<Finding> out;

    QJsonDocument doc = QJsonDocument::fromJson(json);
    QJsonArray arr;
    if (doc.isArray())
        arr = doc.array();
    else if (doc.isObject())
        arr = doc.object().value(QStringLiteral("findings")).toArray();

    for (const QJsonValue& v : arr) {
        const QJsonObject o = v.toObject();

        Finding f;
        f.tool = tool;
        f.ruleId = str(o, "RuleID");
        f.file = str(o, "File");
        f.line = num(o, "StartLine");
        f.severity = QStringLiteral("HIGH");
        f.category = QStringLiteral("密钥泄露");
        f.title = str(o, "Description");
        if (f.title.isEmpty())
            f.title = f.ruleId;

        // !! 关键：gitleaks 的 Match 字段就是明文密钥本身。
        // 它绝对不能进 finding —— 那等于把密钥抄进报告和知识库。
        // 只保留"哪个文件、哪一行、命中哪条规则"。
        f.message = QStringLiteral("在 %1:%2 命中规则 %3。密钥内容已丢弃，"
                                   "请在原始输出中核对并立即轮换。")
                        .arg(f.file)
                        .arg(f.line)
                        .arg(f.ruleId);

        f.remediation = QStringLiteral("轮换该凭据，并从版本历史中清除");
        f.tags.append(QStringLiteral("secret-rotation-required"));
        f.evidenceRef = evidenceRef;

        // raw 里同样要摘掉 Match / Secret
        QJsonObject safeRaw = o;
        safeRaw.remove(QStringLiteral("Match"));
        safeRaw.remove(QStringLiteral("Secret"));
        f.raw = safeRaw;

        f.id = Finding::makeId(f.tool, f.ruleId, f.file, f.line);

        // 密钥泄露是能直接确认的（文件里确实有这个串），
        // 但仍需人工确认它是否有效、是否已失效 —— 所以不置 verified。
        f.confidence = QStringLiteral("high");
        f.verified = false;
        out.append(f);
    }
    return out;
}

// ------------------------------------------------------------------ pip-audit

QVector<Finding> parsePipAudit(const QByteArray& json, const QString& tool,
                               const QString& evidenceRef)
{
    QVector<Finding> out;

    QJsonDocument doc = QJsonDocument::fromJson(json);
    QJsonArray deps;

    if (doc.isObject()) {
        const QJsonObject root = doc.object();
        deps = root.value(QStringLiteral("dependencies")).toArray();
    } else if (doc.isArray()) {
        deps = doc.array();
    }

    for (const QJsonValue& dv : deps) {
        const QJsonObject dep = dv.toObject();
        const QString name = str(dep, "name");
        const QString version = str(dep, "version");

        for (const QJsonValue& vv : dep.value(QStringLiteral("vulns")).toArray()) {
            const QJsonObject o = vv.toObject();

            Finding f;
            f.tool = tool;
            f.ruleId = str(o, "id");
            f.file = QStringLiteral("requirements");
            f.severity = QStringLiteral("MEDIUM");
            f.category = QStringLiteral("依赖");
            f.title = f.ruleId;

            QStringList fixes = stringsOf(o.value(QStringLiteral("fix_versions")));
            f.message = QStringLiteral("组件 %1 版本 %2 存在 %3")
                            .arg(name, version, f.ruleId);
            if (!fixes.isEmpty())
                f.message += QStringLiteral("，修复版本 %1").arg(fixes.join(QStringLiteral(", ")));
            const QString desc = str(o, "description");
            if (!desc.isEmpty())
                f.message += QStringLiteral("。%1").arg(desc.left(400));

            if (!fixes.isEmpty())
                f.remediation = QStringLiteral("升级 %1 到 %2")
                                    .arg(name, fixes.join(QStringLiteral(" / ")));

            if (!name.isEmpty())
                f.tags.append(name);
            f.tags.append(QStringLiteral("installed:%1").arg(version));

            f.evidenceRef = evidenceRef;
            f.raw = o;
            f.id = Finding::makeId(f.tool, f.ruleId, name, 0);

            f.confidence = QStringLiteral("medium");
            f.verified = false;
            out.append(f);
        }
    }
    return out;
}

// ------------------------------------------------------------------ 分发

QVector<Finding> parseByKind(const QString& kind, const QByteArray& json,
                             const QString& tool, const QString& evidenceRef,
                             QString* error)
{
    const QString k = kind.trimmed().toLower();

    if (json.trimmed().isEmpty()) {
        if (error) *error = QStringLiteral("输出为空");
        return {};
    }

    // 有些工具在出错时输出非 JSON，先探一下，避免把错误信息当空结果
    QJsonParseError pe{};
    QJsonDocument::fromJson(json, &pe);
    if (pe.error != QJsonParseError::NoError) {
        if (error)
            *error = QStringLiteral("输出不是合法 JSON（%1），原始输出已归档备查")
                         .arg(pe.errorString());
        return {};
    }

    if (k == QLatin1String("semgrep"))    return parseSemgrep(json, tool, evidenceRef);
    if (k == QLatin1String("bandit"))     return parseBandit(json, tool, evidenceRef);
    if (k == QLatin1String("trivy"))      return parseTrivy(json, tool, evidenceRef);
    if (k == QLatin1String("checkov"))    return parseCheckov(json, tool, evidenceRef);
    if (k == QLatin1String("gitleaks"))   return parseGitleaks(json, tool, evidenceRef);
    if (k == QLatin1String("pip-audit"))  return parsePipAudit(json, tool, evidenceRef);

    if (error) *error = QStringLiteral("未知的解析器: %1").arg(kind);
    return {};
}

// ------------------------------------------------------------------ 去重

QVector<Finding> dedupe(const QVector<Finding>& in)
{
    QVector<Finding> out;
    QSet<QString> seen;

    for (const Finding& f : in) {
        const QString key = f.id.isEmpty()
            ? Finding::makeId(f.tool, f.ruleId, f.file, f.line)
            : f.id;
        if (seen.contains(key))
            continue;
        seen.insert(key);
        out.append(f);
    }
    return out;
}

} // namespace pts::audit
