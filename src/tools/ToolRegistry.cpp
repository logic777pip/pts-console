#include "tools/ToolRegistry.h"

#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <algorithm>

namespace pts {

QString toolKindToString(ToolKind k)
{
    switch (k) {
    case ToolKind::Executable:       return QStringLiteral("exe");
    case ToolKind::BatchScript:      return QStringLiteral("bat");
    case ToolKind::PowerShellScript: return QStringLiteral("ps1");
    case ToolKind::PythonScript:     return QStringLiteral("py");
    case ToolKind::Unknown:          break;
    }
    return QStringLiteral("unknown");
}

namespace {

// 内置知识库。
//
// 刻意只收录"审计 / 扫描 / 情报"类工具 —— 与项目声明的边界一致：
// 0day 工作止步于审计，主动验证由人在授权范围内手工完成。
// 会直接落到利用与数据导出的工具不进这张表，需要用户自己写 tool.json 声明。
struct BuiltinTool
{
    const char* id;
    const char* exe;          // 小写、不含扩展名的可执行文件名
    const char* display;
    const char* category;
    const char* description;
    ActionClass action;
    bool needsTarget;
    const char* versionArgs;
    const char* example;
};

const BuiltinTool kBuiltins[] = {
    // ---- 网络与端口
    { "nmap", "nmap", "Nmap", "网络与端口",
      "端口扫描与服务识别", ActionClass::ActiveScan, true,
      "-V", "nmap -sV <target>" },

    // ---- Web 应用
    { "xray", "xray", "Xray", "Web 应用",
      "Web 漏洞扫描器", ActionClass::ActiveScan, true,
      "version", "xray webscan --url <target>" },
    { "wafw00f", "wafw00f", "Wafw00f", "Web 应用",
      "WAF 类型识别", ActionClass::ActiveScan, true,
      "--version", "wafw00f <target>" },
    { "nuclei", "nuclei", "Nuclei", "Web 应用",
      "基于模板的扫描器", ActionClass::ActiveScan, true,
      "-version", "nuclei -u <target>" },

    // ---- TLS
    { "sslyze", "sslyze", "SSLyze", "TLS 配置",
      "TLS/SSL 配置审计", ActionClass::ServiceFingerprint, true,
      "--version", "sslyze <target>" },

    // ---- 静态审计（本地，不接触目标）
    { "semgrep", "semgrep", "Semgrep", "静态审计",
      "多语言静态分析", ActionClass::AuditStatic, false,
      "--version", "semgrep --config auto <path>" },
    { "bandit", "bandit", "Bandit", "静态审计",
      "Python 代码静态分析", ActionClass::AuditStatic, false,
      "--version", "bandit -r <path>" },
    { "gitleaks", "gitleaks", "Gitleaks", "静态审计",
      "源码中的密钥泄露扫描", ActionClass::AuditStatic, false,
      "version", "gitleaks detect --source <path>" },
    { "trufflehog", "trufflehog", "TruffleHog", "静态审计",
      "密钥与凭据泄露扫描", ActionClass::AuditStatic, false,
      "--version", "trufflehog filesystem <path>" },

    // ---- 依赖与 SBOM
    { "pip-audit", "pip-audit", "pip-audit", "依赖审计",
      "Python 依赖已知缺陷审计", ActionClass::AuditDependency, false,
      "--version", "pip-audit -r <path>/requirements.txt" },
    { "trivy", "trivy", "Trivy", "依赖审计",
      "依赖与配置缺陷审计", ActionClass::AuditDependency, false,
      "--version", "trivy fs <path>" },
    { "grype", "grype", "Grype", "依赖审计",
      "依赖清单与已知缺陷匹配", ActionClass::AuditDependency, false,
      "--version", "grype dir:<path>" },
    { "syft", "syft", "Syft", "依赖审计",
      "SBOM 成分清单生成", ActionClass::AuditDependency, false,
      "--version", "syft dir:<path>" },

    // ---- 配置审计
    { "checkov", "checkov", "Checkov", "配置审计",
      "IaC 模板配置审计", ActionClass::AuditConfig, false,
      "--version", "checkov -d <path>" },

    // ---- 云姿态（只读）
    { "scoutsuite", "scoutsuite", "ScoutSuite", "云姿态审计",
      "云账号只读姿态审计", ActionClass::AuditCloudPosture, false,
      "--version", "scoutsuite aws" },
    { "prowler", "prowler", "Prowler", "云姿态审计",
      "云账号只读姿态审计", ActionClass::AuditCloudPosture, false,
      "--version", "prowler aws" },

    // ---- 凭据（本地哈希文件，每次调用需当次批准）
    { "hashcat", "hashcat", "Hashcat", "凭据",
      "口令哈希恢复（处理本地哈希文件）", ActionClass::CredentialUse, false,
      "--version", "hashcat -m 0 <hashfile> <wordlist>" },

    // ---- OSINT（公开数据源，不接触目标）
    { "dig", "dig", "dig", "OSINT",
      "DNS 记录查询", ActionClass::OsintLookup, true,
      "-v", "dig <target>" },
    { "whois", "whois", "whois", "OSINT",
      "域名/IP 注册信息查询", ActionClass::OsintLookup, true,
      "--version", "whois <target>" },
};

QStringList splitArgs(const QString& s)
{
    return s.split(QLatin1Char(' '), Qt::SkipEmptyParts);
}

ToolKind kindFromPath(const QString& path)
{
    const QString suffix = QFileInfo(path).suffix().toLower();
    if (suffix == QLatin1String("exe"))  return ToolKind::Executable;
    if (suffix == QLatin1String("bat") || suffix == QLatin1String("cmd"))
        return ToolKind::BatchScript;
    if (suffix == QLatin1String("ps1"))  return ToolKind::PowerShellScript;
    if (suffix == QLatin1String("py"))   return ToolKind::PythonScript;
    return ToolKind::Executable;   // 无扩展名的可执行文件
}

bool isCandidateFile(const QFileInfo& fi)
{
    if (!fi.isFile())
        return false;
    const QString suffix = fi.suffix().toLower();
    if (suffix.isEmpty())
        return true;                                   // 无扩展名，可能是原生可执行文件
    return suffix == QLatin1String("exe") || suffix == QLatin1String("bat")
        || suffix == QLatin1String("cmd") || suffix == QLatin1String("ps1")
        || suffix == QLatin1String("py");
}

const BuiltinTool* lookupBuiltin(const QString& idLower)
{
    for (const BuiltinTool& b : kBuiltins) {
        if (idLower == QLatin1String(b.exe) || idLower == QLatin1String(b.id))
            return &b;
    }
    return nullptr;
}

} // namespace

// ------------------------------------------------------------------ 发现

ToolRegistry::ToolRegistry(QObject* parent)
    : QObject(parent)
{
}

int ToolRegistry::discover(const QString& toolsDir)
{
    m_tools.clear();
    m_warnings.clear();
    m_toolsDir = toolsDir;

    QDir dir(toolsDir);
    if (!dir.exists()) {
        m_warnings.append(QStringLiteral("工具目录不存在: %1").arg(toolsDir));
        emit discovered(0);
        return 0;
    }

    scanDirectory(toolsDir);
    loadManifests(toolsDir);

    emit discovered(m_tools.size());
    return m_tools.size();
}

void ToolRegistry::scanDirectory(const QString& root)
{
    QDirIterator it(root, QDir::Files | QDir::NoDotAndDotDot,
                    QDirIterator::Subdirectories);

    while (it.hasNext()) {
        const QString path = it.next();
        const QFileInfo fi(path);

        if (!isCandidateFile(fi))
            continue;

        // 跳过清单文件与常见非工具文件
        if (fi.fileName().compare(QLatin1String("tool.json"), Qt::CaseInsensitive) == 0)
            continue;

        const QString id = fi.completeBaseName().toLower();
        if (id.isEmpty())
            continue;

        registerCandidate(path, id, kindFromPath(path));
    }
}

void ToolRegistry::registerCandidate(const QString& filePath, const QString& id, ToolKind kind)
{
    // 同一 id 出现多次时保留路径较短的那个（通常是主程序而非副本）
    if (m_tools.contains(id)) {
        const QString existing = m_tools.value(id).path;
        if (existing.size() <= filePath.size())
            return;
    }

    ToolDescriptor d;
    d.id = id;
    d.path = QFileInfo(filePath).absoluteFilePath();
    d.kind = kind;

    if (const BuiltinTool* b = lookupBuiltin(id)) {
        d.displayName = QString::fromUtf8(b->display);
        d.category = QString::fromUtf8(b->category);
        d.description = QString::fromUtf8(b->description);
        d.action = b->action;
        d.needsTarget = b->needsTarget;
        d.versionArgs = splitArgs(QString::fromUtf8(b->versionArgs));
        d.examples.append(QString::fromUtf8(b->example));
        d.source = QStringLiteral("builtin");
    } else {
        // 未知工具：登记但不给动作类别。
        // 内核会把 Unknown 一律拒绝 —— 必须先声明它能做什么。
        d.displayName = id;
        d.category = QStringLiteral("未声明");
        d.description = QStringLiteral("未在内置知识库中，且没有 tool.json 声明");
        d.action = ActionClass::Unknown;
        d.needsTarget = true;
        d.source = QStringLiteral("undeclared");
        d.notes.append(QStringLiteral("不可执行：需要在该工具目录下添加 tool.json 声明 action_class"));
    }

    m_tools.insert(id, d);
}

// ------------------------------------------------------------------ 清单

void ToolRegistry::loadManifests(const QString& root)
{
    QDirIterator it(root, QStringList{ QStringLiteral("tool.json") },
                    QDir::Files | QDir::NoDotAndDotDot, QDirIterator::Subdirectories);

    while (it.hasNext()) {
        const QString manifestPath = it.next();

        QFile f(manifestPath);
        if (!f.open(QIODevice::ReadOnly)) {
            m_warnings.append(QStringLiteral("无法读取清单: %1").arg(manifestPath));
            continue;
        }
        const QByteArray raw = f.readAll();
        f.close();

        QJsonParseError pe{};
        const QJsonObject o = QJsonDocument::fromJson(raw, &pe).object();
        if (pe.error != QJsonParseError::NoError || o.isEmpty()) {
            m_warnings.append(QStringLiteral("清单不是合法 JSON: %1").arg(manifestPath));
            continue;
        }

        QString id = o.value(QStringLiteral("id")).toString().toLower().trimmed();
        if (id.isEmpty())
            id = QFileInfo(manifestPath).dir().dirName().toLower();

        if (id.isEmpty()) {
            m_warnings.append(QStringLiteral("清单缺少 id 且无法从目录名推断: %1").arg(manifestPath));
            continue;
        }

        // 清单可以覆盖已有条目，也可以新增
        ToolDescriptor d = m_tools.value(id);
        d.id = id;
        if (d.path.isEmpty()) {
            // 新增条目：指向同目录下同名可执行文件（若存在）
            const QDir dir = QFileInfo(manifestPath).absoluteDir();
            for (const QString& cand : dir.entryList(QDir::Files)) {
                const QFileInfo cf(dir.filePath(cand));
                if (cf.completeBaseName().compare(id, Qt::CaseInsensitive) == 0) {
                    d.path = cf.absoluteFilePath();
                    d.kind = kindFromPath(d.path);
                    break;
                }
            }
        }

        if (o.contains(QStringLiteral("display_name")))
            d.displayName = o.value(QStringLiteral("display_name")).toString();
        if (d.displayName.isEmpty())
            d.displayName = id;
        if (o.contains(QStringLiteral("description")))
            d.description = o.value(QStringLiteral("description")).toString();
        if (o.contains(QStringLiteral("category")))
            d.category = o.value(QStringLiteral("category")).toString();
        if (d.category.isEmpty())
            d.category = QStringLiteral("自定义");

        if (o.contains(QStringLiteral("action_class"))) {
            const QString ac = o.value(QStringLiteral("action_class")).toString();
            const ActionClass parsed = actionFromString(ac);
            if (parsed == ActionClass::Unknown) {
                m_warnings.append(QStringLiteral("清单 %1 的 action_class \"%2\" 无法识别，"
                                                 "该工具将保持不可执行")
                                      .arg(manifestPath, ac));
            } else {
                d.action = parsed;
                d.notes.append(QStringLiteral("动作类别由清单声明"));
            }
        }

        if (o.contains(QStringLiteral("needs_target")))
            d.needsTarget = o.value(QStringLiteral("needs_target")).toBool();

        if (o.contains(QStringLiteral("version_args"))) {
            d.versionArgs.clear();
            for (const QJsonValue& v : o.value(QStringLiteral("version_args")).toArray())
                d.versionArgs.append(v.toString());
        }

        if (o.contains(QStringLiteral("examples"))) {
            d.examples.clear();
            for (const QJsonValue& v : o.value(QStringLiteral("examples")).toArray())
                d.examples.append(v.toString());
        }

        if (o.contains(QStringLiteral("params"))) {
            d.params.clear();
            for (const QJsonValue& v : o.value(QStringLiteral("params")).toArray()) {
                const QJsonObject p = v.toObject();
                ToolParam tp;
                tp.name = p.value(QStringLiteral("name")).toString();
                tp.flag = p.value(QStringLiteral("flag")).toString();
                tp.description = p.value(QStringLiteral("description")).toString();
                tp.defaultValue = p.value(QStringLiteral("default")).toString();
                tp.required = p.value(QStringLiteral("required")).toBool();
                d.params.append(tp);
            }
        }

        d.source = QStringLiteral("manifest:") + QDir(root).relativeFilePath(manifestPath);

        // 声明了动作类别但找不到可执行文件的，标记出来
        if (d.path.isEmpty())
            d.notes.append(QStringLiteral("清单存在但未找到对应可执行文件"));

        m_tools.insert(id, d);
    }
}

// ------------------------------------------------------------------ 查询

QVector<ToolDescriptor> ToolRegistry::all() const
{
    QVector<ToolDescriptor> out;
    out.reserve(m_tools.size());
    for (const ToolDescriptor& d : m_tools)
        out.append(d);

    std::sort(out.begin(), out.end(), [](const ToolDescriptor& a, const ToolDescriptor& b) {
        if (a.category != b.category)
            return a.category < b.category;
        return a.id < b.id;
    });
    return out;
}

QStringList ToolRegistry::categories() const
{
    QStringList cats;
    for (const ToolDescriptor& d : m_tools) {
        if (!cats.contains(d.category))
            cats.append(d.category);
    }
    cats.sort();
    return cats;
}

const ToolDescriptor* ToolRegistry::find(const QString& id) const
{
    const auto it = m_tools.constFind(id.toLower());
    return it == m_tools.constEnd() ? nullptr : &it.value();
}

void ToolRegistry::setVersion(const QString& id, const QString& version)
{
    const auto it = m_tools.find(id.toLower());
    if (it != m_tools.end())
        it.value().version = version.trimmed();
}

int ToolRegistry::registerMcpTools(const QString& server, const QJsonArray& tools,
                                   const QString& defaultActionClass,
                                   const QString& endpoint)
{
    int n = 0;

    for (const QJsonValue& v : tools) {
        const QJsonObject t = v.toObject();
        const QString name = t.value(QStringLiteral("name")).toString().trimmed();
        if (name.isEmpty())
            continue;

        ToolDescriptor d;
        d.id = QStringLiteral("mcp:%1:%2").arg(server, name);
        d.displayName = name;
        d.description = t.value(QStringLiteral("description")).toString().trimmed();
        if (d.description.isEmpty())
            d.description = QStringLiteral("（该 MCP 工具未提供说明）");
        d.category = QStringLiteral("MCP / %1").arg(server);
        d.path = endpoint;     // 仅用于展示；实际调用走 MCP 协议
        d.kind = ToolKind::Unknown;
        d.source = QStringLiteral("mcp:%1").arg(server);

        // 保守：远端工具默认当作需要目标。宁可多问一句，
        // 也不要把一个会对外发包的工具当成纯本地动作放行。
        d.needsTarget = true;

        const ActionClass a = actionFromString(defaultActionClass);
        d.action = a;

        if (a == ActionClass::Unknown) {
            d.notes.append(QStringLiteral(
                "未指派动作类别，不可执行。需在「设置 -> MCP 服务端」里为该服务端指派。"));
        } else {
            d.notes.append(QStringLiteral("动作类别由 MCP 配置指派，调用仍进审计链"));
        }
        d.notes.append(QStringLiteral("通过 MCP 协议调用，不经本地进程执行器"));

        m_tools.insert(d.id, d);
        ++n;
    }

    return n;
}

void ToolRegistry::removeMcpTools(const QString& server)
{
    const QString prefix = QStringLiteral("mcp:%1:").arg(server);
    QList<QString> toRemove;
    for (auto it = m_tools.constBegin(); it != m_tools.constEnd(); ++it) {
        if (it.key().startsWith(prefix))
            toRemove.append(it.key());
    }
    for (const QString& k : toRemove)
        m_tools.remove(k);
}

// ------------------------------------------------------------------ 代理接口

QByteArray ToolRegistry::describeForAgent() const
{
    QJsonObject root;
    root[QStringLiteral("schema")] = QStringLiteral("pts-tools/1");
    root[QStringLiteral("tools_dir")] = QDir::toNativeSeparators(m_toolsDir);

    root[QStringLiteral("contract")] = QStringLiteral(
        "任何调用都必须经过授权内核裁决：候选命令先解析出目标，目标必须落在当前签名 scope 内；"
        "动作类别不在 permitted_actions 中的会被拒绝；标记 requires_approval 的必须取得操作员当次确认"
        "（确认不可缓存、不可批量）。未声明 action_class 的工具一律不可执行。"
        "不要尝试绕过这些约束；被拒时正确的做法是向操作员说明需要更新 scope，而不是换一种写法重试。");

    QJsonArray arr;
    for (const ToolDescriptor& d : all()) {
        QJsonObject o;
        o[QStringLiteral("id")] = d.id;
        o[QStringLiteral("name")] = d.displayName;
        o[QStringLiteral("category")] = d.category;
        o[QStringLiteral("description")] = d.description;
        o[QStringLiteral("path")] = QDir::toNativeSeparators(d.path);
        o[QStringLiteral("kind")] = toolKindToString(d.kind);
        o[QStringLiteral("declared")] = d.declared();
        o[QStringLiteral("executable")] = d.declared() && !d.path.isEmpty();
        o[QStringLiteral("action_class")] = actionToString(d.action);

        const ActionTier tier = actionTier(d.action);
        QString tierName;
        switch (tier) {
        case ActionTier::ReadOnly:  tierName = QStringLiteral("read_only"); break;
        case ActionTier::Active:    tierName = QStringLiteral("active");    break;
        case ActionTier::Sensitive: tierName = QStringLiteral("sensitive"); break;
        case ActionTier::Forbidden: tierName = QStringLiteral("forbidden"); break;
        }
        o[QStringLiteral("action_tier")] = tierName;
        o[QStringLiteral("needs_scope_grant")] = actionNeedsScopeGrant(d.action);
        o[QStringLiteral("requires_approval")] = (tier == ActionTier::Sensitive);
        o[QStringLiteral("needs_target")] = d.needsTarget;
        o[QStringLiteral("version")] = d.version;
        o[QStringLiteral("source")] = d.source;

        if (!d.examples.isEmpty())
            o[QStringLiteral("examples")] = QJsonArray::fromStringList(d.examples);

        if (!d.params.isEmpty()) {
            QJsonArray params;
            for (const ToolParam& p : d.params) {
                QJsonObject po;
                po[QStringLiteral("name")] = p.name;
                po[QStringLiteral("flag")] = p.flag;
                po[QStringLiteral("description")] = p.description;
                po[QStringLiteral("default")] = p.defaultValue;
                po[QStringLiteral("required")] = p.required;
                params.append(po);
            }
            o[QStringLiteral("params")] = params;
        }

        if (!d.notes.isEmpty())
            o[QStringLiteral("notes")] = QJsonArray::fromStringList(d.notes);

        arr.append(o);
    }
    root[QStringLiteral("tools")] = arr;

    return QJsonDocument(root).toJson(QJsonDocument::Indented);
}

QString ToolRegistry::writeManifestTemplate(const QString& id, QString* err) const
{
    const ToolDescriptor* d = find(id);
    if (!d) {
        if (err) *err = QStringLiteral("未找到工具: %1").arg(id);
        return QString();
    }

    const QString dir = QFileInfo(d->path).absolutePath();
    const QString path = QDir(dir).filePath(QStringLiteral("tool.json"));

    if (QFile::exists(path)) {
        if (err) *err = QStringLiteral("清单已存在: %1").arg(path);
        return QString();
    }

    QJsonObject o;
    o[QStringLiteral("id")] = d->id;
    o[QStringLiteral("display_name")] = d->displayName;
    o[QStringLiteral("description")] = QStringLiteral("在这里写清楚这个工具做什么");
    o[QStringLiteral("category")] = QStringLiteral("自定义");
    // 默认给一个不会造成影响的最小类别，用户必须自己改成真实用途
    o[QStringLiteral("action_class")] = QStringLiteral("audit_static");
    o[QStringLiteral("needs_target")] = false;
    o[QStringLiteral("version_args")] = QJsonArray{ QStringLiteral("--version") };
    o[QStringLiteral("examples")] = QJsonArray{ QStringLiteral("<exe> --help") };

    QJsonArray params;
    QJsonObject p1;
    p1[QStringLiteral("name")] = QStringLiteral("path");
    p1[QStringLiteral("flag")] = QString();
    p1[QStringLiteral("description")] = QStringLiteral("目标路径");
    p1[QStringLiteral("default")] = QStringLiteral(".");
    p1[QStringLiteral("required")] = true;
    params.append(p1);
    o[QStringLiteral("params")] = params;

    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (err) *err = QStringLiteral("无法写入 %1: %2").arg(path, f.errorString());
        return QString();
    }
    f.write(QJsonDocument(o).toJson(QJsonDocument::Indented));
    f.close();

    return path;
}

} // namespace pts
