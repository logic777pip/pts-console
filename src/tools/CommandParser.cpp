#include "tools/CommandParser.h"

#include "core/TargetMatcher.h"

#include <QFileInfo>

namespace pts {

namespace {

// 这些选项的值是"目标清单文件"，内容我们看不到、无法逐个校验，
// 所以一律拒绝，要求改用显式目标。
const char* kTargetListFlags[] = {
    "-iL", "--input-file", "--target-file", "--targets-file", "--list-file",
};

// --flag=value 形式里，只有名字像"目标"的才把值当目标
bool flagImpliesTarget(const QString& flag)
{
    const QString f = flag.toLower();
    return f.contains(QLatin1String("target"))
        || f.contains(QLatin1String("host"))
        || f.contains(QLatin1String("url"))
        || f.contains(QLatin1String("domain"))
        || f.contains(QLatin1String("addr"));
}

} // namespace

CommandParser::CommandParser(const ToolRegistry* registry)
    : m_registry(registry)
{
}

QStringList CommandParser::targetListFlags()
{
    QStringList out;
    for (const char* f : kTargetListFlags)
        out.append(QString::fromLatin1(f));
    return out;
}

QStringList CommandParser::tokenize(const QString& line)
{
    QStringList out;
    QString cur;
    bool inSingle = false;
    bool inDouble = false;

    for (int i = 0; i < line.size(); ++i) {
        const QChar c = line.at(i);

        if (inSingle) {
            if (c == QLatin1Char('\''))
                inSingle = false;
            else
                cur.append(c);
        } else if (inDouble) {
            if (c == QLatin1Char('"'))
                inDouble = false;
            else
                cur.append(c);
        } else if (c == QLatin1Char('\'')) {
            inSingle = true;
        } else if (c == QLatin1Char('"')) {
            inDouble = true;
        } else if (c.isSpace()) {
            if (!cur.isEmpty()) {
                out.append(cur);
                cur.clear();
            }
        } else {
            cur.append(c);
        }
    }

    if (!cur.isEmpty())
        out.append(cur);
    return out;
}

QStringList CommandParser::extractTargets(const QStringList& args, QStringList* skippedHostLike)
{
    QStringList out;

    auto consider = [&out](const QString& raw, bool allowHostname) {
        // 支持逗号分隔的多个目标
        for (const QString& piece : raw.split(QLatin1Char(','), Qt::SkipEmptyParts)) {
            const QString t = piece.trimmed();
            if (t.isEmpty())
                continue;

            const ParsedTarget pt = parseTarget(t);
            if (pt.kind == TargetKind::Invalid)
                continue;

            // 只有主机名形态存在"到底是目标还是文件名"的歧义。
            // IP / CIDR / URL 不会，因此不做跳过。
            const bool ambiguous = (pt.kind == TargetKind::Domain);
            if (ambiguous && !allowHostname)
                continue;

            if (!out.contains(t))
                out.append(t);
        }
    };

    bool afterSeparator = false;

    for (int i = 0; i < args.size(); ++i) {
        const QString tok = args.at(i);

        if (!afterSeparator && tok == QLatin1String("--")) {
            afterSeparator = true;
            continue;
        }

        if (!afterSeparator && tok.startsWith(QLatin1Char('-'))) {
            // --flag=value：值部分仍然要看一眼，因为 `--target=8.8.8.8` 是常见写法。
            // 注意：无论有没有等号，都**不跳过**下一个 token。
            const int eq = tok.indexOf(QLatin1Char('='));
            if (eq > 0)
                consider(tok.mid(eq + 1), /*allowHostname=*/flagImpliesTarget(tok.left(eq)));
            continue;
        }

        // dig 的 `@8.8.8.8` 是解析器地址，不是扫描目标
        if (!afterSeparator && tok.startsWith(QLatin1Char('@')))
            continue;

        // 紧跟在选项后面的 token 可能是它的参数（输出文件名之类）。
        // 仅对主机名形态保守跳过，并在报错时点名。
        const bool precededByOption =
            !afterSeparator && i > 0 && args.at(i - 1).startsWith(QLatin1Char('-'));

        if (precededByOption && skippedHostLike) {
            const ParsedTarget pt = parseTarget(tok);
            if (pt.kind == TargetKind::Domain && !skippedHostLike->contains(tok))
                skippedHostLike->append(tok);
        }

        consider(tok, afterSeparator || !precededByOption);
    }

    return out;
}

ParsedCommand CommandParser::parse(const QString& commandLine) const
{
    ParsedCommand pc;

    const QStringList tokens = tokenize(commandLine.trimmed());
    if (tokens.isEmpty()) {
        pc.error = QStringLiteral("空命令");
        return pc;
    }

    if (!m_registry) {
        pc.error = QStringLiteral("工具登记表未初始化");
        return pc;
    }

    // 头部必须是已登记的工具（可以是 id，也可以是可执行文件路径）
    const QString head = tokens.first();
    const QString id = QFileInfo(head).completeBaseName().toLower();

    const ToolDescriptor* d = m_registry->find(id);
    if (!d) {
        pc.error = QStringLiteral("未登记的工具 \"%1\"。可用工具见「工具」页签。").arg(head);
        return pc;
    }

    if (d->path.isEmpty()) {
        pc.error = QStringLiteral("工具 %1 有声明但找不到可执行文件").arg(id);
        return pc;
    }

    if (!d->declared()) {
        pc.error = QStringLiteral(
            "工具 %1 未声明动作类别，无法执行。\n"
            "在该工具目录下添加 tool.json 说明它的 action_class 后再试。").arg(id);
        return pc;
    }

    pc.toolId = d->id;
    pc.toolPath = d->path;
    pc.action = d->action;
    pc.needsTarget = d->needsTarget;
    pc.args = tokens.mid(1);

    // 外部目标清单文件：内容无法校验，直接拒绝
    for (const QString& a : pc.args) {
        for (const QString& f : targetListFlags()) {
            if (a == f || a.startsWith(f + QLatin1Char('=')))
                pc.targetListFlags.append(f);
        }
    }
    if (!pc.targetListFlags.isEmpty()) {
        pc.error = QStringLiteral(
            "命令使用了目标清单文件选项（%1）。\n"
            "清单文件里的目标无法逐个校验是否在授权范围内，因此不接受。\n"
            "请改成显式列出目标。").arg(pc.targetListFlags.join(QStringLiteral(", ")));
        return pc;
    }

    // 只对"确实需要网络目标"的工具做目标提取。
    // 对本地动作（静态审计、哈希恢复等）而言，参数里的 token 是文件路径，
    // 而 `hashes.txt` 这种名字会被 parseTarget 当成域名，误判成越界目标。
    if (d->needsTarget)
        pc.targets = extractTargets(pc.args, &pc.skippedHostLike);

    if (d->needsTarget && pc.targets.isEmpty()) {
        QString msg = QStringLiteral("工具 %1 需要目标，但参数里没有识别到合法目标").arg(id);

        if (!pc.skippedHostLike.isEmpty()) {
            msg += QStringLiteral(
                "\n\n参数里的 %1 看起来像域名，但它紧跟在一个选项后面。\n"
                "为避免把输出文件名（如 report.txt、hashes.json）误判成目标，\n"
                "这种情况按保守口径跳过。如果它确实是目标，用 -- 把它和选项分开写：\n"
                "  %2 <选项...> -- %3")
                .arg(pc.skippedHostLike.join(QStringLiteral(", ")),
                     id, pc.skippedHostLike.first());
        }

        pc.error = msg;
        return pc;
    }

    pc.ok = true;
    return pc;
}

} // namespace pts
