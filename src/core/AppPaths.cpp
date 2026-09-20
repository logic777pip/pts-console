#include "core/AppPaths.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>

namespace pts {

namespace {
QString g_appDir;
bool g_overridden = false;
}

void AppPaths::initialize()
{
    if (g_overridden)
        return;
    g_appDir = QCoreApplication::applicationDirPath();
}

void AppPaths::setAppDirOverride(const QString& dir)
{
    g_appDir = dir;
    g_overridden = true;
}

QString AppPaths::appDir()
{
    if (g_appDir.isEmpty())
        initialize();
    return g_appDir;
}

namespace {
QString sub(const QString& name)
{
    return QDir(AppPaths::appDir()).filePath(name);
}
} // namespace

QString AppPaths::keysDir()    { return sub(QStringLiteral("keys")); }
QString AppPaths::auditDir()   { return sub(QStringLiteral("audit")); }
QString AppPaths::resultsDir() { return sub(QStringLiteral("results")); }
QString AppPaths::configDir()  { return sub(QStringLiteral("config")); }
QString AppPaths::toolsDir()   { return sub(QStringLiteral("tools")); }
QString AppPaths::workspaceDir(){ return sub(QStringLiteral("workspace")); }

QString AppPaths::resolveInWorkspace(const QString& relativePath)
{
    QString rel = relativePath.trimmed();
    if (rel.isEmpty())
        return QString();

    // 绝对路径与带盘符的路径一律拒绝 —— agent 只能描述相对 workspace/ 的位置。
    if (QFileInfo(rel).isAbsolute() || rel.contains(QLatin1Char(':')))
        return QString();

    // 统一分隔符，否则 `a\..\..\b` 这种写法会绕过下面的分段处理。
    rel.replace(QLatin1Char('\\'), QLatin1Char('/'));

    // 第一步：词法归一。把 . 与 .. 直接消掉，归一后仍然越出根的立即拒绝。
    //
    // 这一步**必须在创建任何目录之前**。反过来先 mkpath 再校验的话，
    // ../../evil 会真的在 workspace 外面把目录建出来，那时候再拦住已经
    // 晚了 —— 副作用已经发生了。
    QStringList parts;
    for (const QString& seg : rel.split(QLatin1Char('/'), Qt::SkipEmptyParts)) {
        if (seg == QLatin1String("."))
            continue;
        if (seg == QLatin1String("..")) {
            if (parts.isEmpty())
                return QString();          // 已经退到根之外
            parts.removeLast();
            continue;
        }
        parts.append(seg);
    }
    if (parts.isEmpty())
        return QString();

    const QString root = workspaceDir();
    if (!QDir().mkpath(root))
        return QString();

    const QString normalized = parts.join(QLatin1Char('/'));
    const QFileInfo info(QDir(root).absoluteFilePath(normalized));

    // 父目录不存在就建。到这里已经确认过归一后的路径在根之内，建它是安全的。
    if (!QDir().mkpath(info.absolutePath()))
        return QString();

    // 第二步：规范化校验，用来挡符号链接。
    // 词法归一管不了"workspace 里有个指向 C:\Windows 的软链"这种情况。
    const QString rootCanon = QFileInfo(root).canonicalFilePath();
    const QString parentCanon = QFileInfo(info.absolutePath()).canonicalFilePath();
    if (rootCanon.isEmpty() || parentCanon.isEmpty())
        return QString();

    // 前缀比对必须带上分隔符。否则 /x/workspace-evil 会被判成在 /x/workspace 内。
    if (parentCanon != rootCanon
        && !parentCanon.startsWith(rootCanon + QLatin1Char('/')))
        return QString();

    const QString name = info.fileName();
    if (name.isEmpty() || name == QLatin1String(".") || name == QLatin1String(".."))
        return QString();

    return QDir(parentCanon).absoluteFilePath(name);
}

bool AppPaths::ensureRuntimeDirs()
{
    const QStringList dirs = {
        keysDir(), auditDir(), resultsDir(), configDir(), toolsDir(), workspaceDir()
    };
    for (const QString& d : dirs) {
        if (!QDir().mkpath(d))
            return false;
    }
    return true;
}

} // namespace pts
