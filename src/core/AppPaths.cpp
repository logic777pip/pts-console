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

bool AppPaths::ensureRuntimeDirs()
{
    const QStringList dirs = {
        keysDir(), auditDir(), resultsDir(), configDir(), toolsDir()
    };
    for (const QString& d : dirs) {
        if (!QDir().mkpath(d))
            return false;
    }
    return true;
}

} // namespace pts
