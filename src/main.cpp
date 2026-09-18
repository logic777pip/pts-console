#include "core/AppPaths.h"
#include "ui/MainWindow.h"

#include <QApplication>
#include <QStyleFactory>

int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("PTS Console"));
    QApplication::setOrganizationName(QStringLiteral("PTS"));
    QApplication::setApplicationVersion(QStringLiteral("0.1.0"));

    // 便携应用：所有路径基于可执行文件所在目录
    pts::AppPaths::initialize();

    if (!pts::AppPaths::ensureRuntimeDirs()) {
        // 目录建不出来时继续启动，由内核在初始化时报更具体的错
    }

    if (QStyleFactory::keys().contains(QStringLiteral("Fusion")))
        app.setStyle(QStringLiteral("Fusion"));

    pts::MainWindow window;
    window.resize(1440, 900);
    window.show();

    return app.exec();
}
