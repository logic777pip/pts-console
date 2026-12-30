#pragma once

#include <QCommandLineParser>
#include <QCoreApplication>
#include <QStringConverter>
#include <QTextStream>

#ifdef Q_OS_WIN
#  include <windows.h>
#endif

// 控制台输出统一 UTF-8。
//
// 乱码的根因：Qt 6 的 QTextStream 在 Windows 上按系统 ANSI 代码页（本机 GBK）编码，
// 而程序又把控制台代码页切到了 UTF-8 —— 两边不一致，中文变成乱码；重定向到文件
// 时得到的是 GBK 字节，其他工具按 UTF-8 读也会乱。
//
// 这里统一三件事：
//   1) initUtf8(): 控制台输入/输出代码页都切到 UTF-8；
//   2) out()/err(): QTextStream 显式 setEncoding(Utf8)；
//   3) parseCommon(): --help / --version 不走 QCommandLineParser 内部按系统编码
//      直接写 stdout 的 showHelp/showVersion，而是打印到上面的 UTF-8 流。
namespace pts::console {

inline void initUtf8()
{
#ifdef Q_OS_WIN
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
#endif
}

inline QTextStream& out()
{
    static QTextStream s(stdout);
    static const bool once = [] {
        s.setEncoding(QStringConverter::Utf8);
        return true;
    }();
    Q_UNUSED(once);
    return s;
}

inline QTextStream& err()
{
    static QTextStream s(stderr);
    static const bool once = [] {
        s.setEncoding(QStringConverter::Utf8);
        return true;
    }();
    Q_UNUSED(once);
    return s;
}

inline int printHelp(QCommandLineParser& p, int exitCode)
{
    out() << p.helpText() << Qt::endl;
    out().flush();
    return exitCode;
}

inline int printVersion()
{
    out() << QCoreApplication::applicationName() << ' '
          << QCoreApplication::applicationVersion() << Qt::endl;
    out().flush();
    return 0;
}

// 解析命令行并把帮助/版本打印到 UTF-8 流。
// 返回 >= 0：调用方应直接把该值作为进程退出码返回；返回 -1：继续执行。
inline int parseCommon(QCommandLineParser& p)
{
    const bool parsed = p.parse(QCoreApplication::arguments());
    if (p.isSet(QStringLiteral("help")))
        return printHelp(p, 0);
    if (p.isSet(QStringLiteral("version")))
        return printVersion();
    if (!parsed) {
        err() << QStringLiteral("命令行参数解析失败（用 --help 查看用法）") << Qt::endl;
        err().flush();
        return 2;
    }
    return -1;
}

} // namespace pts::console
