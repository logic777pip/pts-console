#pragma once

#include "core/Kernel.h"

#include <QHostAddress>
#include <QList>
#include <QObject>
#include <QProcess>
#include <QSharedPointer>
#include <QStringList>

class QProcess;
class QTimer;

namespace pts {

// 受授权内核管控的进程执行器。
//
// 这个类**不接受**"直接跑一条命令"的调用方式：start() 必须传入一个由
// Kernel 签发的 AuthorizationToken。起进程之前还会做一次执行前校验 ——
// 每个目标解析出的每一个地址都要在范围内，挡住 DNS 重绑定与重定向逃逸。
class ProcessRunner : public QObject
{
    Q_OBJECT

public:
    explicit ProcessRunner(Kernel* kernel, QObject* parent = nullptr);

    // 异步执行。targets 为空表示这是本地动作（静态审计之类），不需要解析地址。
    void start(const AuthorizationToken& token,
               const QString& toolPath,
               const QStringList& args,
               const QStringList& targets,
               int timeoutMs = 600000);

    void kill();
    bool isRunning() const;

    QString currentCommand() const { return m_command; }

signals:
    void starting(const QString& command);

    // 注意：参数名不能叫 stderr —— 那是 C 运行库的宏，
    // 展开后会把函数声明本身弄成语法错误。
    void output(const QString& text, bool isStderr);

    void blocked(const QString& rule, const QString& reason);
    void done(int exitCode, const QString& error);

private:
    void preflightThenLaunch();
    void resolveNext(const QSharedPointer<QStringList>& pending,
                     const QSharedPointer<QList<QHostAddress>>& acc);
    void launch();
    void onFinished(int exitCode, QProcess::ExitStatus status);
    QString buildCommand() const;

    Kernel* m_kernel = nullptr;
    QProcess* m_process = nullptr;
    QTimer* m_timer = nullptr;

    AuthorizationToken m_token;
    QString m_toolPath;
    QStringList m_args;
    QStringList m_targets;
    QString m_command;
    int m_timeoutMs = 600000;
    bool m_completed = false;
};

} // namespace pts
