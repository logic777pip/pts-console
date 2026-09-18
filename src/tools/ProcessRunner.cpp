#include "tools/ProcessRunner.h"

#include "core/TargetMatcher.h"

#include <QFileInfo>
#include <QHostInfo>
#include <QProcess>
#include <QTimer>

namespace pts {

ProcessRunner::ProcessRunner(Kernel* kernel, QObject* parent)
    : QObject(parent)
    , m_kernel(kernel)
    , m_process(new QProcess(this))
    , m_timer(new QTimer(this))
{
    m_timer->setSingleShot(true);

    connect(m_timer, &QTimer::timeout, this, [this] {
        if (isRunning()) {
            emit output(QStringLiteral("[超时] 已到达执行时限，强制终止\n"), false);
            m_process->kill();
        }
    });

    connect(m_process, &QProcess::readyReadStandardOutput, this, [this] {
        const QByteArray data = m_process->readAllStandardOutput();
        if (!data.isEmpty())
            emit output(QString::fromUtf8(data), false);
    });

    connect(m_process, &QProcess::readyReadStandardError, this, [this] {
        const QByteArray data = m_process->readAllStandardError();
        if (!data.isEmpty())
            emit output(QString::fromUtf8(data), true);
    });

    connect(m_process, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
            this, &ProcessRunner::onFinished);

    connect(m_process, &QProcess::errorOccurred, this, [this](QProcess::ProcessError e) {
        if (m_completed)
            return;
        if (e == QProcess::FailedToStart) {
            m_completed = true;
            m_timer->stop();
            if (m_kernel)
                m_kernel->complete(m_token.id, false, QStringLiteral("进程启动失败"));
            emit output(QStringLiteral("[错误] 进程无法启动：%1\n").arg(m_process->errorString()), true);
            emit done(-1, m_process->errorString());
        }
    });
}

bool ProcessRunner::isRunning() const
{
    return m_process->state() != QProcess::NotRunning;
}

QString ProcessRunner::buildCommand() const
{
    QStringList parts;
    parts << QLatin1Char('"') + m_toolPath + QLatin1Char('"');
    for (const QString& a : m_args) {
        if (a.contains(QLatin1Char(' ')))
            parts << QLatin1Char('"') + a + QLatin1Char('"');
        else
            parts << a;
    }
    return parts.join(QLatin1Char(' '));
}

void ProcessRunner::start(const AuthorizationToken& token,
                          const QString& toolPath,
                          const QStringList& args,
                          const QStringList& targets,
                          int timeoutMs)
{
    if (isRunning()) {
        emit blocked(QStringLiteral("busy"), QStringLiteral("已有进程在运行，请先停止"));
        return;
    }

    m_token = token;
    m_toolPath = toolPath;
    m_args = args;
    m_targets = targets;
    m_timeoutMs = timeoutMs > 0 ? timeoutMs : 600000;
    m_completed = false;
    m_command = buildCommand();

    preflightThenLaunch();
}

void ProcessRunner::preflightThenLaunch()
{
    // 本地动作（静态审计、配置审计等）没有目标，无需解析
    if (!actionNeedsScopeGrant(m_token.action) || m_targets.isEmpty()) {
        launch();
        return;
    }

    QStringList toResolve;
    auto acc = QSharedPointer<QList<QHostAddress>>::create();

    for (const QString& t : m_targets) {
        const ParsedTarget pt = parseTarget(t);
        if (pt.kind == TargetKind::Domain) {
            toResolve.append(t);
        } else if (pt.kind == TargetKind::IpAddress) {
            acc->append(pt.address);
        }
        // CIDR 目标：字符串级校验已保证它被某个允许段完整包含，
        // 且不与任何排除段重叠，无需再逐个解析。
    }

    if (toResolve.isEmpty()) {
        if (!acc->isEmpty()) {
            const Decision d = m_kernel->validateExecution(m_token, *acc);
            if (d.kind != Decision::Allow) {
                emit blocked(d.rule, d.reason);
                emit done(-1, d.reason);
                return;
            }
        }
        launch();
        return;
    }

    emit output(QStringLiteral("[内核] 执行前校验：需要解析 %1 个域名目标\n").arg(toResolve.size()), false);
    resolveNext(QSharedPointer<QStringList>::create(toResolve), acc);
}

void ProcessRunner::resolveNext(const QSharedPointer<QStringList>& pending,
                                const QSharedPointer<QList<QHostAddress>>& acc)
{
    if (pending->isEmpty()) {
        const Decision d = m_kernel->validateExecution(m_token, *acc);
        if (d.kind != Decision::Allow) {
            emit blocked(d.rule, d.reason);
            emit done(-1, d.reason);
            return;
        }
        launch();
        return;
    }

    const QString host = pending->takeFirst();

    QHostInfo::lookupHost(host, this, [this, pending, acc, host](const QHostInfo& info) {
        if (info.error() != QHostInfo::NoError || info.addresses().isEmpty()) {
            // 解析不出地址就拒绝执行。不能因为"解析失败"而放行 ——
            // 那正好是重绑定攻击想要的路径。
            const QString reason = QStringLiteral("目标 %1 无法解析（%2），已拒绝执行")
                                       .arg(host, info.errorString());
            if (m_kernel)
                m_kernel->complete(m_token.id, false, reason);
            emit blocked(QStringLiteral("resolve-failed"), reason);
            emit done(-1, reason);
            return;
        }

        for (const QHostAddress& a : info.addresses())
            acc->append(a);
        resolveNext(pending, acc);
    });
}

void ProcessRunner::launch()
{
    emit starting(m_command);
    emit output(QStringLiteral("[执行] %1\n").arg(m_command), false);

    m_timer->start(m_timeoutMs);

    m_process->setWorkingDirectory(QFileInfo(m_toolPath).absolutePath());
    m_process->start(m_toolPath, m_args);
}

void ProcessRunner::onFinished(int exitCode, QProcess::ExitStatus status)
{
    if (m_completed)
        return;
    m_completed = true;
    m_timer->stop();

    // 收尾：把缓冲区里剩下的输出读完
    const QByteArray restOut = m_process->readAllStandardOutput();
    if (!restOut.isEmpty())
        emit output(QString::fromUtf8(restOut), false);
    const QByteArray restErr = m_process->readAllStandardError();
    if (!restErr.isEmpty())
        emit output(QString::fromUtf8(restErr), true);

    const bool crashed = (status == QProcess::CrashExit);
    const QString note = crashed
        ? QStringLiteral("进程异常终止（可能被强制杀掉）")
        : QStringLiteral("退出码 %1").arg(exitCode);

    if (m_kernel)
        m_kernel->complete(m_token.id, !crashed && exitCode == 0, note);

    emit output(QStringLiteral("[结束] %1\n").arg(note), false);
    emit done(exitCode, crashed ? QStringLiteral("进程异常终止") : QString());
}

void ProcessRunner::kill()
{
    if (!isRunning())
        return;

    emit output(QStringLiteral("[停止] 操作员终止了进程\n"), false);
    m_process->kill();
}

} // namespace pts
