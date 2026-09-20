#include "ui/ConsolePanel.h"

#include "core/AppPaths.h"
#include "tools/ProcessRunner.h"
#include "tools/ToolRegistry.h"

#include <QApplication>
#include <QCheckBox>
#include <QDir>
#include <QFont>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QVBoxLayout>

namespace pts {

ConsolePanel::ConsolePanel(Kernel* kernel, ToolRegistry* registry, ProcessRunner* runner,
                           QWidget* parent)
    : QWidget(parent)
    , m_kernel(kernel)
    , m_registry(registry)
    , m_runner(runner)
    , m_parser(registry)
{
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(8, 8, 8, 8);

    auto* banner = new QLabel(this);
    banner->setWordWrap(true);
    banner->setText(QStringLiteral(
        "受管模式：命令会先解析出工具与目标，经授权内核裁决后才执行；"
        "目标必须在签名 scope 内，敏感动作需要当次人工确认。输入 help 查看用法。"));
    banner->setStyleSheet(QStringLiteral(
        "background:#2a2f36; color:#c8b070; padding:6px; border:1px solid #3a4048;"));
    layout->addWidget(banner);
    m_modeBanner = banner;

    // ---- 模式切换
    auto* modeRow = new QHBoxLayout();
    m_rawMode = new QCheckBox(QStringLiteral("原始终端（不受范围约束）"), this);
    m_rawMode->setToolTip(QStringLiteral(
        "勾上之后，输入的内容会当成 cmd 命令行直接执行：不解析工具与目标、\n"
        "不校验授权范围、不需要令牌。\n\n"
        "这是你自己的终端，不是系统的一部分 —— 在这敲的命令不受 scope 保护，\n"
        "也无法归属到某个委托。每条命令会以 raw_shell 记进审计链。"));
    modeRow->addWidget(m_rawMode);
    modeRow->addStretch();
    layout->addLayout(modeRow);

    m_output = new QPlainTextEdit(this);
    m_output->setReadOnly(true);
    QFont mono(QStringLiteral("Consolas"));
    mono.setStyleHint(QFont::Monospace);
    mono.setPointSize(9);
    m_output->setFont(mono);
    m_output->setMaximumBlockCount(20000);
    m_output->setLineWrapMode(QPlainTextEdit::NoWrap);
    layout->addWidget(m_output, 1);

    auto* inputRow = new QHBoxLayout();

    auto* prompt = new QLabel(QStringLiteral("&gt;"), this);
    prompt->setStyleSheet(QStringLiteral("font-weight:600; padding:0 4px;"));
    inputRow->addWidget(prompt);

    m_input = new QLineEdit(this);
    m_input->setFont(mono);
    m_input->setPlaceholderText(QStringLiteral("例如：nmap -sV 10.20.30.15    （help 查看内建命令）"));
    m_input->installEventFilter(this);
    inputRow->addWidget(m_input, 1);

    m_runButton = new QPushButton(QStringLiteral("运行"), this);
    inputRow->addWidget(m_runButton);

    m_stopButton = new QPushButton(QStringLiteral("停止"), this);
    m_stopButton->setEnabled(false);
    inputRow->addWidget(m_stopButton);

    layout->addLayout(inputRow);

    connect(m_runButton, &QPushButton::clicked, this, &ConsolePanel::execute);
    connect(m_stopButton, &QPushButton::clicked, this, &ConsolePanel::stop);

    // ---- 执行反馈 ----
    connect(m_runner, &ProcessRunner::output, this, [this](const QString& text, bool err) {
        append(text, err);
    });
    connect(m_runner, &ProcessRunner::blocked, this, [this](const QString& rule, const QString& reason) {
        append(QStringLiteral("[内核] 执行前校验未通过：%1\n        规则：%2\n").arg(reason, rule), true);
    });
    connect(m_runner, &ProcessRunner::done, this, [this](int, const QString&) {
        m_runButton->setEnabled(true);
        m_stopButton->setEnabled(false);
        m_input->setFocus();
    });
    connect(m_runner, &ProcessRunner::starting, this, [this](const QString&) {
        m_runButton->setEnabled(false);
        m_stopButton->setEnabled(true);
    });

    append(QStringLiteral("PTS Console 命令控制台已就绪。输入 help 查看用法。\n"));

    // ---- 原始终端进程
    m_rawProcess = new QProcess(this);
    m_rawProcess->setWorkingDirectory(AppPaths::appDir());

    connect(m_rawProcess, &QProcess::readyReadStandardOutput, this, [this] {
        append(QString::fromLocal8Bit(m_rawProcess->readAllStandardOutput()));
    });
    connect(m_rawProcess, &QProcess::readyReadStandardError, this, [this] {
        append(QString::fromLocal8Bit(m_rawProcess->readAllStandardError()), true);
    });
    connect(m_rawProcess, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
            this, [this](int code, QProcess::ExitStatus) {
        append(QStringLiteral("[终端] 退出码 %1\n").arg(code));
        m_runButton->setEnabled(true);
        m_stopButton->setEnabled(false);
        m_input->setFocus();
    });

    connect(m_rawMode, &QCheckBox::toggled, this, [this](bool on) {
        if (on) {
            m_modeBanner->setText(QStringLiteral(
                "原始终端：命令直接交给 cmd 执行。**不解析工具与目标、不校验授权范围、"
                "不需要内核令牌。** 这一页不属于受管系统的一部分 —— scope 保护不到这里，"
                "出了事也无法归属到某个委托。每条命令以 raw_shell 记进审计链。"));
            m_modeBanner->setStyleSheet(QStringLiteral(
                "background:#3a2420; color:#e09070; padding:6px; border:1px solid #6a3a30;"));
            m_input->setPlaceholderText(QStringLiteral("cmd 命令行，例如：dir /b tools"));
            append(QStringLiteral("\n[终端] 已切到原始终端。此后的命令不受范围约束，\n"
                                  "       全部以 raw_shell 记入审计链。\n"));
        } else {
            m_modeBanner->setText(QStringLiteral(
                "受管模式：命令会先解析出工具与目标，经授权内核裁决后才执行；"
                "目标必须在签名 scope 内，敏感动作需要当次人工确认。输入 help 查看用法。"));
            m_modeBanner->setStyleSheet(QStringLiteral(
                "background:#2a2f36; color:#c8b070; padding:6px; border:1px solid #3a4048;"));
            m_input->setPlaceholderText(
                QStringLiteral("例如：nmap -sV 10.20.30.15    （help 查看内建命令）"));
            append(QStringLiteral("\n[终端] 已切回受管模式。\n"));
        }
        m_input->setFocus();
    });
}

// ------------------------------------------------------------------ 输入历史

bool ConsolePanel::eventFilter(QObject* watched, QEvent* event)
{
    if (watched == m_input && event->type() == QEvent::KeyPress) {
        auto* ke = static_cast<QKeyEvent*>(event);
        if (ke->key() == Qt::Key_Up) {
            if (!m_history.isEmpty() && m_historyPos > 0) {
                --m_historyPos;
                m_input->setText(m_history.at(m_historyPos));
            }
            return true;
        }
        if (ke->key() == Qt::Key_Down) {
            if (m_historyPos < m_history.size() - 1) {
                ++m_historyPos;
                m_input->setText(m_history.at(m_historyPos));
            } else {
                m_historyPos = m_history.size();
                m_input->clear();
            }
            return true;
        }
    }
    return QWidget::eventFilter(watched, event);
}

void ConsolePanel::setCommandText(const QString& text)
{
    m_input->setText(text);
    m_input->setFocus();
    // 光标放到最后一个可编辑位置，方便直接改目标
    m_input->setCursorPosition(m_input->text().size());
}

// ------------------------------------------------------------------ 执行

void ConsolePanel::append(const QString& text, bool isStderr)
{
    if (isStderr) {
        m_output->appendHtml(QStringLiteral("<span style='color:#d08070;'>%1</span>")
                                 .arg(text.toHtmlEscaped().replace(QLatin1Char('\n'),
                                                                   QStringLiteral("<br>"))));
    } else {
        m_output->appendPlainText(text);
    }
}

void ConsolePanel::stop()
{
    // 两条路径各有各的进程句柄，都要停。少停一个的话，按了"停止"还有东西
    // 在跑，而界面上完全看不出来 —— 那是最糟的一种状态。
    if (m_rawProcess && m_rawProcess->state() != QProcess::NotRunning) {
        append(QStringLiteral("[终端] 正在结束当前命令…\n"), true);
        m_rawProcess->kill();
    }
    m_runner->kill();
}

void ConsolePanel::printHelp()
{
    append(QStringLiteral(
        "\n可用内建命令：\n"
        "  help / ?      显示本帮助\n"
        "  clear         清空输出\n"
        "  tools         列出已登记工具（含动作类别与权限要求）\n"
        "  catalog       输出给 AI 代理消费的工具目录 JSON\n"
        "  audit         显示最近 20 条审计记录\n"
        "  scope         显示当前授权范围\n"
        "\n"
        "执行外部工具：直接输入工具名加参数，例如\n"
        "  nmap -sV 10.20.30.15\n"
        "  semgrep --config auto .\n"
        "  hashcat -m 0 hashes.txt wordlist.txt\n"
        "\n"
        "约束：\n"
        "  · 工具必须已登记在 tools/ 目录，且有明确的动作类别\n"
        "  · 需要目标的工具，参数里必须能识别出目标，且目标在授权范围内\n"
        "  · 不支持目标清单文件（-iL 之类），因为文件内容无法逐个校验\n"
        "  · 敏感动作（凭据使用、写操作等）每次都要当次人工确认\n"
        "\n"));

    const QString dir = QDir::toNativeSeparators(m_registry->toolsDir());
    append(QStringLiteral("工具目录：%1（已登记 %2 个）\n\n")
               .arg(dir).arg(m_registry->count()));
}

void ConsolePanel::execute()
{
    const QString line = m_input->text().trimmed();
    if (line.isEmpty())
        return;

    // 原始终端分流放在**最前面**，先于任何受管模式的判断。
    // 顺序不能反过来：让受管逻辑先跑一遍再去分支，等于给"两条路径其实
    // 共用同一套判断"留了口子，而那正是出事的方式。
    if (m_rawMode->isChecked()) {
        runRaw(line);
        return;
    }

    if (m_runner->isRunning()) {
        append(QStringLiteral("[控制台] 已有进程在运行，请先停止或等待结束\n"), true);
        return;
    }

    append(QStringLiteral("\n> %1\n").arg(line));

    m_history.append(line);
    m_historyPos = m_history.size();
    m_input->clear();

    // ---- 内建命令 ----
    if (line == QLatin1String("help") || line == QLatin1String("?")) {
        printHelp();
        return;
    }
    if (line == QLatin1String("clear")) {
        m_output->clear();
        return;
    }
    if (line == QLatin1String("tools")) {
        for (const ToolDescriptor& d : m_registry->all()) {
            append(QStringLiteral("  %1\t%2\t%3\n")
                       .arg(d.displayName, -18)
                       .arg(d.declared() ? actionToString(d.action) : QStringLiteral("未声明"), -20)
                       .arg(d.declared()
                                ? (actionTier(d.action) == ActionTier::Sensitive
                                       ? QStringLiteral("需批准")
                                       : (actionNeedsScopeGrant(d.action) ? QStringLiteral("需授权")
                                                                          : QStringLiteral("本地只读")))
                                : QStringLiteral("不可执行")));
        }
        return;
    }
    if (line == QLatin1String("catalog")) {
        append(QString::fromUtf8(m_registry->describeForAgent()));
        return;
    }
    if (line == QLatin1String("audit")) {
        const QVector<AuditRecord> recs = m_kernel->audit()->tail(20);
        for (const AuditRecord& r : recs) {
            append(QStringLiteral("  #%1 %2 %3 %4 %5\n")
                       .arg(r.seq)
                       .arg(r.ts.toString(QStringLiteral("HH:mm:ss")))
                       .arg(r.decision, -14)
                       .arg(r.action, -20)
                       .arg(r.target));
        }
        return;
    }
    if (line == QLatin1String("scope")) {
        if (m_kernel->hasValidScope())
            append(QStringLiteral("  %1\n").arg(m_kernel->scope().describe()));
        else
            append(QStringLiteral("  当前无有效 scope：%1\n").arg(m_kernel->readOnlyReason()), true);
        return;
    }

    // ---- 解析 ----
    const ParsedCommand pc = m_parser.parse(line);
    if (!pc.ok) {
        append(QStringLiteral("[解析] %1\n").arg(pc.error), true);
        return;
    }

    ActionRequest req;
    req.action = pc.action;
    req.tool = pc.toolId;
    req.args = pc.args;
    req.targets = pc.targets;
    if (pc.targets.size() == 1)
        req.target = pc.targets.first();

    // ---- 内核裁决 ----
    Decision d = m_kernel->request(req);

    if (d.kind == Decision::Deny) {
        append(QStringLiteral("[内核] 拒绝：%1\n        规则：%2\n").arg(d.reason, d.rule), true);
        return;
    }

    if (d.kind == Decision::NeedsApproval) {
        QString approvedBy;
        if (!confirmSensitive(d.pendingId, req, line, &approvedBy)) {
            append(QStringLiteral("[内核] 操作员拒绝了该动作\n"), true);
            return;
        }
        // 批准时刻会重新走一遍全部校验（scope 可能已变）
        d = m_kernel->approve(d.pendingId, approvedBy);
        if (d.kind != Decision::Allow) {
            append(QStringLiteral("[内核] 批准后校验未通过：%1\n").arg(d.reason), true);
            return;
        }
        append(QStringLiteral("[内核] 已批准，签发令牌 %1\n").arg(d.token.id.left(8)));
    }

    runWithToken(d.token, pc);
}

void ConsolePanel::runWithToken(const AuthorizationToken& token, const ParsedCommand& pc)
{
    append(QStringLiteral("[内核] 已放行\n"));

    m_runButton->setEnabled(false);
    m_stopButton->setEnabled(true);

    m_runner->start(token, pc.toolPath, pc.args, pc.targets);
}

void ConsolePanel::runRaw(const QString& line)
{
    if (m_rawProcess->state() != QProcess::NotRunning) {
        append(QStringLiteral("[终端] 上一条命令还在运行，先停止或等它结束\n"), true);
        return;
    }

    // 先记审计再启动。这条路径没有令牌、没有范围校验，事后能留下的痕迹
    // 就只有这条记录 —— 放在启动前写，才能保证"先记录后执行"。
    m_kernel->auditExternal(line, QStringLiteral("原始终端，不受范围约束"));

    append(QStringLiteral("\n[终端] %1\n").arg(line));

    m_runButton->setEnabled(false);
    m_stopButton->setEnabled(true);
    m_input->clear();

    m_history.append(QStringLiteral("!%1").arg(line));
    m_historyPos = m_history.size();

    // 注意这里用的是 m_rawProcess，而不是 m_runner ——
    // ProcessRunner::start 要求内核签发的 AuthorizationToken，而这条路
    // 按定义就不该有令牌。两条路子必须分开，合并的那一刻就是它失效的
    // 那一刻（要么多出一个绕过点，要么原始终端变得名不副实）。
    m_rawProcess->start(QStringLiteral("cmd.exe"), { QStringLiteral("/c"), line });
}

bool ConsolePanel::confirmSensitive(const QString& pendingId, const ActionRequest& req,
                                    const QString& commandLine, QString* approvedBy)
{
    const QString actor = qEnvironmentVariable("USERNAME", QStringLiteral("operator"));

    QString targetText;
    if (req.targets.isEmpty())
        targetText = QStringLiteral("（无目标，本地动作）");
    else if (req.targets.size() <= 5)
        targetText = req.targets.join(QStringLiteral(", "));
    else
        targetText = QStringLiteral("%1 等 %2 个").arg(req.targets.first()).arg(req.targets.size());

    QMessageBox box(this);
    box.setIcon(QMessageBox::Warning);
    box.setWindowTitle(QStringLiteral("敏感动作二次确认"));
    box.setText(QStringLiteral("该动作需要你当次确认，确认不会被缓存或复用。"));

    box.setInformativeText(
        QStringLiteral("命令    : %1\n"
                       "工具    : %2\n"
                       "动作类别: %3\n"
                       "目标    : %4\n"
                       "参数    : %5\n\n"
                       "批准仅对本次执行有效。")
            .arg(commandLine,
                 req.tool,
                 actionToString(req.action),
                 targetText,
                 req.args.isEmpty() ? QStringLiteral("(无)")
                                    : req.args.join(QLatin1Char(' '))));

    box.setStandardButtons(QMessageBox::Yes | QMessageBox::No);
    box.setDefaultButton(QMessageBox::No);
    box.button(QMessageBox::Yes)->setText(QStringLiteral("批准本次"));
    box.button(QMessageBox::No)->setText(QStringLiteral("拒绝"));

    if (box.exec() != QMessageBox::Yes) {
        m_kernel->reject(pendingId, actor, QStringLiteral("操作员在控制台二次确认中拒绝"));
        return false;
    }

    if (approvedBy)
        *approvedBy = actor;
    return true;
}

} // namespace pts
