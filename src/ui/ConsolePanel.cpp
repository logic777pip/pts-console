#include "ui/ConsolePanel.h"

#include "tools/ProcessRunner.h"
#include "tools/ToolRegistry.h"

#include <QApplication>
#include <QDir>
#include <QFont>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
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
        "本控制台不是通用 shell。命令会先解析出工具与目标，经授权内核裁决后才执行；"
        "目标必须在签名 scope 内，敏感动作需要当次人工确认。输入 help 查看用法。"));
    banner->setStyleSheet(QStringLiteral(
        "background:#2a2f36; color:#c8b070; padding:6px; border:1px solid #3a4048;"));
    layout->addWidget(banner);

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
