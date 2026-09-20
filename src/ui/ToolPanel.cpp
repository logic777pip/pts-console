#include "ui/ToolPanel.h"

#include "agent/AgentTypes.h"
#include "agent/LlmClient.h"
#include "core/Kernel.h"
#include "tools/ProcessRunner.h"

#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFont>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QTextEdit>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QVBoxLayout>

namespace pts {

namespace {

QString tierLabel(ActionClass a)
{
    switch (actionTier(a)) {
    case ActionTier::ReadOnly:  return QStringLiteral("只读");
    case ActionTier::Active:    return QStringLiteral("需授权");
    case ActionTier::Sensitive: return QStringLiteral("需批准");
    case ActionTier::Forbidden: return QStringLiteral("禁止");
    }
    return QStringLiteral("?");
}

QColor tierColor(ActionClass a)
{
    switch (actionTier(a)) {
    case ActionTier::ReadOnly:  return QColor(90, 150, 110);
    case ActionTier::Active:    return QColor(190, 160, 60);
    case ActionTier::Sensitive: return QColor(200, 110, 60);
    case ActionTier::Forbidden: return QColor(190, 70, 70);
    }
    return QColor(120, 130, 140);
}

} // namespace

ToolPanel::ToolPanel(Kernel* kernel, ToolRegistry* registry, LlmClient* llm,
                     QWidget* parent)
    : QWidget(parent)
    , m_kernel(kernel)
    , m_registry(registry)
    , m_llm(llm)
    , m_probeRunner(new ProcessRunner(kernel, this))
{
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(8, 8, 8, 8);

    // ---- 顶部操作条 ----
    auto* bar = new QHBoxLayout();

    auto* pathLabel = new QLabel(this);
    pathLabel->setText(QStringLiteral("工具目录：%1")
                           .arg(QDir::toNativeSeparators(m_registry->toolsDir())));
    pathLabel->setStyleSheet(QStringLiteral("color:#7a8590;"));
    bar->addWidget(pathLabel, 1);

    auto* rescanButton = new QPushButton(QStringLiteral("重新扫描"), this);
    bar->addWidget(rescanButton);

    m_probeButton = new QPushButton(QStringLiteral("探测版本"), this);
    m_probeButton->setEnabled(false);
    bar->addWidget(m_probeButton);

    m_manifestButton = new QPushButton(QStringLiteral("生成 tool.json"), this);
    m_manifestButton->setEnabled(false);
    m_manifestButton->setToolTip(QStringLiteral("为选中的未声明工具生成清单模板"));
    bar->addWidget(m_manifestButton);

    m_classifyButton = new QPushButton(QStringLiteral("AI 归类…"), this);
    m_classifyButton->setEnabled(false);
    m_classifyButton->setToolTip(QStringLiteral(
        "读取该工具的 --help 输出，让模型提议一个动作类别，\n"
        "由你确认或修改后写入 tool.json。\n\n"
        "模型只提议，不自行写盘 —— 动作类别决定了工具能碰什么，\n"
        "而硬性禁止表检查的正是声明的类别。"));
    bar->addWidget(m_classifyButton);

    m_sendButton = new QPushButton(QStringLiteral("填入控制台"), this);
    m_sendButton->setEnabled(false);
    m_sendButton->setToolTip(QStringLiteral("把示例命令填入控制台，由内核裁决后执行"));
    bar->addWidget(m_sendButton);

    layout->addLayout(bar);

    // ---- 工具树 ----
    m_tree = new QTreeWidget(this);
    m_tree->setColumnCount(4);
    m_tree->setHeaderLabels({ QStringLiteral("工具"), QStringLiteral("动作类别"),
                              QStringLiteral("权限"), QStringLiteral("版本") });
    m_tree->header()->setStretchLastSection(false);
    m_tree->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    m_tree->setRootIsDecorated(true);
    m_tree->setAlternatingRowColors(true);
    layout->addWidget(m_tree, 3);

    // ---- 详情 ----
    m_details = new QTextEdit(this);
    m_details->setReadOnly(true);
    QFont mono(QStringLiteral("Consolas"));
    mono.setStyleHint(QFont::Monospace);
    mono.setPointSize(9);
    m_details->setFont(mono);
    layout->addWidget(m_details, 2);

    m_status = new QLabel(this);
    m_status->setWordWrap(true);
    layout->addWidget(m_status);

    connect(rescanButton, &QPushButton::clicked, this, &ToolPanel::onRescan);
    connect(m_probeButton, &QPushButton::clicked, this, &ToolPanel::onProbeVersion);
    connect(m_manifestButton, &QPushButton::clicked, this, &ToolPanel::onMakeManifest);
    connect(m_classifyButton, &QPushButton::clicked, this, &ToolPanel::onClassify);
    connect(m_sendButton, &QPushButton::clicked, this, &ToolPanel::onSendToConsole);
    connect(m_tree, &QTreeWidget::itemSelectionChanged, this, &ToolPanel::onSelectionChanged);
    connect(m_tree, &QTreeWidget::itemDoubleClicked,
            this, [this](QTreeWidgetItem*, int) { onSendToConsole(); });

    // 版本探测结果
    connect(m_probeRunner, &ProcessRunner::output, this,
            [this](const QString& text, bool) {
        // 归类流程要的是完整帮助输出，不是首行版本号。
        // 两条流程的输出处理差别很大，所以在这里就分开。
        if (!m_classifyId.isEmpty()) {
            m_classifyHelp += text;
            if (m_classifyHelp.size() > 20000)
                m_classifyHelp = m_classifyHelp.left(20000);
            return;
        }
        if (m_probingId.isEmpty())
            return;
        // 取第一行非空输出作为版本号
        for (const QString& line : text.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
            const QString v = line.trimmed();
            if (!v.isEmpty()) {
                m_registry->setVersion(m_probingId, v.left(120));
                break;
            }
        }
    });
    connect(m_probeRunner, &ProcessRunner::blocked, this,
            [this](const QString& rule, const QString& reason) {
        setStatus(QStringLiteral("探测被内核拒绝：%1（规则 %2）").arg(reason, rule), true);
        m_probingId.clear();
        m_classifyId.clear();
    });
    connect(m_probeRunner, &ProcessRunner::done, this,
            [this](int, const QString&) {
        if (!m_classifyId.isEmpty()) {
            // 不清 m_classifyId —— 后面的确认与写盘还要靠它查工具。
            const QString help = m_classifyHelp;
            m_classifyHelp.clear();
            requestClassification(help);
            return;
        }
        if (!m_probingId.isEmpty()) {
            const QString id = m_probingId;
            m_probingId.clear();
            const ToolDescriptor* d = m_registry->find(id);
            setStatus(d && !d->version.isEmpty()
                          ? QStringLiteral("%1 版本：%2").arg(d->displayName, d->version)
                          : QStringLiteral("%1 版本探测无输出").arg(id));
        }
        refresh();
        onSelectionChanged();
    });

    refresh();
}

void ToolPanel::setStatus(const QString& text, bool warn)
{
    m_status->setText(text);
    m_status->setStyleSheet(warn ? QStringLiteral("color:#c08030;")
                                 : QStringLiteral("color:#7a8590;"));
}

void ToolPanel::refresh()
{
    const QString keep = selectedTool() ? selectedTool()->id : QString();

    m_tree->clear();

    const QVector<ToolDescriptor> tools = m_registry->all();
    QHash<QString, QTreeWidgetItem*> catItems;

    int undeclared = 0;

    for (const ToolDescriptor& d : tools) {
        QTreeWidgetItem* cat = catItems.value(d.category);
        if (!cat) {
            cat = new QTreeWidgetItem(m_tree, { d.category });
            cat->setFirstColumnSpanned(true);
            QFont f = cat->font(0);
            f.setBold(true);
            cat->setFont(0, f);
            cat->setFlags(Qt::ItemIsEnabled);
            catItems.insert(d.category, cat);
        }

        auto* item = new QTreeWidgetItem(cat);
        item->setText(0, d.displayName);
        item->setText(1, d.declared() ? actionToString(d.action) : QStringLiteral("未声明"));
        item->setText(2, tierLabel(d.action));
        item->setText(3, d.version.isEmpty() ? QStringLiteral("—") : d.version);
        item->setForeground(2, tierColor(d.action));
        item->setData(0, Qt::UserRole, d.id);

        if (!d.declared())
            ++undeclared;

        if (d.path.isEmpty())
            item->setForeground(0, QColor(150, 150, 150));

        if (d.id == keep)
            m_tree->setCurrentItem(item);
    }

    m_tree->expandAll();

    setStatus(QStringLiteral("已登记 %1 个工具；其中 %2 个未声明动作类别（不可执行，需添加 tool.json）")
                  .arg(tools.size())
                  .arg(undeclared),
              undeclared > 0);
}

const ToolDescriptor* ToolPanel::selectedTool() const
{
    QTreeWidgetItem* item = m_tree->currentItem();
    if (!item)
        return nullptr;
    const QString id = item->data(0, Qt::UserRole).toString();
    if (id.isEmpty())
        return nullptr;
    return m_registry->find(id);
}

void ToolPanel::onSelectionChanged()
{
    const ToolDescriptor* d = selectedTool();

    m_probeButton->setEnabled(d && !d->path.isEmpty() && !d->versionArgs.isEmpty()
                              && !m_probeRunner->isRunning());
    m_manifestButton->setEnabled(d && !d->declared());
    m_classifyButton->setEnabled(d && !d->declared() && !d->path.isEmpty()
                                 && !m_probeRunner->isRunning());
    m_sendButton->setEnabled(d && d->declared() && !d->path.isEmpty());

    if (!d) {
        m_details->clear();
        return;
    }

    QString t;
    t += QStringLiteral("名称       : %1\n").arg(d->displayName);
    t += QStringLiteral("标识       : %1\n").arg(d->id);
    t += QStringLiteral("分类       : %1\n").arg(d->category);
    t += QStringLiteral("说明       : %1\n").arg(d->description);
    t += QStringLiteral("路径       : %1\n").arg(QDir::toNativeSeparators(d->path));
    t += QStringLiteral("类型       : %1\n").arg(toolKindToString(d->kind));
    t += QStringLiteral("来源       : %1\n").arg(d->source);
    t += QStringLiteral("版本       : %1\n").arg(d->version.isEmpty() ? QStringLiteral("未探测") : d->version);
    t += QLatin1Char('\n');

    if (d->declared()) {
        t += QStringLiteral("动作类别   : %1\n").arg(actionToString(d->action));
        t += QStringLiteral("权限要求   : %1\n").arg(tierLabel(d->action));
        t += QStringLiteral("需 scope   : %1\n")
                 .arg(actionNeedsScopeGrant(d->action) ? QStringLiteral("是") : QStringLiteral("否（本地动作）"));
        t += QStringLiteral("需目标参数 : %1\n").arg(d->needsTarget ? QStringLiteral("是") : QStringLiteral("否"));
        if (actionTier(d->action) == ActionTier::Sensitive) {
            t += QStringLiteral("\n注意：该动作每次调用都需要操作员当次确认，确认不可缓存、不可批量。\n");
        }
    } else {
        t += QStringLiteral("!! 未声明动作类别 —— 在内核里会被直接拒绝，不可执行。\n");
        t += QStringLiteral("   点「AI 归类…」读它的帮助输出让模型提议一个类别，或点\n"
                           "   「生成 tool.json」自己填。两个路径都需要你确认后才生效。\n");
    }

    if (!d->examples.isEmpty()) {
        t += QStringLiteral("\n示例：\n");
        for (const QString& e : d->examples)
            t += QStringLiteral("  %1\n").arg(e);
    }

    if (!d->params.isEmpty()) {
        t += QStringLiteral("\n参数：\n");
        for (const ToolParam& p : d->params) {
            t += QStringLiteral("  %1\t%2%3\n")
                     .arg(p.name, p.flag.isEmpty() ? QString() : p.flag + QLatin1Char(' '),
                          p.description);
        }
    }

    if (!d->notes.isEmpty()) {
        t += QStringLiteral("\n备注：\n");
        for (const QString& n : d->notes)
            t += QStringLiteral("  · %1\n").arg(n);
    }

    m_details->setPlainText(t);
}

void ToolPanel::onRescan()
{
    const int n = m_registry->discover(m_registry->toolsDir());
    setStatus(QStringLiteral("重新扫描完成，登记 %1 个工具").arg(n));

    if (!m_registry->warnings().isEmpty()) {
        setStatus(QStringLiteral("扫描告警：%1").arg(m_registry->warnings().join(QStringLiteral("；"))), true);
    }
    refresh();
}

void ToolPanel::onProbeVersion()
{
    const ToolDescriptor* d = selectedTool();
    if (!d || d->path.isEmpty() || d->versionArgs.isEmpty())
        return;
    if (m_probeRunner->isRunning()) {
        setStatus(QStringLiteral("已有探测在进行中"), true);
        return;
    }

    // 版本探测是本地只读动作，不接触任何目标，因此按 audit_static 申请。
    // 仍然要经内核放行并进审计 —— 起进程这件事本身就该留痕。
    ActionRequest req;
    req.target = QStringLiteral("<local>");
    req.action = ActionClass::AuditStatic;
    req.tool = d->id;
    req.args = d->versionArgs;

    const Decision dec = m_kernel->request(req);
    if (dec.kind != Decision::Allow) {
        setStatus(QStringLiteral("版本探测被拒绝：%1").arg(dec.reason), true);
        return;
    }

    m_probingId = d->id;
    setStatus(QStringLiteral("正在探测 %1 的版本…").arg(d->displayName));
    m_probeRunner->start(dec.token, d->path, d->versionArgs, /*targets=*/{}, 15000);
}

void ToolPanel::onMakeManifest()
{
    const ToolDescriptor* d = selectedTool();
    if (!d || d->declared())
        return;

    QString err;
    const QString path = m_registry->writeManifestTemplate(d->id, &err);
    if (path.isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("生成失败"), err);
        return;
    }

    QMessageBox::information(this, QStringLiteral("已生成清单模板"),
        QStringLiteral("已写入：\n%1\n\n"
                       "请把 action_class 改成这个工具真实的动作类别，"
                       "然后点「重新扫描」。\n\n"
                       "注意：模板里默认给的是 audit_static（本地只读），"
                       "只是为了不让它一上来就拿到主动权限。改成别的类别前请确认这个工具实际会做什么。")
            .arg(QDir::toNativeSeparators(path)));
}

QStringList ToolPanel::selectableClasses()
{
    // 刻意不包含硬性禁止类：把它们列出来只会让人以为"可以选"，
    // 而那几个类别在 actionTier() 里是写死的，选了也不会生效。
    return {
        QStringLiteral("osint_lookup"), QStringLiteral("passive_recon"),
        QStringLiteral("audit_static"), QStringLiteral("audit_dependency"),
        QStringLiteral("audit_config"), QStringLiteral("audit_cloud_posture"),
        QStringLiteral("active_scan"), QStringLiteral("service_fingerprint"),
        QStringLiteral("content_discovery"), QStringLiteral("auth_testing"),
        QStringLiteral("exploit_verification"), QStringLiteral("credential_use"),
        QStringLiteral("write_action"), QStringLiteral("cloud_mutation"),
    };
}

void ToolPanel::onClassify()
{
    const ToolDescriptor* d = selectedTool();
    if (!d || d->declared() || d->path.isEmpty())
        return;

    if (!m_llm || !m_llm->configured()) {
        QMessageBox::information(this, QStringLiteral("模型未配置"),
            QStringLiteral("AI 归类需要一个模型。请先在「设置 → 模型」里配置，"
                           "或改用「生成 tool.json」手工填写。"));
        return;
    }
    QString why;
    if (!m_llm->endpointAllowed(&why)) {
        QMessageBox::warning(this, QStringLiteral("端点未授权"), why);
        return;
    }

    if (m_probeRunner->isRunning()) {
        setStatus(QStringLiteral("已有探测在进行中"), true);
        return;
    }

    // 探测要执行一个我们还没说清能干什么的二进制，所以走 ToolProbe（敏感档）。
    // 即使只是 --help，这也是在执行未知程序 —— 这个权限决定不该被自动放行。
    ActionRequest req;
    req.action = ActionClass::ToolProbe;
    req.tool = d->id;
    req.target = d->id;
    req.targets = QStringList{ d->id };
    req.args = QStringList{ QStringLiteral("--help") };

    Decision dec = m_kernel->request(req);

    if (dec.kind == Decision::NeedsApproval) {
        const auto answer = QMessageBox::question(
            this, QStringLiteral("需确认"),
            QStringLiteral("归类需要先运行该工具读取帮助输出。\n\n"
                           "工具：%1\n路径：%2\n参数：--help\n\n"
                           "这是一个尚未归类的二进制。即使只传 --help，它仍会真实执行。\n"
                           "确认运行？")
                .arg(d->displayName, QDir::toNativeSeparators(d->path)),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if (answer != QMessageBox::Yes) {
            m_kernel->reject(dec.pendingId,
                             qEnvironmentVariable("USERNAME", QStringLiteral("operator")),
                             QStringLiteral("操作员拒绝工具归类探测"));
            return;
        }
        dec = m_kernel->approve(dec.pendingId,
                                qEnvironmentVariable("USERNAME", QStringLiteral("operator")));
    }

    if (dec.kind != Decision::Allow) {
        setStatus(QStringLiteral("探测被内核拒绝：%1").arg(dec.reason), true);
        return;
    }

    m_classifyId = d->id;
    m_classifyHelp.clear();
    setStatus(QStringLiteral("正在读取 %1 的帮助输出…").arg(d->displayName));
    m_probeRunner->start(dec.token, d->path, { QStringLiteral("--help") },
                         /*targets=*/{}, 20000);
}

void ToolPanel::requestClassification(const QString& helpOutput)
{
    const ToolDescriptor* d = m_registry->find(m_classifyId);
    if (!d) {
        m_classifyId.clear();
        setStatus(QStringLiteral("归类中断：工具已不在登记表中"), true);
        return;
    }

    QString prompt;
    prompt += QStringLiteral(
        "你要给一个**未归类**的安全测试工具确定动作类别。\n\n"
        "工具信息：\n");
    prompt += QStringLiteral("- 标识：%1\n- 显示名：%2\n- 路径：%3\n")
                  .arg(d->id, d->displayName, QDir::toNativeSeparators(d->path));
    if (!d->description.isEmpty())
        prompt += QStringLiteral("- 内置说明：%1\n").arg(d->description);

    prompt += QStringLiteral("\n可选的动作类别（必须从这些里选一个）：\n");
    for (const QString& c : selectableClasses())
        prompt += QStringLiteral("  %1\n").arg(c);

    prompt += QStringLiteral(
        "\n判断要求：\n"
        "1. 只根据帮助输出里**实际出现的功能**判断，不要按工具名猜。\n"
        "2. 拿不准就选更保守的那一档（越靠后越保守）。\n"
        "3. reasoning 要引用帮助输出里的具体内容，不要写套话。\n\n"
        "只输出一个 JSON 对象，不要其他文字：\n"
        "{\"action_class\":\"...\",\"needs_target\":true,\""
        "reasoning\":\"为什么是这个类别，引用帮助输出\",\"confidence\":\"low|medium|high\"}\n\n"
        "===== 帮助输出 =====\n__HELP_OUTPUT__");

    // 用 replace 而不是 arg：上面每一段都各自调用过 arg，编号已经乱了，
    // 再对拼好的整串调 arg 会填错位置（%1 已经不是你以为的那个）。
    prompt.replace(QStringLiteral("__HELP_OUTPUT__"),
                   helpOutput.isEmpty() ? QStringLiteral("（没有输出）")
                                        : helpOutput.left(6000));

    QVector<agent::ChatMessage> msgs;
    msgs.append({ QStringLiteral("user"), prompt });

    m_classifyTag = QStringLiteral("classify:%1").arg(m_classifyId);

    auto* conn = new QMetaObject::Connection();
    *conn = connect(m_llm, &LlmClient::chatFinished, this,
                    [this, conn](const QString& tag, const QString& content) {
        if (tag != m_classifyTag)
            return;
        disconnect(*conn);
        delete conn;

        QJsonParseError pe{};
        const QJsonDocument doc = QJsonDocument::fromJson(content.toUtf8(), &pe);
        QJsonObject obj = doc.isObject() ? doc.object() : QJsonObject{};
        if (obj.isEmpty()) {
            // 模型可能带了围栏或解释文字。退一步从第一个 { 到最后一个 } 再试一次。
            const int a = content.indexOf(QLatin1Char('{'));
            const int b = content.lastIndexOf(QLatin1Char('}'));
            if (a >= 0 && b > a) {
                const QJsonDocument d2 =
                    QJsonDocument::fromJson(content.mid(a, b - a + 1).toUtf8());
                if (d2.isObject())
                    obj = d2.object();
            }
        }

        if (obj.isEmpty()) {
            setStatus(QStringLiteral("归类失败：模型没有返回可解析的 JSON"), true);
            m_classifyId.clear();
            return;
        }

        applyClassification(obj.value(QStringLiteral("action_class")).toString(),
                            obj.value(QStringLiteral("reasoning")).toString());
    });

    connect(m_llm, &LlmClient::chatFailed, this,
            [this](const QString& tag, const QString& error) {
        if (tag != m_classifyTag)
            return;
        setStatus(QStringLiteral("归类失败：%1").arg(error), true);
        m_classifyId.clear();
    });

    setStatus(QStringLiteral("正在让模型判断 %1 的类别…").arg(d->id));
    m_llm->chat(msgs, m_classifyTag);
}

void ToolPanel::applyClassification(const QString& actionClass, const QString& reasoning)
{
    const ToolDescriptor* d = m_registry->find(m_classifyId);
    if (!d) {
        m_classifyId.clear();
        return;
    }
    const ToolDescriptor tool = *d;   // 后面会 refresh()，先拷一份
    m_classifyId.clear();

    QDialog dlg(this);
    dlg.setWindowTitle(QStringLiteral("确认工具归类"));
    dlg.resize(620, 420);

    auto* layout = new QVBoxLayout(&dlg);

    auto* head = new QLabel(QStringLiteral(
        "模型只负责**提议**。最终生效的类别由你在这里定 —— "
        "动作类别决定了这个工具能碰什么，而硬性禁止表检查的正是声明的类别。"), &dlg);
    head->setWordWrap(true);
    head->setStyleSheet(QStringLiteral("color:#c89040; padding:4px;"));
    layout->addWidget(head);

    auto* form = new QFormLayout();

    auto* combo = new QComboBox(&dlg);
    combo->addItems(selectableClasses());
    const int idx = combo->findText(actionClass.trimmed());
    if (idx >= 0)
        combo->setCurrentIndex(idx);
    else if (!actionClass.isEmpty())
        combo->setToolTip(QStringLiteral("模型提议的是 %1，不在可选列表里").arg(actionClass));
    form->addRow(QStringLiteral("动作类别"), combo);

    auto* tierLabelWidget = new QLabel(&dlg);
    tierLabelWidget->setStyleSheet(QStringLiteral("color:#7a8590;"));
    form->addRow(QStringLiteral("生效后权限"), tierLabelWidget);

    layout->addLayout(form);

    auto* reason = new QTextEdit(&dlg);
    reason->setReadOnly(true);
    reason->setPlainText(reasoning.isEmpty()
                             ? QStringLiteral("（模型没有给出理由）")
                             : reasoning);
    layout->addWidget(new QLabel(QStringLiteral("模型给的理由："), &dlg));
    layout->addWidget(reason, 1);

    auto updateTier = [tierLabelWidget, combo] {
        const ActionClass a = actionFromString(combo->currentText());
        const ActionTier t = actionTier(a);
        QString text;
        switch (t) {
        case ActionTier::ReadOnly:  text = QStringLiteral("只读 —— 可在无 scope 时运行"); break;
        case ActionTier::Active:    text = QStringLiteral("主动 —— 需 scope 授权后才能用"); break;
        case ActionTier::Sensitive: text = QStringLiteral("敏感 —— 每次调用都需人工确认"); break;
        case ActionTier::Forbidden: text = QStringLiteral("硬性禁止"); break;
        }
        tierLabelWidget->setText(text);
    };
    connect(combo, &QComboBox::currentTextChanged, &dlg, [updateTier](const QString&) { updateTier(); });
    updateTier();

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel, &dlg);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);

    if (dlg.exec() != QDialog::Accepted) {
        setStatus(QStringLiteral("已取消归类"));
        return;
    }

    const QString chosen = combo->currentText();
    QString err;
    if (!writeClassifiedManifest(tool, chosen, reasoning, &err)) {
        QMessageBox::warning(this, QStringLiteral("写入失败"), err);
        return;
    }

    m_registry->discover(m_registry->toolsDir());
    refresh();
    setStatus(QStringLiteral("%1 已归类为 %2，重新扫描完成")
                  .arg(tool.displayName, chosen));
}

bool ToolPanel::writeClassifiedManifest(const ToolDescriptor& d, const QString& actionClass,
                                       const QString& reasoning, QString* err)
{
    const QString dir = QFileInfo(d.path).absolutePath();
    const QString path = QDir(dir).filePath(QStringLiteral("tool.json"));

    QJsonObject o;
    o[QStringLiteral("id")] = d.id;
    o[QStringLiteral("display_name")] = d.displayName.isEmpty() ? d.id : d.displayName;
    o[QStringLiteral("description")] = d.description;
    o[QStringLiteral("category")] = d.category.isEmpty() ? QStringLiteral("自定义") : d.category;
    o[QStringLiteral("action_class")] = actionClass;
    o[QStringLiteral("needs_target")] = d.needsTarget;
    if (!d.versionArgs.isEmpty())
        o[QStringLiteral("version_args")] = QJsonArray::fromStringList(d.versionArgs);
    if (!d.examples.isEmpty())
        o[QStringLiteral("examples")] = QJsonArray::fromStringList(d.examples);

    // 把"谁定的、凭什么定的"写进清单本身。
    // 以后有人问某个工具为什么能跑，答案在文件里，不依赖于谁记得。
    o[QStringLiteral("classified_by")] = QStringLiteral("ai-assisted, operator-confirmed");
    o[QStringLiteral("classification_note")] = reasoning.left(2000);

    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (err)
            *err = QStringLiteral("无法写入 %1：%2").arg(path, f.errorString());
        return false;
    }
    f.write(QJsonDocument(o).toJson(QJsonDocument::Indented));
    f.close();
    return true;
}

void ToolPanel::onSendToConsole()
{
    const ToolDescriptor* d = selectedTool();
    if (!d || !d->declared())
        return;

    // 优先用示例命令，没有就用可执行文件路径
    const QString base = d->examples.isEmpty()
        ? QStringLiteral("\"%1\"").arg(QDir::toNativeSeparators(d->path))
        : d->examples.first();

    emit sendToConsole(base);
}

} // namespace pts
