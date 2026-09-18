#include "ui/ToolPanel.h"

#include "core/Kernel.h"
#include "tools/ProcessRunner.h"

#include <QDir>
#include <QFont>
#include <QHBoxLayout>
#include <QHeaderView>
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

ToolPanel::ToolPanel(Kernel* kernel, ToolRegistry* registry, QWidget* parent)
    : QWidget(parent)
    , m_kernel(kernel)
    , m_registry(registry)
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
    connect(m_sendButton, &QPushButton::clicked, this, &ToolPanel::onSendToConsole);
    connect(m_tree, &QTreeWidget::itemSelectionChanged, this, &ToolPanel::onSelectionChanged);
    connect(m_tree, &QTreeWidget::itemDoubleClicked,
            this, [this](QTreeWidgetItem*, int) { onSendToConsole(); });

    // 版本探测结果
    connect(m_probeRunner, &ProcessRunner::output, this,
            [this](const QString& text, bool) {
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
        setStatus(QStringLiteral("版本探测被内核拒绝：%1（规则 %2）").arg(reason, rule), true);
        m_probingId.clear();
    });
    connect(m_probeRunner, &ProcessRunner::done, this,
            [this](int, const QString&) {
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
        t += QStringLiteral("   点「生成 tool.json」在工具目录下创建清单模板，填好后重新扫描。\n");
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
