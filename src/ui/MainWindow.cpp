#include "ui/MainWindow.h"

#include "agent/LlmClient.h"
#include "agent/SkillLibrary.h"
#include "bridge/OakridgeClient.h"
#include "core/AppPaths.h"
#include "mcp/McpClient.h"
#include "rag/RagClient.h"
#include "tools/ProcessRunner.h"
#include "ui/AgentPanel.h"
#include "ui/AuditPanel.h"
#include "ui/ConsolePanel.h"
#include "ui/MapView.h"
#include "ui/OsintPanel.h"
#include "ui/SettingsDialog.h"
#include "ui/ThreatPanel.h"
#include "ui/ToolPanel.h"

#include <QAction>
#include <QApplication>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QHeaderView>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QSizePolicy>
#include <QSplitter>
#include <QStatusBar>
#include <QTabWidget>
#include <QTableWidget>
#include <QTimer>
#include <QToolBar>
#include <QVBoxLayout>

namespace pts {

namespace {

QString shortId(const QString& id)
{
    return id.left(8);
}

QColor decisionColor(const QString& decision)
{
    if (decision == QLatin1String("allow"))
        return QColor(60, 150, 90);
    if (decision == QLatin1String("deny") || decision == QLatin1String("scope_rejected"))
        return QColor(190, 70, 70);
    if (decision == QLatin1String("needs_approval") || decision == QLatin1String("approved"))
        return QColor(200, 150, 50);
    return QColor(120, 130, 140);
}

} // namespace

MainWindow::MainWindow(QWidget* parent)
    : QMainWindow(parent)
{
    setWindowTitle(QStringLiteral("PTS Console —— 授权范围内的安全评估工作台"));

    // 内核与执行器必须在建界面之前就绪：面板构造时就会用到它们。
    QString err;
    if (!m_kernel.initialize(&err)) {
        QMessageBox::critical(this, QStringLiteral("初始化失败"), err);
    }
    m_kernel.setActor(qEnvironmentVariable("USERNAME", "operator"));

    m_runner = new ProcessRunner(&m_kernel, this);

    m_rag = new RagClient(this);

    // 多 agent 协同所需的模型客户端与技能库。
    // 端点白名单在加载 scope 后由 AgentPanel 同步 —— 没加载 scope 时
    // 白名单为空，一个字节都不会发出去。
    m_llm = new LlmClient(this);
    m_llm->setSettings(LlmSettings::load());

    // oakridge 本地桥接（仅回环地址）：取已签发 scope + 授权任务 + 回报结果
    m_oakridge = new bridge::OakridgeClient(this);

    m_skills = new agent::SkillLibrary();
    m_skills->load(QDir(AppPaths::appDir()).filePath(QStringLiteral("skills")));
    m_mcp = new McpClient(this);

    // MCP 回调只接一次，按服务端名分发，避免每次发现都挂一堆一次性连接
    connect(m_mcp, &McpClient::toolsListed, this,
            [this](const QString& server, const QJsonArray& tools) {
        QString actionClass;
        QString endpoint;
        for (const McpServerConfig& c : McpConfig::load()) {
            if (c.name == server) {
                actionClass = c.defaultActionClass;
                endpoint = c.url;
                break;
            }
        }

        const int n = m_registry.registerMcpTools(server, tools, actionClass, endpoint);

        if (actionClass.isEmpty() && n > 0) {
            statusBar()->showMessage(
                QStringLiteral("MCP [%1]：登记 %2 个工具，未指派动作类别，均不可执行")
                    .arg(server).arg(n), 12000);
        } else {
            statusBar()->showMessage(
                QStringLiteral("MCP [%1]：登记 %2 个工具").arg(server).arg(n), 8000);
        }
    });

    connect(m_mcp, &McpClient::failed, this,
            [this](const QString& server, const QString& op, const QString& error) {
        statusBar()->showMessage(
            QStringLiteral("MCP [%1] %2 失败：%3").arg(server, op, error), 12000);
    });

    // 扫描 tools/ 目录。发现过程只读文件系统，不启动任何进程。
    m_registry.discover(AppPaths::toolsDir());

    buildUi();
    buildToolbar();

    // RAG 连接配置
    {
        const RagClient::Settings s = RagClient::loadSettings();
        m_rag->setEndpoint(s.baseUrl, s.token);
    }

    // MCP：连接配置里启用且开了自动发现的，尝试列一下工具。
    // 失败不会阻塞启动 —— 外部服务不可用是常态。
    discoverMcpTools();

    loadKeyFile();

    connect(&m_kernel, &Kernel::stateChanged, this, &MainWindow::refreshState);
    connect(&m_kernel, &Kernel::auditAppended, this, &MainWindow::refreshAudit);

    m_timer = new QTimer(this);
    connect(m_timer, &QTimer::timeout, this, [this] {
        m_kernel.tick();
        refreshState();
    });
    m_timer->start(30000);

    refreshState();
    refreshAudit();
}

// ------------------------------------------------------------------ UI

void MainWindow::buildUi()
{
    auto* splitter = new QSplitter(Qt::Horizontal, this);

    m_map = new MapView(splitter);
    splitter->addWidget(m_map);

    auto* tabs = new QTabWidget(splitter);
    m_tabs = tabs;

    m_osint = new OsintPanel(&m_kernel, tabs);
    connect(m_osint, &OsintPanel::located, this, [this](double lat, double lon, const QString& label) {
        MapMarker m;
        m.lat = lat;
        m.lon = lon;
        m.label = label;
        m.color = QColor(70, 150, 230);
        m_map->addMarker(m);
        m_map->setCenter(lat, lon);
        m_map->setZoom(10);
    });
    tabs->addTab(m_osint, QStringLiteral("OSINT 情报"));

    // ---- 工具页签
    m_tools = new ToolPanel(&m_kernel, &m_registry, m_llm, tabs);
    tabs->addTab(m_tools, QStringLiteral("工具"));

    // 工具登记表变化（重新扫描、MCP 工具接入）时自动刷新列表
    connect(&m_registry, &ToolRegistry::discovered, m_tools, &ToolPanel::refresh);

    // ---- 命令控制台
    m_console = new ConsolePanel(&m_kernel, &m_registry, m_runner, tabs);
    tabs->addTab(m_console, QStringLiteral("控制台"));

    // 工具页签的「填入控制台」直接把命令送到输入框，由内核裁决后执行
    connect(m_tools, &ToolPanel::sendToConsole, this, [this](const QString& command) {
        m_console->setCommandText(command);
        m_tabs->setCurrentWidget(m_console);
    });

    // ---- 漏洞审计流水线
    m_audit = new AuditPanel(&m_kernel, &m_registry, m_runner, m_rag, tabs);
    tabs->addTab(m_audit, QStringLiteral("漏洞审计"));

    // ---- 威胁建模推演
    //
    // 这一页不联网、不调用任何工具，只是对本地模型 JSON 做图分析。
    // 不传 kernel 是故意的：它不需要任何授权，因为它不碰任何外部东西。
    m_threat = new ThreatPanel(m_rag, tabs);
    tabs->addTab(m_threat, QStringLiteral("威胁建模"));

    // ---- 多 agent 协同
    m_agents = new AgentPanel(&m_kernel, &m_registry, m_llm, m_skills, tabs);
    m_agents->setOakridgeClient(m_oakridge);
    tabs->addTab(m_agents, QStringLiteral("AI 协同"));

    // 待批准
    auto* pendingPage = new QWidget(tabs);
    auto* pendingLayout = new QVBoxLayout(pendingPage);

    auto* warn = new QLabel(QStringLiteral(
        "敏感动作必须逐条人工确认。确认当次有效，各自签发一次性令牌，不可复用。\n"
        "可以多选批量批准，但前提是你真的逐条看过了 —— 每条仍会单独校验。"));
    warn->setWordWrap(true);
    warn->setStyleSheet(QStringLiteral("color:#c08030; padding:4px;"));
    pendingLayout->addWidget(warn);

    m_pendingTable = new QTableWidget(0, 5, pendingPage);
    m_pendingTable->setHorizontalHeaderLabels({
        QStringLiteral("请求 ID"), QStringLiteral("动作"),
        QStringLiteral("目标"), QStringLiteral("工具"), QStringLiteral("请求时间") });
    m_pendingTable->horizontalHeader()->setStretchLastSection(true);
    m_pendingTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    // 多选。注意这**不是**在放宽判定 —— 每条仍然走完整的 approve()，
    // 各自重新校验 scope、各自签发一次性令牌。省掉的只是点击次数。
    m_pendingTable->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_pendingTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    pendingLayout->addWidget(m_pendingTable, 1);

    auto* buttonRow = new QWidget(pendingPage);
    auto* buttonLayout = new QHBoxLayout(buttonRow);
    auto* approveButton = new QPushButton(QStringLiteral("批准选中项"), buttonRow);
    auto* rejectButton = new QPushButton(QStringLiteral("拒绝选中项"), buttonRow);
    buttonLayout->addWidget(approveButton);
    buttonLayout->addWidget(rejectButton);
    buttonLayout->addStretch(1);
    pendingLayout->addWidget(buttonRow);

    connect(approveButton, &QPushButton::clicked, this, [this] {
        const QModelIndexList rows = m_pendingTable->selectionModel()->selectedRows();
        if (rows.isEmpty())
            return;

        // 把每一条都列出来。批量确认的前提是操作员确实看过每一条 ——
        // 只给一个数字就让人点"确定"，那不叫审阅，叫盖章。
        QStringList ids;
        QStringList lines;
        for (const QModelIndex& idx : rows) {
            const int r = idx.row();
            ids.append(m_pendingTable->item(r, 0)->data(Qt::UserRole).toString());
            lines << QStringLiteral("· %1  目标 %2  工具 %3")
                         .arg(m_pendingTable->item(r, 1)->text(),
                              m_pendingTable->item(r, 2)->text(),
                              m_pendingTable->item(r, 3)->text());
        }

        const auto answer = QMessageBox::question(
            this, QStringLiteral("二次确认"),
            QStringLiteral("确认批准以下 %1 条敏感动作？\n\n%2\n\n"
                           "每条仍各自签发一个一次性令牌，互不复用；\n"
                           "批准瞬间会重新校验 scope，已过期或已越界的会被拒。")
                .arg(ids.size()).arg(lines.join(QLatin1Char('\n'))),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);

        if (answer != QMessageBox::Yes)
            return;

        const QString actor = qEnvironmentVariable("USERNAME", QStringLiteral("operator"));
        const QList<Decision> results = m_kernel.approveMany(ids, actor);

        int ok = 0;
        QStringList problems;
        for (const Decision& d : results) {
            if (d.kind == Decision::Allow) {
                ++ok;
            } else if (!d.reason.isEmpty()) {
                problems << d.reason;
            }
        }

        m_osint->appendLine(QStringLiteral("[内核] 批量批准：成功 %1 / 共 %2")
                                .arg(ok).arg(ids.size()));

        // 失败不能静默。多数情况是请求在确认期间超时了，但也可能是 scope
        // 在这几秒里变了 —— 两种都没理由瞒着操作员。
        if (!problems.isEmpty()) {
            QMessageBox::warning(this, QStringLiteral("部分未通过"),
                QStringLiteral("有 %1 条未能批准，原因各异：\n\n%2")
                    .arg(problems.size())
                    .arg(problems.join(QLatin1Char('\n'))));
        }
        refreshState();
    });

    connect(rejectButton, &QPushButton::clicked, this, [this] {
        const QModelIndexList rows = m_pendingTable->selectionModel()->selectedRows();
        if (rows.isEmpty())
            return;

        QStringList ids;
        for (const QModelIndex& idx : rows)
            ids.append(m_pendingTable->item(idx.row(), 0)->data(Qt::UserRole).toString());

        const QString actor = qEnvironmentVariable("USERNAME", QStringLiteral("operator"));
        for (const QString& id : ids) {
            m_kernel.reject(id, actor, QStringLiteral("操作员在界面拒绝"));
        }
        m_osint->appendLine(QStringLiteral("[内核] 已拒绝 %1 条").arg(ids.size()));
        refreshState();
    });

    tabs->addTab(pendingPage, QStringLiteral("待批准"));

    // 审计
    auto* auditPage = new QWidget(tabs);
    auto* auditLayout = new QVBoxLayout(auditPage);

    auto* auditInfo = new QLabel(QStringLiteral(
        "哈希链式追加日志，只追加不删除。任一条被改动都会导致全链校验失败。"));
    auditInfo->setWordWrap(true);
    auditInfo->setStyleSheet(QStringLiteral("color:#7a8590; padding:4px;"));
    auditLayout->addWidget(auditInfo);

    m_auditTable = new QTableWidget(0, 6, auditPage);
    m_auditTable->setHorizontalHeaderLabels({
        QStringLiteral("序号"), QStringLiteral("时间"), QStringLiteral("判定"),
        QStringLiteral("目标"), QStringLiteral("动作"), QStringLiteral("规则") });
    m_auditTable->horizontalHeader()->setStretchLastSection(true);
    m_auditTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    auditLayout->addWidget(m_auditTable, 1);

    auto* verifyButton = new QPushButton(QStringLiteral("校验审计链完整性"), auditPage);
    auditLayout->addWidget(verifyButton);
    connect(verifyButton, &QPushButton::clicked, this, [this] {
        QString err;
        quint64 bad = 0;
        if (m_kernel.audit()->verify(&err, &bad)) {
            QMessageBox::information(this, QStringLiteral("校验通过"),
                QStringLiteral("审计链完整，共 %1 条记录。").arg(m_kernel.audit()->lastSeq()));
        } else {
            QMessageBox::critical(this, QStringLiteral("校验失败"), err);
        }
    });

    tabs->addTab(auditPage, QStringLiteral("审计链"));

    splitter->addWidget(tabs);
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);

    setCentralWidget(splitter);
}

void MainWindow::buildToolbar()
{
    auto* bar = addToolBar(QStringLiteral("主工具栏"));
    bar->setMovable(false);

    auto* loadScopeAction = bar->addAction(QStringLiteral("加载授权范围…"));
    connect(loadScopeAction, &QAction::triggered, this, [this] { promptAndLoadScope(); });

    auto* syncAction = bar->addAction(QStringLiteral("从 oakridge 同步…"));
    connect(syncAction, &QAction::triggered, this, &MainWindow::syncFromOakridge);

    auto* settingsAction = bar->addAction(QStringLiteral("设置…"));
    connect(settingsAction, &QAction::triggered, this, &MainWindow::openSettings);

    bar->addSeparator();

    m_releaseButton = new QPushButton(QStringLiteral("解除锁定"), bar);
    m_releaseButton->setEnabled(false);
    bar->addWidget(m_releaseButton);
    connect(m_releaseButton, &QPushButton::clicked, this, &MainWindow::doReleaseLock);

    m_killButton = new QPushButton(QStringLiteral("急停"), bar);
    m_killButton->setStyleSheet(QStringLiteral(
        "QPushButton{background:#a03030;color:white;font-weight:600;padding:4px 14px;}"
        "QPushButton:disabled{background:#555;color:#999;}"));
    bar->addWidget(m_killButton);
    connect(m_killButton, &QPushButton::clicked, this, &MainWindow::doKillSwitch);

    bar->addSeparator();

    m_scopeLabel = new QLabel(bar);
    m_scopeLabel->setStyleSheet(QStringLiteral("padding-left:8px;"));
    bar->addWidget(m_scopeLabel);

    auto* spacer = new QWidget(bar);
    spacer->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    bar->addWidget(spacer);

    m_modeLabel = new QLabel(bar);
    m_modeLabel->setStyleSheet(QStringLiteral("font-weight:600; padding-right:8px;"));
    bar->addWidget(m_modeLabel);
}

// ------------------------------------------------------------------ 密钥与范围

void MainWindow::loadKeyFile()
{
    const QString path = QDir(AppPaths::keysDir()).filePath(QStringLiteral("operator.key"));

    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        m_keyPath.clear();
        m_key.clear();
        return;
    }
    const QByteArray raw = f.readAll().trimmed();
    f.close();

    const QByteArray key = QByteArray::fromHex(raw);
    if (key.size() >= 32) {
        m_key = key;
        m_keyPath = path;
    }
}

bool MainWindow::promptAndLoadScope()
{
    if (m_key.isEmpty()) {
        const QString path = QFileDialog::getOpenFileName(
            this, QStringLiteral("选择密钥文件（keys/operator.key）"),
            AppPaths::keysDir(), QStringLiteral("密钥文件 (*.key);;所有文件 (*)"));

        if (path.isEmpty())
            return false;

        QFile f(path);
        if (!f.open(QIODevice::ReadOnly)) {
            QMessageBox::warning(this, QStringLiteral("无法读取密钥"), f.errorString());
            return false;
        }
        const QByteArray key = QByteArray::fromHex(f.readAll().trimmed());
        f.close();

        if (key.size() < 32) {
            QMessageBox::warning(this, QStringLiteral("密钥无效"),
                QStringLiteral("密钥文件内容不是合法的十六进制串，或长度不足 32 字节。"));
            return false;
        }
        m_key = key;
        m_keyPath = path;
    }

    const QString scopePath = QFileDialog::getOpenFileName(
        this, QStringLiteral("选择授权范围文件"),
        AppPaths::auditDir(), QStringLiteral("Scope 文件 (*.json);;所有文件 (*)"));

    if (scopePath.isEmpty())
        return false;

    QString err;
    const bool ok = m_kernel.loadScope(scopePath, m_key, &err);

    if (!ok) {
        QMessageBox::warning(this, QStringLiteral("授权范围未通过"),
            QStringLiteral("范围文件未被接受，应用保持只读模式。\n\n%1").arg(err));
    } else {
        QMessageBox::information(this, QStringLiteral("授权范围已加载"),
            QStringLiteral("已进入活动模式。\n\n%1").arg(m_kernel.scope().describe()));
    }

    refreshState();
    return ok;
}

// ------------------------------------------------------------------ 急停

void MainWindow::doKillSwitch()
{
    const auto answer = QMessageBox::warning(
        this, QStringLiteral("急停确认"),
        QStringLiteral("立即终止全部活动任务并锁定系统？\n\n"
                       "解除锁定需要重新验签授权范围。"),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);

    if (answer != QMessageBox::Yes)
        return;

    m_kernel.engageKillSwitch(qEnvironmentVariable("USERNAME", "operator"),
                              QStringLiteral("操作员手动急停"));
    refreshState();
}

void MainWindow::doReleaseLock()
{
    if (m_kernel.isLocked() && m_key.isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("需要密钥"),
            QStringLiteral("解除锁定需要重新验签授权范围，请先加载密钥文件。"));
        if (!promptAndLoadScope())
            return;
    }

    const QString scopePath = QFileDialog::getOpenFileName(
        this, QStringLiteral("选择授权范围文件用于解除锁定"),
        AppPaths::auditDir(), QStringLiteral("Scope 文件 (*.json);;所有文件 (*)"));

    if (scopePath.isEmpty())
        return;

    QString err;
    if (m_kernel.releaseKillSwitch(qEnvironmentVariable("USERNAME", "operator"),
                                   m_key, scopePath, &err)) {
        QMessageBox::information(this, QStringLiteral("已解除锁定"),
            QStringLiteral("系统已解除锁定，当前为只读模式，请重新加载授权范围。"));
    } else {
        QMessageBox::warning(this, QStringLiteral("解除失败"), err);
    }
    refreshState();
}

// ------------------------------------------------------------------ 刷新

void MainWindow::refreshState()
{
    // 模式指示
    if (m_kernel.isLocked()) {
        m_modeLabel->setText(QStringLiteral("● 已锁定"));
        m_modeLabel->setStyleSheet(QStringLiteral("color:#d05050;font-weight:600;padding-right:8px;"));
    } else if (m_kernel.isReadOnly()) {
        m_modeLabel->setText(QStringLiteral("● 只读模式"));
        m_modeLabel->setStyleSheet(QStringLiteral("color:#c0a030;font-weight:600;padding-right:8px;"));
    } else {
        m_modeLabel->setText(QStringLiteral("● 活动模式"));
        m_modeLabel->setStyleSheet(QStringLiteral("color:#50b070;font-weight:600;padding-right:8px;"));
    }

    if (m_kernel.hasValidScope() && !m_kernel.isLocked()) {
        m_scopeLabel->setText(m_kernel.scope().describe());
    } else if (m_kernel.isLocked()) {
        m_scopeLabel->setText(m_kernel.lockReason());
    } else {
        m_scopeLabel->setText(m_kernel.readOnlyReason());
    }

    m_killButton->setEnabled(!m_kernel.isLocked());
    m_releaseButton->setEnabled(m_kernel.isLocked());

    // agent 面板跟着 scope 走。放在 refreshState 里是因为它是唯一一个
    // 所有 scope 变化路径都会经过的地方 —— 漏掉任何一条的话，会出现
    // 「scope 已换但 agent 还拿着旧白名单」这种很难被发现的状态。
    if (m_agents)
        m_agents->refreshStatus();

    statusBar()->showMessage(
        QStringLiteral("活动令牌 %1/%2   待批准 %3")
            .arg(m_kernel.activeCount())
            .arg(m_kernel.maxConcurrency())
            .arg(m_kernel.pendingApprovals().size()));

    refreshPending();
}

void MainWindow::refreshPending()
{
    const QList<PendingApproval> pendings = m_kernel.pendingApprovals();

    m_pendingTable->setRowCount(pendings.size());
    for (int i = 0; i < pendings.size(); ++i) {
        const PendingApproval& p = pendings.at(i);

        auto* idItem = new QTableWidgetItem(shortId(p.id));
        idItem->setData(Qt::UserRole, p.id);
        m_pendingTable->setItem(i, 0, idItem);

        m_pendingTable->setItem(i, 1, new QTableWidgetItem(actionToString(p.request.action)));
        m_pendingTable->setItem(i, 2, new QTableWidgetItem(p.request.target));
        m_pendingTable->setItem(i, 3, new QTableWidgetItem(p.request.tool));
        m_pendingTable->setItem(i, 4, new QTableWidgetItem(
            p.createdAt.toString(QStringLiteral("HH:mm:ss"))));

        // 首次出现的待批准 → 弹模态二次确认
        if (!m_seenPending.contains(p.id)) {
            m_seenPending.insert(p.id);
            raiseApprovalDialog(p);
        }
    }

    // 清理已消失的
    QSet<QString> live;
    for (const PendingApproval& p : pendings)
        live.insert(p.id);
    m_seenPending.intersect(live);
}

void MainWindow::raiseApprovalDialog(const PendingApproval& pending)
{
    QMessageBox box(this);
    box.setIcon(QMessageBox::Warning);
    box.setWindowTitle(QStringLiteral("敏感动作二次确认"));
    box.setText(QStringLiteral("拦截到一个需要人工确认的动作。"));

    box.setInformativeText(
        QStringLiteral("动作：%1\n目标：%2\n工具：%3\n参数摘要：%4\n\n"
                       "批准仅本次有效（%5 秒内），不会被缓存或复用。")
            .arg(actionToString(pending.request.action),
                 pending.request.target,
                 pending.request.tool,
                 pending.request.args.isEmpty()
                     ? QStringLiteral("(无)")
                     : pending.request.args.join(QLatin1Char(' ')),
                 QString::number(pending.ttlSeconds)));

    box.setStandardButtons(QMessageBox::Yes | QMessageBox::No);
    box.setDefaultButton(QMessageBox::No);
    box.button(QMessageBox::Yes)->setText(QStringLiteral("批准本次"));
    box.button(QMessageBox::No)->setText(QStringLiteral("拒绝"));

    const QString id = pending.id;
    const int result = box.exec();

    const QString actor = qEnvironmentVariable("USERNAME", "operator");
    if (result == QMessageBox::Yes) {
        const Decision d = m_kernel.approve(id, actor);
        m_osint->appendLine(d.kind == Decision::Allow
            ? QStringLiteral("[内核] 已批准，签发令牌 %1").arg(shortId(d.token.id))
            : QStringLiteral("[内核] 批准失败：%1").arg(d.reason));
    } else {
        m_kernel.reject(id, actor, QStringLiteral("操作员在二次确认中拒绝"));
        m_osint->appendLine(QStringLiteral("[内核] 已拒绝该动作"));
    }
}

// ------------------------------------------------------------------ 设置与 MCP

void MainWindow::openSettings()
{
    SettingsDialog dlg(m_rag, m_mcp, m_llm, &m_kernel, this);

    // 配置改了就重新发现 MCP 工具。工具登记表变化会经由
    // ToolRegistry::discovered 自动刷新工具页签。
    connect(&dlg, &SettingsDialog::mcpConfigChanged, this, &MainWindow::discoverMcpTools);

    dlg.exec();

    m_rag->setEndpoint(RagClient::loadSettings().baseUrl, RagClient::loadSettings().token);

    // 模型端点可能刚改过，agent 面板要重新校验白名单与可用状态
    if (m_agents)
        m_agents->refreshStatus();

    refreshState();
}

void MainWindow::discoverMcpTools()
{
    QString err;
    const QList<McpServerConfig> servers = McpConfig::load(&err);

    if (!err.isEmpty()) {
        statusBar()->showMessage(QStringLiteral("MCP 配置读取失败：%1").arg(err), 12000);
        return;
    }

    // 先清掉旧登记，避免服务端改名或下线后残留一堆挂不上的工具
    for (const McpServerConfig& c : servers)
        m_registry.removeMcpTools(c.name);

    int attempted = 0;
    for (const McpServerConfig& c : servers) {
        if (!c.enabled || !c.autoDiscover || c.url.isEmpty())
            continue;

        ++attempted;
        m_mcp->initialize(c);
    }

    if (attempted > 0) {
        statusBar()->showMessage(
            QStringLiteral("正在连接 %1 个 MCP 服务端…").arg(attempted), 6000);
    }
}

// ------------------------------------------------------------------ 审计视图

void MainWindow::refreshAudit()
{
    const QVector<AuditRecord> records = m_kernel.audit()->tail(200);

    m_auditTable->setRowCount(records.size());
    for (int i = 0; i < records.size(); ++i) {
        const AuditRecord& r = records.at(i);

        m_auditTable->setItem(i, 0, new QTableWidgetItem(QString::number(r.seq)));
        m_auditTable->setItem(i, 1, new QTableWidgetItem(
            r.ts.toString(QStringLiteral("MM-dd HH:mm:ss"))));

        auto* decisionItem = new QTableWidgetItem(r.decision);
        decisionItem->setForeground(decisionColor(r.decision));
        decisionItem->setToolTip(r.reason);
        m_auditTable->setItem(i, 2, decisionItem);

        m_auditTable->setItem(i, 3, new QTableWidgetItem(r.target));
        m_auditTable->setItem(i, 4, new QTableWidgetItem(r.action));
        m_auditTable->setItem(i, 5, new QTableWidgetItem(r.rule));
    }

    m_auditTable->scrollToBottom();
}

// ------------------------------------------------------------------ oakridge 本地桥接

void MainWindow::syncFromOakridge()
{
    QString err;
    bridge::OakridgeConfig cfg = bridge::OakridgeConfig::load(&err);
    m_oakridge->setConfig(cfg);

    QString why;
    if (!m_oakridge->available(&why)) {
        QMessageBox::information(this, QStringLiteral("oakridge 本地桥接不可用"), why);
        return;
    }

    QStringList lines;

    // 1) 取已签发 scope → 落盘 → 交给内核验签加载（验签与时间窗判定仍在内核里）
    QJsonObject scopeObj;
    if (m_oakridge->fetchScope(&scopeObj, &err)) {
        const QString path = QDir(AppPaths::configDir()).filePath(QStringLiteral("engagement.oakridge.scope.json"));
        QDir().mkpath(AppPaths::configDir());
        QFile f(path);
        if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            f.write(QJsonDocument(scopeObj).toJson(QJsonDocument::Indented));
            f.close();
            QString kerr;
            if (m_kernel.loadScope(path, m_key, &kerr)) {
                lines << QStringLiteral("已同步并加载 oakridge 签发的 scope：%1").arg(m_kernel.scope().engagementId);
                refreshState();
            } else {
                lines << QStringLiteral("scope 加载被内核拒绝：%1").arg(kerr);
            }
        } else {
            lines << QStringLiteral("无法写入 %1：%2").arg(path, f.errorString());
        }
    } else {
        lines << QStringLiteral("未取到 scope：%1").arg(err);
    }

    // 2) 取授权任务 → 交给 AgentPanel 队列（逐条走现有的 agent 编排；agent 仍绕不过内核）
    QVector<bridge::OakridgeTask> tasks;
    if (m_oakridge->fetchTasks(&tasks, &err)) {
        lines << QStringLiteral("取到 %1 条授权任务，已加入执行队列。").arg(tasks.size());
        m_agents->enqueueOakridgeTasks(tasks);
    } else {
        lines << QStringLiteral("未取到任务：%1").arg(err);
    }

    QMessageBox::information(this, QStringLiteral("oakridge 同步"), lines.join(QLatin1Char('\n')));
}

} // namespace pts
