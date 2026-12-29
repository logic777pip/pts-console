#include "ui/SettingsDialog.h"

#include "agent/LlmClient.h"
#include "agent/ModelRegistry.h"
#include "bridge/OakridgeClient.h"
#include "core/Kernel.h"
#include "mcp/McpClient.h"
#include "rag/RagClient.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QDoubleSpinBox>
#include <QSpinBox>
#include <QFont>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QTabWidget>
#include <QVBoxLayout>

namespace pts {

namespace {

constexpr int kColName = 0;
constexpr int kColEnabled = 1;
constexpr int kColUrl = 2;
constexpr int kColKey = 3;
constexpr int kColTimeout = 4;
constexpr int kColAction = 5;

QStringList actionChoices()
{
    QStringList out;
    out << QString();   // 空 = 不指派
    out << McpConfig::assignableActionClasses();
    return out;
}

} // namespace

SettingsDialog::SettingsDialog(RagClient* rag, McpClient* mcp, LlmClient* llm,
                               Kernel* kernel, QWidget* parent)
    : QDialog(parent)
    , m_rag(rag)
    , m_mcp(mcp)
    , m_llm(llm)
    , m_kernel(kernel)
{
    setWindowTitle(QStringLiteral("设置"));
    resize(820, 560);

    auto* layout = new QVBoxLayout(this);

    m_tabs = new QTabWidget(this);
    m_tabs->addTab(buildRagTab(), QStringLiteral("RAG 知识库"));
    m_tabs->addTab(buildMcpTab(), QStringLiteral("MCP 服务端"));
    m_tabs->addTab(buildLlmTab(), QStringLiteral("模型"));
    layout->addWidget(m_tabs, 1);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
    layout->addWidget(buttons);

    connect(buttons, &QDialogButtonBox::accepted, this, [this] {
        applyRag();
        if (!applyLlm())
            return;
        commitTableToServers();

        QString err;
        if (!McpConfig::save(m_servers, &err)) {
            QMessageBox::warning(this, QStringLiteral("保存失败"), err);
            return;
        }
        if (m_mcp)
            emit mcpConfigChanged();
        accept();
    });
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
}

// ------------------------------------------------------------------ 模型

QWidget* SettingsDialog::buildLlmTab()
{
    auto* page = new QWidget(this);
    auto* layout = new QVBoxLayout(page);

    auto* note = new QLabel(page);
    note->setWordWrap(true);
    note->setText(QStringLiteral(
        "多 agent 协同需要用一个大模型做推理。这里只支持 **OpenAI 兼容**协议 —— "
        "本地 Ollama / vLLM / llama.cpp 与各家云端都能接，不需要为每个厂商写一套客户端。\n\n"
        "常见本地写法：\n"
        "　　Ollama　　http://127.0.0.1:11434/v1\n"
        "　　vLLM　　  http://127.0.0.1:8000/v1"));
    note->setStyleSheet(QStringLiteral("color:#7a8590;"));
    layout->addWidget(note);

    auto* form = new QFormLayout();

    m_llmUrl = new QLineEdit(page);
    m_llmUrl->setPlaceholderText(QStringLiteral("http://127.0.0.1:11434/v1"));
    form->addRow(QStringLiteral("服务地址"), m_llmUrl);

    m_llmModel = new QLineEdit(page);
    m_llmModel->setPlaceholderText(QStringLiteral("qwen2.5:14b"));
    form->addRow(QStringLiteral("模型名"), m_llmModel);

    m_llmKey = new QLineEdit(page);
    m_llmKey->setEchoMode(QLineEdit::Password);
    m_llmKey->setPlaceholderText(QStringLiteral("本地模型通常留空"));
    form->addRow(QStringLiteral("API Key"), m_llmKey);

    m_llmTemp = new QDoubleSpinBox(page);
    m_llmTemp->setRange(0.0, 2.0);
    m_llmTemp->setSingleStep(0.1);
    m_llmTemp->setDecimals(2);
    m_llmTemp->setValue(0.2);
    m_llmTemp->setToolTip(QStringLiteral(
        "渗透推理要可复现，建议低温（0.1–0.3）。高温会让同一输入产生不同结论。"));
    form->addRow(QStringLiteral("温度"), m_llmTemp);

    m_llmMaxTokens = new QSpinBox(page);
    m_llmMaxTokens->setRange(256, 32768);
    m_llmMaxTokens->setSingleStep(256);
    m_llmMaxTokens->setValue(2048);
    form->addRow(QStringLiteral("单次最大 token"), m_llmMaxTokens);

    layout->addLayout(form);

    m_llmHint = new QLabel(page);
    m_llmHint->setWordWrap(true);
    layout->addWidget(m_llmHint);

    layout->addWidget(buildModelModuleGroup(page));
    layout->addWidget(buildOakridgeGroup(page));

    layout->addStretch(1);
    loadLlm();
    return page;
}

// ------------------------------------------------------------------ llama.cpp 模型模块

QWidget* SettingsDialog::buildModelModuleGroup(QWidget* parent)
{
    auto* box = new QGroupBox(QStringLiteral("llama.cpp 模型模块（模块化导入）"), parent);
    auto* v = new QVBoxLayout(box);

    auto* note = new QLabel(box);
    note->setWordWrap(true);
    note->setStyleSheet(QStringLiteral("color:#7a8590;"));
    note->setText(QStringLiteral(
        "把任意 llama.cpp 格式（GGUF）模型导入为独立模块：models/<id>/model.json。"
        "激活后自动写入服务地址与模型名（config/llm.json）。\n"
        "只校验 GGUF 文件头（魔数 GGUF + 版本），不解析权重、不执行程序。"
        "端点仍需在 scope 的 targets.llm_endpoints 白名单内才允许请求。"));
    v->addWidget(note);

    auto* row = new QHBoxLayout();
    row->addWidget(new QLabel(QStringLiteral("模块"), box));
    m_moduleCombo = new QComboBox(box);
    m_moduleCombo->setMinimumWidth(260);
    row->addWidget(m_moduleCombo, 1);
    auto* importBtn = new QPushButton(QStringLiteral("导入 GGUF…"), box);
    auto* useBtn = new QPushButton(QStringLiteral("设为当前模型"), box);
    auto* refreshBtn = new QPushButton(QStringLiteral("刷新"), box);
    auto* removeBtn = new QPushButton(QStringLiteral("移除"), box);
    row->addWidget(importBtn);
    row->addWidget(useBtn);
    row->addWidget(refreshBtn);
    row->addWidget(removeBtn);
    v->addLayout(row);

    m_moduleInfo = new QLabel(box);
    m_moduleInfo->setWordWrap(true);
    v->addWidget(m_moduleInfo);

    connect(importBtn, &QPushButton::clicked, this, &SettingsDialog::importModelGguf);
    connect(useBtn, &QPushButton::clicked, this, &SettingsDialog::useSelectedModule);
    connect(refreshBtn, &QPushButton::clicked, this, &SettingsDialog::reloadModelModules);
    connect(removeBtn, &QPushButton::clicked, this, &SettingsDialog::removeSelectedModule);

    reloadModelModules();
    return box;
}

void SettingsDialog::reloadModelModules()
{
    if (!m_moduleCombo || !m_moduleInfo)
        return;
    QString err;
    const QVector<ModelModule> mods = ModelRegistry::scan(&err);
    const QString active = ModelRegistry::activeId();
    m_moduleCombo->clear();
    for (const ModelModule& m : mods) {
        QString label = m.name;
        if (m.id == active)
            label += QStringLiteral("  ★ 当前");
        if (!m.ggufPresent)
            label += QStringLiteral("  （GGUF 缺失）");
        else if (!m.ggufValid)
            label += QStringLiteral("  （GGUF 校验失败）");
        m_moduleCombo->addItem(label, m.id);
    }
    m_moduleInfo->setStyleSheet(QStringLiteral("color:#7a8590;"));
    if (mods.isEmpty()) {
        m_moduleInfo->setText(QStringLiteral(
            "还没有导入任何模型模块（目录：%1）。点「导入 GGUF…」选择本地 GGUF 模型文件。")
                                  .arg(ModelRegistry::modulesDir()));
    } else if (!err.isEmpty()) {
        m_moduleInfo->setText(err);
    } else {
        m_moduleInfo->setText(QStringLiteral("已发现 %1 个模型模块。").arg(mods.size()));
    }
}

void SettingsDialog::importModelGguf()
{
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("选择 GGUF 模型文件"), QString(),
        QStringLiteral("GGUF 模型 (*.gguf);;所有文件 (*)"));
    if (path.isEmpty())
        return;

    const QFileInfo fi(path);
    bool ok = false;
    const QString name = QInputDialog::getText(this, QStringLiteral("模块名称"),
                                               QStringLiteral("展示名（留空用文件名）"), QLineEdit::Normal,
                                               fi.completeBaseName(), &ok).trimmed();
    if (!ok)
        return;
    const int ctx = QInputDialog::getInt(this, QStringLiteral("上下文长度"),
                                         QStringLiteral("ctx（llama-server 建议值）"), 8192, 512, 131072, 512, &ok);
    if (!ok)
        return;
    const int port = QInputDialog::getInt(this, QStringLiteral("llama-server 端口"),
                                          QStringLiteral("端口（base_url 默认 http://127.0.0.1:<port>/v1）"),
                                          8080, 1, 65535, 1, &ok);
    if (!ok)
        return;

    QString id;
    QString err;
    if (!ModelRegistry::importGguf(path, name, ctx, 99, port, QString(), QString(), QString(), QString(),
                                   &id, &err)) {
        QMessageBox::warning(this, QStringLiteral("导入失败"), err);
        return;
    }
    reloadModelModules();
    const int idx = m_moduleCombo->findData(id);
    if (idx >= 0)
        m_moduleCombo->setCurrentIndex(idx);
    m_moduleInfo->setText(QStringLiteral("已导入模块 %1（models/%1/model.json）。点「设为当前模型」激活。").arg(id));
}

void SettingsDialog::useSelectedModule()
{
    const QString id = m_moduleCombo->currentData().toString();
    if (id.isEmpty())
        return;
    QString err;
    if (!ModelRegistry::activate(id, &err)) {
        QMessageBox::warning(this, QStringLiteral("激活失败"), err);
        return;
    }
    loadLlm();
    if (m_llm)
        m_llm->setSettings(LlmSettings::load());
    reloadModelModules();
    m_moduleInfo->setText(QStringLiteral(
        "已激活模块 %1，config/llm.json 已更新。注意：端点仍需在 scope 的 llm_endpoints 白名单内。").arg(id));
}

void SettingsDialog::removeSelectedModule()
{
    const QString id = m_moduleCombo->currentData().toString();
    if (id.isEmpty())
        return;
    if (QMessageBox::question(this, QStringLiteral("移除模块"),
                              QStringLiteral("移除模块 %1？（只删除 models/%1/model.json，不删除 GGUF 文件）")
                                  .arg(id)) != QMessageBox::Yes)
        return;
    QString err;
    if (!ModelRegistry::removeModule(id, &err)) {
        QMessageBox::warning(this, QStringLiteral("移除失败"), err);
        return;
    }
    reloadModelModules();
}

// ------------------------------------------------------------------ oakridge 本地桥接

QWidget* SettingsDialog::buildOakridgeGroup(QWidget* parent)
{
    auto* box = new QGroupBox(QStringLiteral("oakridge 本地桥接（有且仅接受本机回环地址）"), parent);
    auto* v = new QVBoxLayout(box);

    auto* note = new QLabel(box);
    note->setWordWrap(true);
    note->setStyleSheet(QStringLiteral("color:#7a8590;"));
    note->setText(QStringLiteral(
        "pts-console 只从本机 oakridge 的本地接口获取授权任务与 scope 签名（config/oakridge.json）。"
        "非回环地址（127.0.0.1 / ::1 / localhost 之外）会被直接拒绝，一个字节都不会发出去。"));
    v->addWidget(note);

    auto* form = new QFormLayout();
    m_oakEnabled = new QCheckBox(QStringLiteral("启用 oakridge 本地桥接"), box);
    form->addRow(QString(), m_oakEnabled);
    m_oakUrl = new QLineEdit(box);
    m_oakUrl->setPlaceholderText(QStringLiteral("http://127.0.0.1:8721"));
    form->addRow(QStringLiteral("base_url"), m_oakUrl);
    m_oakToken = new QLineEdit(box);
    m_oakToken->setEchoMode(QLineEdit::Password);
    m_oakToken->setPlaceholderText(QStringLiteral("data/oakridge_endpoint.json 里的 token"));
    form->addRow(QStringLiteral("token"), m_oakToken);
    v->addLayout(form);

    auto* row = new QHBoxLayout();
    auto* saveBtn = new QPushButton(QStringLiteral("保存桥接配置"), box);
    row->addWidget(saveBtn);
    m_oakHint = new QLabel(box);
    m_oakHint->setStyleSheet(QStringLiteral("color:#7a8590;"));
    row->addWidget(m_oakHint, 1);
    v->addLayout(row);

    connect(saveBtn, &QPushButton::clicked, this, &SettingsDialog::saveOakridgeConfig);
    loadOakridgeConfig();
    return box;
}

void SettingsDialog::loadOakridgeConfig()
{
    if (!m_oakUrl || !m_oakToken || !m_oakEnabled || !m_oakHint)
        return;
    const bridge::OakridgeConfig c = bridge::OakridgeConfig::load();
    m_oakEnabled->setChecked(c.enabled);
    m_oakUrl->setText(c.baseUrl);
    m_oakToken->setText(c.token);
    if (c.baseUrl.isEmpty()) {
        m_oakHint->setText(QStringLiteral("尚未配置（config/oakridge.json）"));
    } else if (!bridge::OakridgeClient::isLoopbackUrl(c.baseUrl)) {
        m_oakHint->setStyleSheet(QStringLiteral("color:#d08070;"));
        m_oakHint->setText(QStringLiteral("非回环地址，将被拒绝"));
    } else {
        m_oakHint->setText(QStringLiteral("仅本机回环地址 ✓"));
    }
}

void SettingsDialog::saveOakridgeConfig()
{
    bridge::OakridgeConfig c;
    c.enabled = m_oakEnabled->isChecked();
    c.baseUrl = m_oakUrl->text().trimmed();
    c.token = m_oakToken->text().trimmed();
    if (!c.baseUrl.isEmpty() && !bridge::OakridgeClient::isLoopbackUrl(c.baseUrl)) {
        QMessageBox::warning(this, QStringLiteral("地址被拒绝"),
                             QStringLiteral("只接受本机回环地址的 oakridge 接口（http://127.0.0.1:<port>、http://[::1]:<port> 或 http://localhost:<port>）。"));
        return;
    }
    QString err;
    if (!bridge::OakridgeConfig::save(c, &err)) {
        QMessageBox::warning(this, QStringLiteral("保存失败"), err);
        return;
    }
    m_oakHint->setStyleSheet(QStringLiteral("color:#50b070;"));
    m_oakHint->setText(QStringLiteral("已保存 config/oakridge.json"));
}

void SettingsDialog::loadLlm()
{
    QString err;
    const LlmSettings s = LlmSettings::load(&err);
    m_llmUrl->setText(s.baseUrl);
    m_llmModel->setText(s.model);
    m_llmKey->setText(s.apiKey);
    m_llmTemp->setValue(s.temperature);
    m_llmMaxTokens->setValue(s.maxTokens);
    refreshLlmHint();
}

void SettingsDialog::refreshLlmHint()
{
    const QString url = m_llmUrl->text().trimmed();
    if (url.isEmpty()) {
        m_llmHint->setStyleSheet(QStringLiteral("color:#7a8590;"));
        m_llmHint->setText(QStringLiteral("尚未配置。不配置的话「AI 协同」页签无法使用，"
                                         "其余功能不受影响。"));
        return;
    }

    const QString host = LlmClient::hostOf(url);

    // 端点白名单是硬约束：模型推理是一条真实的外联通道，不限制的话
    // 目标信息会从这条通道流出去。
    if (!m_kernel || !m_kernel->hasValidScope()) {
        m_llmHint->setStyleSheet(QStringLiteral("color:#c08030;"));
        m_llmHint->setText(QStringLiteral(
            "端点主机：%1\n\n当前没有有效授权范围，端点白名单为空 —— "
            "agent 不会向任何地址发送请求。先加载一份签名过的 scope。").arg(host));
        return;
    }

    const QStringList allowed = m_kernel->scope().llmEndpoints;
    if (allowed.isEmpty()) {
        m_llmHint->setStyleSheet(QStringLiteral("color:#d08070;"));
        m_llmHint->setText(QStringLiteral(
            "端点主机：%1\n\n本委托的 llm_endpoints 为空，未授权任何模型端点。\n"
            "需要在 scope 的 targets.llm_endpoints 里列出该地址并重新签发。").arg(host));
        return;
    }

    QStringList shown;
    for (const QString& a : allowed)
        shown << LlmClient::hostOf(a);

    // 用临时客户端做一次真实校验，而不是在这里重写一遍匹配逻辑 ——
    // 两处各写一套的结果一定是两边不一致。
    LlmClient probe;
    probe.setSettings([&] { LlmSettings s; s.baseUrl = url; s.model = QStringLiteral("x"); return s; }());
    probe.setAllowedEndpoints(allowed);

    QString why;
    const bool ok = probe.endpointAllowed(&why);
    m_llmHint->setStyleSheet(ok ? QStringLiteral("color:#50b070;")
                                : QStringLiteral("color:#d08070;"));
    m_llmHint->setText(ok
        ? QStringLiteral("端点主机 %1 在授权白名单内。当前白名单：%2")
              .arg(host, shown.join(QStringLiteral(", ")))
        : QStringLiteral("%1\n当前白名单：%2").arg(why, shown.join(QStringLiteral(", "))));
}

bool SettingsDialog::applyLlm()
{
    if (!m_llm)
        return true;

    LlmSettings s;
    s.baseUrl = m_llmUrl->text().trimmed();
    s.model = m_llmModel->text().trimmed();
    s.apiKey = m_llmKey->text().trimmed();
    s.temperature = m_llmTemp->value();
    s.maxTokens = m_llmMaxTokens->value();

    QString err;
    if (!LlmSettings::save(s, &err)) {
        QMessageBox::warning(this, QStringLiteral("保存失败"), err);
        return false;
    }
    m_llm->setSettings(s);
    return true;
}

// ------------------------------------------------------------------ RAG

QWidget* SettingsDialog::buildRagTab()
{
    auto* page = new QWidget(this);
    auto* layout = new QVBoxLayout(page);

    auto* intro = new QLabel(page);
    intro->setWordWrap(true);
    intro->setText(QStringLiteral(
        "知识库服务是独立进程（rag/ 目录，基于 LangChain）。\n"
        "服务未启动时应用照常工作，只是知识库相关功能不可用。\n\n"
        "清洗与入库门禁全部在服务端执行 —— 密钥脱敏、二进制载荷剥离、"
        "私网地址脱敏、以及「仅收已验证/高置信度」的门槛，都不受这里影响。"));
    layout->addWidget(intro);

    auto* form = new QFormLayout();

    m_ragUrl = new QLineEdit(page);
    m_ragUrl->setPlaceholderText(QStringLiteral("http://127.0.0.1:8899"));
    form->addRow(QStringLiteral("服务地址"), m_ragUrl);

    m_ragToken = new QLineEdit(page);
    m_ragToken->setEchoMode(QLineEdit::Password);
    m_ragToken->setPlaceholderText(QStringLiteral("留空则服务端只接受本机请求"));
    form->addRow(QStringLiteral("访问令牌"), m_ragToken);

    layout->addLayout(form);

    auto* row = new QHBoxLayout();
    auto* testButton = new QPushButton(QStringLiteral("测试连接"), page);
    row->addWidget(testButton);
    row->addStretch(1);
    layout->addLayout(row);

    m_ragStatus = new QLabel(page);
    m_ragStatus->setWordWrap(true);
    m_ragStatus->setStyleSheet(QStringLiteral("color:#7a8590;"));
    layout->addWidget(m_ragStatus);

    layout->addStretch(1);

    connect(testButton, &QPushButton::clicked, this, &SettingsDialog::testRag);

    connect(m_rag, &RagClient::healthReady, this, [this](const RagStatus& st) {
        QStringList cols;
        for (auto it = st.collections.begin(); it != st.collections.end(); ++it)
            cols << QStringLiteral("%1(%2)").arg(it.key()).arg(it.value().toInt());

        m_ragStatus->setStyleSheet(QStringLiteral("color:#50b070;"));
        m_ragStatus->setText(
            QStringLiteral("连接正常\n检索后端：%1\n鉴权：%2\ncollection：%3")
                .arg(st.backend,
                     st.authRequired ? QStringLiteral("已启用") : QStringLiteral("未启用（仅限本机）"),
                     cols.isEmpty() ? QStringLiteral("(空)") : cols.join(QStringLiteral(", "))));
    });

    connect(m_rag, &RagClient::failed, this, [this](const QString& op, const QString& error) {
        if (op != QLatin1String("health") || error.isEmpty())
            return;
        m_ragStatus->setStyleSheet(QStringLiteral("color:#d08070;"));
        m_ragStatus->setText(QStringLiteral("连接失败：%1").arg(error));
    });

    loadRag();
    return page;
}

void SettingsDialog::loadRag()
{
    QString err;
    const RagClient::Settings s = RagClient::loadSettings(&err);
    m_ragUrl->setText(s.baseUrl);
    m_ragToken->setText(s.token);

    if (!err.isEmpty()) {
        m_ragStatus->setStyleSheet(QStringLiteral("color:#c08030;"));
        m_ragStatus->setText(err);
    } else if (s.baseUrl.isEmpty()) {
        m_ragStatus->setText(QStringLiteral("尚未配置。服务启动方式见 rag/README.md。"));
    }
}

void SettingsDialog::applyRag()
{
    RagClient::Settings s;
    s.baseUrl = m_ragUrl->text().trimmed();
    s.token = m_ragToken->text().trimmed();

    QString err;
    if (!RagClient::saveSettings(s, &err)) {
        QMessageBox::warning(this, QStringLiteral("保存 RAG 配置失败"), err);
        return;
    }

    if (m_rag)
        m_rag->setEndpoint(s.baseUrl, s.token);
    m_changed = true;
}

void SettingsDialog::testRag()
{
    if (!m_rag)
        return;

    // 先按当前输入框的值试，避免用户改了没保存就点测试
    m_rag->setEndpoint(m_ragUrl->text().trimmed(), m_ragToken->text().trimmed());

    m_ragStatus->setStyleSheet(QStringLiteral("color:#7a8590;"));
    m_ragStatus->setText(QStringLiteral("正在连接…"));
    m_rag->health();
}

// ------------------------------------------------------------------ MCP

QWidget* SettingsDialog::buildMcpTab()
{
    auto* page = new QWidget(this);
    auto* layout = new QVBoxLayout(page);

    auto* intro = new QLabel(page);
    intro->setWordWrap(true);
    intro->setText(QStringLiteral(
        "MCP（Model Context Protocol）服务端配置。连接后可自动列出对方提供的工具。\n\n"
        "重要：MCP 工具背后是什么语义我们不知道，因此在指派「动作类别」之前一律不可执行。"
        "「默认动作类别」留空即表示不指派 —— 这是最安全的状态。"));
    layout->addWidget(intro);

    m_serverTable = new QTableWidget(0, 6, page);
    m_serverTable->setHorizontalHeaderLabels({
        QStringLiteral("名称"), QStringLiteral("启用"), QStringLiteral("服务地址"),
        QStringLiteral("API Key"), QStringLiteral("超时(ms)"), QStringLiteral("默认动作类别") });
    m_serverTable->horizontalHeader()->setSectionResizeMode(kColUrl, QHeaderView::Stretch);
    m_serverTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_serverTable->setColumnWidth(kColName, 120);
    m_serverTable->setColumnWidth(kColEnabled, 50);
    m_serverTable->setColumnWidth(kColKey, 140);
    m_serverTable->setColumnWidth(kColTimeout, 80);
    layout->addWidget(m_serverTable, 1);

    auto* row = new QHBoxLayout();
    auto* addButton = new QPushButton(QStringLiteral("新增"), page);
    auto* removeButton = new QPushButton(QStringLiteral("删除"), page);
    auto* testButton = new QPushButton(QStringLiteral("测试连接"), page);
    auto* discoverButton = new QPushButton(QStringLiteral("发现工具"), page);
    row->addWidget(addButton);
    row->addWidget(removeButton);
    row->addWidget(testButton);
    row->addWidget(discoverButton);
    row->addStretch(1);
    layout->addLayout(row);

    m_mcpHint = new QLabel(page);
    m_mcpHint->setWordWrap(true);
    m_mcpHint->setStyleSheet(QStringLiteral("color:#c08030;"));
    layout->addWidget(m_mcpHint);

    m_mcpStatus = new QLabel(page);
    m_mcpStatus->setWordWrap(true);
    m_mcpStatus->setStyleSheet(QStringLiteral("color:#7a8590;"));
    layout->addWidget(m_mcpStatus);

    connect(addButton, &QPushButton::clicked, this, &SettingsDialog::onAddServer);
    connect(removeButton, &QPushButton::clicked, this, &SettingsDialog::onRemoveServer);
    connect(testButton, &QPushButton::clicked, this, &SettingsDialog::onTestServer);
    connect(discoverButton, &QPushButton::clicked, this, &SettingsDialog::onDiscoverTools);

    if (m_mcp) {
        connect(m_mcp, &McpClient::initialized, this, [this](const QString& server,
                                                             const QJsonObject& info) {
            m_mcpStatus->setStyleSheet(QStringLiteral("color:#50b070;"));
            m_mcpStatus->setText(
                QStringLiteral("[%1] 连接成功：%2 %3（协议版本 %4）")
                    .arg(server,
                         info.value(QStringLiteral("serverInfo")).toObject()
                             .value(QStringLiteral("name")).toString(),
                         info.value(QStringLiteral("serverInfo")).toObject()
                             .value(QStringLiteral("version")).toString(),
                         info.value(QStringLiteral("protocolVersion")).toString()));
        });

        connect(m_mcp, &McpClient::toolsListed, this, [this](const QString& server,
                                                             const QJsonArray& tools) {
            QStringList names;
            for (const QJsonValue& v : tools)
                names << v.toObject().value(QStringLiteral("name")).toString();

            m_mcpStatus->setStyleSheet(QStringLiteral("color:#50b070;"));
            m_mcpStatus->setText(
                QStringLiteral("[%1] 发现 %2 个工具：%3\n"
                               "它们已登记为 mcp:%1:<工具名>。若未指派动作类别，控制台会拒绝执行。")
                    .arg(server)
                    .arg(tools.size())
                    .arg(names.join(QStringLiteral(", "))));
        });

        connect(m_mcp, &McpClient::failed, this, [this](const QString& server,
                                                        const QString& op,
                                                        const QString& error) {
            m_mcpStatus->setStyleSheet(QStringLiteral("color:#d08070;"));
            m_mcpStatus->setText(QStringLiteral("[%1] %2 失败：%3").arg(server, op, error));
        });
    }

    reloadServerTable();
    return page;
}

void SettingsDialog::reloadServerTable()
{
    QString err;
    m_servers = McpConfig::load(&err);
    if (!err.isEmpty()) {
        m_mcpStatus->setStyleSheet(QStringLiteral("color:#c08030;"));
        m_mcpStatus->setText(err);
    }

    m_serverTable->setRowCount(m_servers.size());
    const QStringList choices = actionChoices();

    for (int i = 0; i < m_servers.size(); ++i) {
        const McpServerConfig& c = m_servers.at(i);

        m_serverTable->setItem(i, kColName, new QTableWidgetItem(c.name));

        auto* enabled = new QTableWidgetItem;
        enabled->setCheckState(c.enabled ? Qt::Checked : Qt::Unchecked);
        m_serverTable->setItem(i, kColEnabled, enabled);

        m_serverTable->setItem(i, kColUrl, new QTableWidgetItem(c.url));
        m_serverTable->setItem(i, kColKey, new QTableWidgetItem(c.apiKey));
        m_serverTable->setItem(i, kColTimeout,
                               new QTableWidgetItem(QString::number(c.timeoutMs)));

        auto* combo = new QComboBox(m_serverTable);
        combo->addItems(choices);
        combo->setCurrentText(c.defaultActionClass);
        m_serverTable->setCellWidget(i, kColAction, combo);
    }

    refreshMcpHint();
}

void SettingsDialog::commitTableToServers()
{
    const QStringList choices = actionChoices();

    for (int i = 0; i < m_serverTable->rowCount() && i < m_servers.size(); ++i) {
        McpServerConfig& c = m_servers[i];

        if (auto* item = m_serverTable->item(i, kColName))
            c.name = item->text().trimmed();
        if (auto* item = m_serverTable->item(i, kColEnabled))
            c.enabled = (item->checkState() == Qt::Checked);
        if (auto* item = m_serverTable->item(i, kColUrl))
            c.url = item->text().trimmed();
        if (auto* item = m_serverTable->item(i, kColKey))
            c.apiKey = item->text().trimmed();
        if (auto* item = m_serverTable->item(i, kColTimeout))
            c.timeoutMs = qMax(1000, item->text().toInt());

        if (auto* combo = qobject_cast<QComboBox*>(m_serverTable->cellWidget(i, kColAction))) {
            const QString v = combo->currentText();
            c.defaultActionClass = (v == choices.first()) ? QString() : v;
        }
    }
}

void SettingsDialog::refreshMcpHint()
{
    commitTableToServers();

    int unassigned = 0;
    for (const McpServerConfig& c : m_servers) {
        if (c.enabled && c.defaultActionClass.isEmpty())
            ++unassigned;
    }

    if (unassigned > 0) {
        m_mcpHint->setText(
            QStringLiteral("有 %1 个已启用的服务端未指派默认动作类别。"
                           "它们的工具会被登记为「未声明」，内核一律拒绝执行。"
                           "这是刻意的默认：先想清楚对方工具会做什么，再给它权限。")
                .arg(unassigned));
    } else {
        m_mcpHint->clear();
    }
}

void SettingsDialog::onAddServer()
{
    commitTableToServers();
    m_servers.append(McpConfig::makeExample());
    reloadServerTable();
    m_serverTable->selectRow(m_serverTable->rowCount() - 1);
}

void SettingsDialog::onRemoveServer()
{
    const int row = m_serverTable->currentRow();
    if (row < 0)
        return;

    commitTableToServers();
    if (row < m_servers.size())
        m_servers.removeAt(row);
    reloadServerTable();
}

void SettingsDialog::onTestServer()
{
    if (!m_mcp)
        return;

    const int row = m_serverTable->currentRow();
    if (row < 0) {
        m_mcpStatus->setText(QStringLiteral("请先选中一个服务端"));
        return;
    }

    commitTableToServers();
    if (row >= m_servers.size())
        return;

    McpServerConfig c = m_servers.at(row);
    if (c.url.isEmpty()) {
        m_mcpStatus->setStyleSheet(QStringLiteral("color:#c08030;"));
        m_mcpStatus->setText(QStringLiteral("该服务端还没有填地址"));
        return;
    }

    m_mcpStatus->setStyleSheet(QStringLiteral("color:#7a8590;"));
    m_mcpStatus->setText(QStringLiteral("[%1] 正在连接…").arg(c.name));
    m_mcp->initialize(c);
}

void SettingsDialog::onDiscoverTools()
{
    if (!m_mcp)
        return;

    const int row = m_serverTable->currentRow();
    if (row < 0) {
        m_mcpStatus->setText(QStringLiteral("请先选中一个服务端"));
        return;
    }

    commitTableToServers();
    if (row >= m_servers.size())
        return;

    const McpServerConfig c = m_servers.at(row);
    if (c.url.isEmpty()) {
        m_mcpStatus->setStyleSheet(QStringLiteral("color:#c08030;"));
        m_mcpStatus->setText(QStringLiteral("该服务端还没有填地址"));
        return;
    }

    m_mcpStatus->setStyleSheet(QStringLiteral("color:#7a8590;"));
    m_mcpStatus->setText(QStringLiteral("[%1] 正在列出工具…").arg(c.name));
    m_mcp->listTools(c);
}

} // namespace pts
