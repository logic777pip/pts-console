#include "ui/OsintPanel.h"

#include "core/Kernel.h"
#include "osint/OsintService.h"

#include <QComboBox>
#include <QDateTime>
#include <QFont>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTextEdit>
#include <QVBoxLayout>

namespace pts {

namespace {

const char* kKinds[] = { "RDAP (域名/IP 注册)", "DNS 记录", "地理定位 (IP)", "CT 日志 (子域枚举)" };

} // namespace

OsintPanel::OsintPanel(Kernel* kernel, QWidget* parent)
    : QWidget(parent)
    , m_kernel(kernel)
    , m_service(new OsintService(this))
{
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(8, 8, 8, 8);

    auto* header = new QLabel(QStringLiteral("OSINT 情报查询（公开数据源，不接触目标）"));
    header->setStyleSheet(QStringLiteral("font-weight:600;"));
    layout->addWidget(header);

    auto* row = new QHBoxLayout();

    m_kind = new QComboBox(this);
    for (const char* k : kKinds)
        m_kind->addItem(QString::fromUtf8(k));
    m_kind->setMinimumWidth(180);
    row->addWidget(m_kind);

    m_input = new QLineEdit(this);
    m_input->setPlaceholderText(QStringLiteral("域名 / IP，例如 example.com 或 203.0.113.10"));
    row->addWidget(m_input, 1);

    m_runButton = new QPushButton(QStringLiteral("查询"), this);
    row->addWidget(m_runButton);

    auto* clearButton = new QPushButton(QStringLiteral("清空"), this);
    row->addWidget(clearButton);

    layout->addLayout(row);

    m_output = new QTextEdit(this);
    m_output->setReadOnly(true);
    QFont mono(QStringLiteral("Consolas"));
    mono.setStyleHint(QFont::Monospace);
    mono.setPointSize(9);
    m_output->setFont(mono);
    m_output->setLineWrapMode(QTextEdit::NoWrap);
    layout->addWidget(m_output, 1);

    connect(m_runButton, &QPushButton::clicked, this, &OsintPanel::runQuery);
    connect(m_input, &QLineEdit::returnPressed, this, &OsintPanel::runQuery);
    connect(clearButton, &QPushButton::clicked, this, &OsintPanel::clearOutput);

    // ---- 结果回填 ----

    connect(m_service, &OsintService::rdapReady, this, [this](const RdapInfo& info) {
        if (!info.ok) {
            appendLine(QStringLiteral("[RDAP] 失败: %1").arg(info.error));
            return;
        }
        appendLine(QStringLiteral("[RDAP] %1").arg(info.query));
        appendLine(QStringLiteral("  handle      : %1").arg(info.handle));
        appendLine(QStringLiteral("  name        : %1").arg(info.name));
        appendLine(QStringLiteral("  状态        : %1").arg(info.status.join(QStringLiteral(", "))));
        appendLine(QStringLiteral("  NS          : %1").arg(info.nameservers.join(QStringLiteral(", "))));
        for (const QString& e : info.events)
            appendLine(QStringLiteral("  事件        : %1").arg(e));
        for (const QString& e : info.entities)
            appendLine(QStringLiteral("  实体        : %1").arg(e));
        appendLine(QString());
    });

    connect(m_service, &OsintService::dnsReady, this, [this](const DnsRecords& rec) {
        if (!rec.ok) {
            appendLine(QStringLiteral("[DNS] %1 失败: %2").arg(rec.host, rec.error));
            return;
        }
        appendLine(QStringLiteral("[DNS] %1").arg(rec.host));
        auto dump = [this](const QString& label, const QStringList& values) {
            if (!values.isEmpty())
                appendLine(QStringLiteral("  %1 %2").arg(label, -8).arg(values.join(QStringLiteral(", "))));
        };
        dump(QStringLiteral("A"), rec.a);
        dump(QStringLiteral("AAAA"), rec.aaaa);
        dump(QStringLiteral("CNAME"), rec.cname);
        dump(QStringLiteral("MX"), rec.mx);
        dump(QStringLiteral("NS"), rec.ns);
        dump(QStringLiteral("TXT"), rec.txt);
        appendLine(QString());
    });

    connect(m_service, &OsintService::geoReady, this, [this](const GeoInfo& info) {
        if (!info.ok) {
            appendLine(QStringLiteral("[GEO] %1 失败: %2").arg(info.ip, info.error));
            return;
        }
        appendLine(QStringLiteral("[GEO] %1").arg(info.ip));
        appendLine(QStringLiteral("  国家/地区   : %1 %2 %3").arg(info.country, info.region, info.city));
        appendLine(QStringLiteral("  ISP / 组织  : %1 / %2").arg(info.isp, info.org));
        appendLine(QStringLiteral("  ASN         : %1").arg(info.asn));
        appendLine(QStringLiteral("  时区        : %1").arg(info.timezone));
        appendLine(QStringLiteral("  坐标        : %1, %2").arg(info.lat, 0, 'f', 5).arg(info.lon, 0, 'f', 5));
        appendLine(QString());

        emit located(info.lat, info.lon, QStringLiteral("%1  %2").arg(info.ip, info.city));
    });

    connect(m_service, &OsintService::ctReady, this, [this](const CtResult& result) {
        if (!result.ok) {
            appendLine(QStringLiteral("[CT] %1 失败: %2").arg(result.domain, result.error));
            return;
        }
        appendLine(QStringLiteral("[CT] %1 —— %2 个子域，%3 条证书")
                       .arg(result.domain)
                       .arg(result.subdomains.size())
                       .arg(result.entries.size()));
        appendLine(QStringLiteral("  注意：CT 日志中的子域是历史签发记录，"
                                  "其中可能有已下线或有通配符保护的，不一定可达。"));
        for (const QString& s : result.subdomains)
            appendLine(QStringLiteral("  %1").arg(s));
        appendLine(QString());
    });
}

void OsintPanel::appendLine(const QString& text)
{
    m_output->append(text);
}

void OsintPanel::clearOutput()
{
    m_output->clear();
}

void OsintPanel::runQuery()
{
    const QString target = m_input->text().trimmed();
    if (target.isEmpty())
        return;

    if (!m_kernel) {
        appendLine(QStringLiteral("[内核] 未接入授权内核，拒绝执行"));
        return;
    }

    // 即便只是公开数据查询，也走一遍内核 —— 保证审计链完整
    ActionRequest req;
    req.target = target;
    req.action = ActionClass::OsintLookup;
    req.tool = QStringLiteral("osint");

    const Decision d = m_kernel->request(req);
    if (d.kind != Decision::Allow) {
        appendLine(QStringLiteral("[内核] 查询被拒绝：%1（规则 %2）").arg(d.reason, d.rule));
        appendLine(QString());
        return;
    }

    appendLine(QStringLiteral("--- %1  查询 %2 ---")
                   .arg(QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss")), target));

    switch (m_kind->currentIndex()) {
    case 0: m_service->lookupRdap(target); break;
    case 1: m_service->lookupDns(target); break;
    case 2: m_service->lookupGeo(target); break;
    case 3: m_service->lookupCt(target); break;
    default: break;
    }
}

} // namespace pts
