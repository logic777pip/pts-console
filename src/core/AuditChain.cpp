#include "core/AuditChain.h"

#include "core/Crypto.h"

#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>

namespace pts {

namespace {
const QString kGenesis = QStringLiteral("0000000000000000000000000000000000000000000000000000000000000000");
const QString kFieldSep = QStringLiteral("\x1f");
} // namespace

QByteArray AuditChain::serializeForHash(const AuditRecord& rec) const
{
    // 固定字段顺序，缺失字段用空串占位，保证哈希可复算
    const QStringList parts = {
        QString::number(rec.seq),
        rec.ts.toString(Qt::ISODateWithMs),
        rec.actor,
        rec.decision,
        rec.target,
        rec.action,
        rec.tool,
        rec.argsHash,
        rec.scopeRef,
        rec.rule,
        rec.reason,
        rec.approvalRequired ? QStringLiteral("1") : QStringLiteral("0"),
        rec.approvedBy,
        rec.approvedAt.isValid() ? rec.approvedAt.toString(Qt::ISODateWithMs) : QString(),
        rec.prevHash,
    };
    return parts.join(kFieldSep).toUtf8();
}

bool AuditChain::open(const QString& filePath, QString* err)
{
    m_path = filePath;

    QFile f(m_path);
    if (!f.exists()) {
        if (!f.open(QIODevice::WriteOnly)) {
            if (err) *err = QStringLiteral("无法创建审计文件: %1").arg(f.errorString());
            return false;
        }
        f.close();
        m_lastSeq = 0;
        m_lastHash = kGenesis;
        return true;
    }

    refreshTail();
    return true;
}

void AuditChain::refreshTail()
{
    m_lastSeq = 0;
    m_lastHash = kGenesis;

    QFile f(m_path);
    if (!f.exists() || !f.open(QIODevice::ReadOnly))
        return;

    const qint64 size = f.size();
    if (size == 0) {
        f.close();
        return;
    }

    // 只读文件尾部：长周期评估里审计日志会很长，每次追加都全量扫描不划算。
    constexpr qint64 kTailBytes = 64 * 1024;
    const qint64 start = qMax<qint64>(0, size - kTailBytes);
    f.seek(start);
    QByteArray tail = f.readAll();
    f.close();

    if (start > 0) {
        // 起始位置可能落在某条记录中间，丢掉第一段残行
        const int nl = tail.indexOf('\n');
        if (nl < 0)
            return;   // 尾部 64KB 内没有完整行：异常，保持创世状态
        tail = tail.mid(nl + 1);
    }

    const QList<QByteArray> lines = tail.split('\n');
    for (int i = lines.size() - 1; i >= 0; --i) {
        const QByteArray& line = lines.at(i);
        if (line.trimmed().isEmpty())
            continue;

        const QJsonObject o = QJsonDocument::fromJson(line).object();
        if (o.isEmpty())
            continue;

        m_lastSeq = static_cast<quint64>(o.value(QStringLiteral("seq")).toDouble());
        m_lastHash = o.value(QStringLiteral("hash")).toString();
        return;
    }
}

bool AuditChain::append(AuditRecord& rec, QString* err)
{
    if (m_path.isEmpty()) {
        if (err) *err = QStringLiteral("审计链未初始化");
        return false;
    }

    // 追加前先对齐文件真实尾部，否则多写者场景下 prevHash 会算错
    refreshTail();

    rec.seq = m_lastSeq + 1;
    if (!rec.ts.isValid())
        rec.ts = QDateTime::currentDateTime();
    rec.prevHash = m_lastHash;

    const QByteArray material = serializeForHash(rec);
    rec.hash = crypto::toHex(crypto::sha256(material));

    QJsonObject o;
    o[QStringLiteral("seq")]              = static_cast<double>(rec.seq);
    o[QStringLiteral("ts")]               = rec.ts.toString(Qt::ISODateWithMs);
    o[QStringLiteral("actor")]            = rec.actor;
    o[QStringLiteral("decision")]         = rec.decision;
    o[QStringLiteral("target")]           = rec.target;
    o[QStringLiteral("action")]           = rec.action;
    o[QStringLiteral("tool")]             = rec.tool;
    o[QStringLiteral("args_sha256")]      = rec.argsHash;
    o[QStringLiteral("scope_ref")]        = rec.scopeRef;
    o[QStringLiteral("rule")]             = rec.rule;
    o[QStringLiteral("reason")]           = rec.reason;
    o[QStringLiteral("approval_required")]= rec.approvalRequired;
    o[QStringLiteral("approved_by")]      = rec.approvedBy;
    o[QStringLiteral("approved_at")]      = rec.approvedAt.isValid()
                                                ? rec.approvedAt.toString(Qt::ISODateWithMs)
                                                : QString();
    o[QStringLiteral("prev_hash")]        = rec.prevHash;
    o[QStringLiteral("hash")]             = rec.hash;

    QFile f(m_path);
    if (!f.open(QIODevice::Append)) {
        if (err) *err = QStringLiteral("审计写入失败: %1").arg(f.errorString());
        return false;
    }
    QByteArray line = QJsonDocument(o).toJson(QJsonDocument::Compact);
    line.append('\n');
    const qint64 written = f.write(line);
    f.flush();
    f.close();

    if (written != line.size()) {
        if (err) *err = QStringLiteral("审计写入不完整");
        return false;
    }

    m_lastSeq = rec.seq;
    m_lastHash = rec.hash;
    return true;
}

bool AuditChain::verify(QString* err, quint64* firstBadSeq) const
{
    QFile f(m_path);
    if (!f.exists())
        return true;
    if (!f.open(QIODevice::ReadOnly)) {
        if (err) *err = QStringLiteral("无法读取审计文件: %1").arg(f.errorString());
        return false;
    }
    const QList<QByteArray> lines = f.readAll().split('\n');
    f.close();

    QString prev = kGenesis;
    quint64 expectedSeq = 0;

    AuditChain probe;
    probe.m_path = m_path;

    for (const QByteArray& line : lines) {
        if (line.trimmed().isEmpty())
            continue;

        QJsonParseError pe{};
        const QJsonDocument doc = QJsonDocument::fromJson(line, &pe);
        if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
            if (err) *err = QStringLiteral("审计记录不是合法 JSON，无法校验");
            if (firstBadSeq) *firstBadSeq = expectedSeq + 1;
            return false;
        }
        const QJsonObject o = doc.object();

        AuditRecord r;
        r.seq              = static_cast<quint64>(o.value(QStringLiteral("seq")).toDouble());
        r.ts               = QDateTime::fromString(o.value(QStringLiteral("ts")).toString(), Qt::ISODateWithMs);
        r.actor            = o.value(QStringLiteral("actor")).toString();
        r.decision         = o.value(QStringLiteral("decision")).toString();
        r.target           = o.value(QStringLiteral("target")).toString();
        r.action           = o.value(QStringLiteral("action")).toString();
        r.tool             = o.value(QStringLiteral("tool")).toString();
        r.argsHash         = o.value(QStringLiteral("args_sha256")).toString();
        r.scopeRef         = o.value(QStringLiteral("scope_ref")).toString();
        r.rule             = o.value(QStringLiteral("rule")).toString();
        r.reason           = o.value(QStringLiteral("reason")).toString();
        r.approvalRequired = o.value(QStringLiteral("approval_required")).toBool();
        r.approvedBy       = o.value(QStringLiteral("approved_by")).toString();
        r.approvedAt       = QDateTime::fromString(o.value(QStringLiteral("approved_at")).toString(), Qt::ISODateWithMs);
        r.prevHash         = o.value(QStringLiteral("prev_hash")).toString();
        r.hash             = o.value(QStringLiteral("hash")).toString();

        if (r.seq != expectedSeq + 1) {
            if (err) *err = QStringLiteral("审计序号不连续，期望 %1 实际 %2").arg(expectedSeq + 1).arg(r.seq);
            if (firstBadSeq) *firstBadSeq = r.seq;
            return false;
        }
        if (r.prevHash != prev) {
            if (err) *err = QStringLiteral("审计链在序号 %1 处断开").arg(r.seq);
            if (firstBadSeq) *firstBadSeq = r.seq;
            return false;
        }

        const QByteArray material = probe.serializeForHash(r);
        const QString recomputed = crypto::toHex(crypto::sha256(material));
        if (recomputed != r.hash) {
            if (err) *err = QStringLiteral("审计记录 %1 内容被修改（哈希不符）").arg(r.seq);
            if (firstBadSeq) *firstBadSeq = r.seq;
            return false;
        }

        prev = r.hash;
        expectedSeq = r.seq;
    }

    return true;
}

QVector<AuditRecord> AuditChain::tail(int n) const
{
    QVector<AuditRecord> out;
    QFile f(m_path);
    if (!f.open(QIODevice::ReadOnly))
        return out;

    const QList<QByteArray> lines = f.readAll().split('\n');
    f.close();

    QVector<QJsonObject> objs;
    for (const QByteArray& line : lines) {
        if (line.trimmed().isEmpty())
            continue;
        objs.append(QJsonDocument::fromJson(line).object());
    }

    const int start = qMax(0, objs.size() - n);
    for (int i = start; i < objs.size(); ++i) {
        const QJsonObject& o = objs.at(i);
        AuditRecord r;
        r.seq              = static_cast<quint64>(o.value(QStringLiteral("seq")).toDouble());
        r.ts               = QDateTime::fromString(o.value(QStringLiteral("ts")).toString(), Qt::ISODateWithMs);
        r.actor            = o.value(QStringLiteral("actor")).toString();
        r.decision         = o.value(QStringLiteral("decision")).toString();
        r.target           = o.value(QStringLiteral("target")).toString();
        r.action           = o.value(QStringLiteral("action")).toString();
        r.tool             = o.value(QStringLiteral("tool")).toString();
        r.argsHash         = o.value(QStringLiteral("args_sha256")).toString();
        r.scopeRef         = o.value(QStringLiteral("scope_ref")).toString();
        r.rule             = o.value(QStringLiteral("rule")).toString();
        r.reason           = o.value(QStringLiteral("reason")).toString();
        r.approvalRequired = o.value(QStringLiteral("approval_required")).toBool();
        r.approvedBy       = o.value(QStringLiteral("approved_by")).toString();
        r.approvedAt       = QDateTime::fromString(o.value(QStringLiteral("approved_at")).toString(), Qt::ISODateWithMs);
        r.prevHash         = o.value(QStringLiteral("prev_hash")).toString();
        r.hash             = o.value(QStringLiteral("hash")).toString();
        out.append(r);
    }
    return out;
}

} // namespace pts
