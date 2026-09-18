#include "core/TargetMatcher.h"

#include <QUrl>

namespace pts {

QString normalizeHost(const QString& host)
{
    QString h = host.trimmed().toLower();
    while (h.endsWith(QLatin1Char('.')))
        h.chop(1);
    return h;
}

namespace {

void applyMask(QByteArray& b, int prefix)
{
    for (int i = 0; i < b.size(); ++i) {
        const int bits = prefix - i * 8;
        quint8 mask = 0x00;
        if (bits >= 8)
            mask = 0xff;
        else if (bits > 0)
            mask = static_cast<quint8>(0xff << (8 - bits));
        b[i] = static_cast<char>(static_cast<quint8>(b[i]) & mask);
    }
}

// 两个地址的前 prefix 位是否完全相同
bool prefixEqual(const QByteArray& a, const QByteArray& b, int prefix)
{
    const int n = qMin(a.size(), b.size());
    for (int i = 0; i < n; ++i) {
        const int bits = prefix - i * 8;
        if (bits <= 0)
            break;
        const quint8 mask = (bits >= 8) ? 0xff : static_cast<quint8>(0xff << (8 - bits));
        if ((static_cast<quint8>(a[i]) & mask) != (static_cast<quint8>(b[i]) & mask))
            return false;
    }
    return true;
}

} // namespace

IpRange parseCidr(const QString& cidr, QString* err)
{
    IpRange r;
    const QString spec = cidr.trimmed();
    const int slash = spec.indexOf(QLatin1Char('/'));
    if (slash <= 0) {
        if (err) *err = QStringLiteral("CIDR 缺少前缀长度: %1").arg(spec);
        return r;
    }

    const QHostAddress base(spec.left(slash));
    if (base.isNull()) {
        if (err) *err = QStringLiteral("CIDR 地址非法: %1").arg(spec.left(slash));
        return r;
    }

    bool ok = false;
    const int prefix = spec.mid(slash + 1).toInt(&ok);
    if (!ok) {
        if (err) *err = QStringLiteral("CIDR 前缀长度非法: %1").arg(spec);
        return r;
    }

    r.v6 = (base.protocol() == QAbstractSocket::IPv6Protocol);
    const int maxPrefix = r.v6 ? 128 : 32;
    if (prefix < 0 || prefix > maxPrefix) {
        if (err) *err = QStringLiteral("CIDR 前缀长度越界: %1").arg(spec);
        return r;
    }

    r.prefix = prefix;
    if (r.v6) {
        const Q_IPV6ADDR a = base.toIPv6Address();
        r.net = QByteArray(reinterpret_cast<const char*>(a.c), 16);
    } else {
        const quint32 v = base.toIPv4Address();
        r.net.resize(4);
        r.net[0] = static_cast<char>((v >> 24) & 0xffu);
        r.net[1] = static_cast<char>((v >> 16) & 0xffu);
        r.net[2] = static_cast<char>((v >> 8) & 0xffu);
        r.net[3] = static_cast<char>(v & 0xffu);
    }

    // 清掉主机位：让后续比较不受写法差异影响（如 10.0.0.5/8 与 10.0.0.0/8 等价）
    applyMask(r.net, r.prefix);
    r.valid = true;
    return r;
}

bool cidrContainsRange(const IpRange& outer, const IpRange& inner)
{
    if (!outer.valid || !inner.valid)
        return false;
    if (outer.v6 != inner.v6)
        return false;
    // inner 的前缀必须不短于 outer，否则 inner 一定比 outer 大
    if (inner.prefix < outer.prefix)
        return false;
    return prefixEqual(inner.net, outer.net, outer.prefix);
}

bool cidrOverlaps(const IpRange& a, const IpRange& b)
{
    if (!a.valid || !b.valid)
        return false;
    if (a.v6 != b.v6)
        return false;
    // 两个网段重叠 等价于 它们在较短前缀下的网络地址相同
    const int p = qMin(a.prefix, b.prefix);
    return prefixEqual(a.net, b.net, p);
}

bool cidrContains(const QString& cidr, const QHostAddress& addr, QString* err)
{
    const QString spec = cidr.trimmed();
    const int slash = spec.indexOf(QLatin1Char('/'));
    if (slash <= 0) {
        if (err) *err = QStringLiteral("CIDR 缺少前缀长度: %1").arg(spec);
        return false;
    }

    const QString addrPart = spec.left(slash);
    bool ok = false;
    const int prefix = spec.mid(slash + 1).toInt(&ok);
    if (!ok) {
        if (err) *err = QStringLiteral("CIDR 前缀长度非法: %1").arg(spec);
        return false;
    }

    QHostAddress base(addrPart);
    if (base.isNull()) {
        if (err) *err = QStringLiteral("CIDR 地址非法: %1").arg(addrPart);
        return false;
    }

    // 两侧协议族必须一致，否则直接不匹配
    const bool baseV4 = (base.protocol() == QAbstractSocket::IPv4Protocol);
    const bool addrV4 = (addr.protocol() == QAbstractSocket::IPv4Protocol);
    if (baseV4 != addrV4)
        return false;

    if (baseV4) {
        if (prefix < 0 || prefix > 32) {
            if (err) *err = QStringLiteral("IPv4 前缀长度越界: %1").arg(prefix);
            return false;
        }
        const quint32 mask = (prefix == 0) ? 0u : (0xffffffffu << (32 - prefix));
        return (base.toIPv4Address() & mask) == (addr.toIPv4Address() & mask);
    }

    if (prefix < 0 || prefix > 128) {
        if (err) *err = QStringLiteral("IPv6 前缀长度越界: %1").arg(prefix);
        return false;
    }

    const Q_IPV6ADDR b = base.toIPv6Address();
    const Q_IPV6ADDR a = addr.toIPv6Address();
    int bitsLeft = prefix;
    for (int i = 0; i < 16 && bitsLeft > 0; ++i) {
        const int take = qMin(8, bitsLeft);
        const quint8 mask = static_cast<quint8>(0xff << (8 - take));
        if ((b[i] & mask) != (a[i] & mask))
            return false;
        bitsLeft -= take;
    }
    return true;
}

bool domainMatches(const QString& pattern, const QString& host)
{
    const QString p = normalizeHost(pattern);
    const QString h = normalizeHost(host);
    if (p.isEmpty() || h.isEmpty())
        return false;

    if (!p.startsWith(QLatin1String("*.")))
        return p == h;

    // 通配符只覆盖一级子域
    const QString suffix = p.mid(2);
    if (!h.endsWith(QLatin1Char('.') + suffix))
        return false;

    const QString label = h.left(h.size() - suffix.size() - 1);
    return !label.isEmpty() && !label.contains(QLatin1Char('.'));
}

ParsedTarget parseTarget(const QString& raw)
{
    ParsedTarget t;
    t.raw = raw.trimmed();
    if (t.raw.isEmpty()) {
        t.error = QStringLiteral("目标为空");
        return t;
    }

    // 带协议的 URL
    if (t.raw.contains(QLatin1String("://"))) {
        const QUrl url(t.raw);
        if (!url.isValid() || url.host().isEmpty()) {
            t.error = QStringLiteral("URL 非法: %1").arg(t.raw);
            return t;
        }
        t.kind = TargetKind::Url;
        t.scheme = url.scheme().toLower();
        t.host = normalizeHost(url.host());
        t.port = url.port(-1);
        return t;
    }

    // CIDR
    if (t.raw.contains(QLatin1Char('/'))) {
        const QString addrPart = t.raw.left(t.raw.indexOf(QLatin1Char('/')));
        if (!QHostAddress(addrPart).isNull()) {
            t.kind = TargetKind::Cidr;
            t.cidr = t.raw;
            return t;
        }
        t.error = QStringLiteral("CIDR 非法: %1").arg(t.raw);
        return t;
    }

    // 裸地址（含 IPv6 字面量）
    QHostAddress addr(t.raw);
    if (!addr.isNull()) {
        t.kind = TargetKind::IpAddress;
        t.address = addr;
        return t;
    }

    // 主机名
    if (t.raw.contains(QLatin1Char('.')) || t.raw.compare(QLatin1String("localhost")) == 0) {
        t.kind = TargetKind::Domain;
        t.host = normalizeHost(t.raw);
        return t;
    }

    t.error = QStringLiteral("无法识别的目标: %1").arg(t.raw);
    return t;
}

} // namespace pts
