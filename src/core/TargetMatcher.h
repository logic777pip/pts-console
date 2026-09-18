#pragma once

#include <QHostAddress>
#include <QString>

namespace pts {

enum class TargetKind { Invalid, IpAddress, Cidr, Domain, Url };

struct ParsedTarget {
    TargetKind kind = TargetKind::Invalid;
    QString raw;
    QString error;

    QHostAddress address; // IpAddress
    QString cidr;         // Cidr
    QString host;         // Domain / Url
    QString scheme;       // Url
    int port = 0;         // Url，0 表示未指定
};

// 解析目标字符串。支持 1.2.3.4 / 1.2.3.0/24 / 2001:db8::/32 / example.com / https://host:port/path
ParsedTarget parseTarget(const QString& raw);

// 归一化后的 IP 网段，用于 CIDR 之间的精确关系判定。
struct IpRange
{
    bool valid = false;
    bool v6 = false;
    int prefix = 0;
    QByteArray net;   // 主机位已清 0 的网络地址（4 或 16 字节）
};

// 解析 CIDR。失败时 valid=false。
IpRange parseCidr(const QString& cidr, QString* err = nullptr);

// outer 是否完整包含 inner。
// 注意：这不是 cidrContains() 的推广 —— cidrContains() 判断的是
// "某个地址是否落在网段内"，而这里判断的是"两个网段的包含关系"。
// 两者混用会导致越权：范围是 /24、目标是 /16 时，只检查网络地址
// 会得出"在范围内"的错误结论，而实际扫描面积大 256 倍。
bool cidrContainsRange(const IpRange& outer, const IpRange& inner);

// 两个网段是否有任何重叠。
bool cidrOverlaps(const IpRange& a, const IpRange& b);

// 地址是否落在 CIDR 内。cidr 非法时返回 false 并填 err。
bool cidrContains(const QString& cidr, const QHostAddress& addr, QString* err = nullptr);

// 域名模式匹配。
//   精确     : "app.example.com" 只匹配自身
//   通配     : "*.test.example.com" 匹配 "a.test.example.com"，
//              不匹配 "test.example.com"，也不匹配 "a.b.test.example.com"
// 大小写不敏感；末尾点号归一化。
bool domainMatches(const QString& pattern, const QString& host);

// 归一化主机名：小写、去尾点
QString normalizeHost(const QString& host);

} // namespace pts
