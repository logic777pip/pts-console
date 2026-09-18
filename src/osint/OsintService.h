#pragma once

#include <QObject>
#include <QString>
#include <QStringList>

class QNetworkAccessManager;

namespace pts {

struct RdapInfo
{
    bool ok = false;
    QString query;
    QString handle;
    QString name;
    QStringList status;
    QStringList nameservers;
    QStringList events;    // "registration: 2010-01-01T00:00:00Z"
    QStringList entities;
    QString error;
};

struct DnsRecords
{
    bool ok = false;
    QString host;
    QStringList a;
    QStringList aaaa;
    QStringList mx;
    QStringList ns;
    QStringList txt;
    QStringList cname;
    QStringList ptr;
    QString error;
};

struct GeoInfo
{
    bool ok = false;
    QString ip;
    QString country;
    QString region;
    QString city;
    QString isp;
    QString org;
    QString asn;
    QString timezone;
    double lat = 0.0;
    double lon = 0.0;
    QString error;
};

struct CtEntry
{
    QString commonName;
    QString issuer;
    QString notBefore;
    QString notAfter;
};

struct CtResult
{
    bool ok = false;
    QString domain;
    QStringList subdomains;   // 去重后的子域
    QList<CtEntry> entries;
    QString error;
};

// 公开数据源查询。
//
// 这里的请求全部只针对第三方公开数据库（RDAP / DNS / CT 日志 / 地理库），
// 不向评估目标发送任何流量 —— 因此在内核中归类为 OsintLookup，
// 在只读模式下同样可用。
class OsintService : public QObject
{
    Q_OBJECT

public:
    explicit OsintService(QObject* parent = nullptr);

    void lookupRdap(const QString& query);   // 域名或 IP
    void lookupDns(const QString& host);
    void lookupGeo(const QString& ip);
    void lookupCt(const QString& domain);

signals:
    void rdapReady(const RdapInfo& info);
    void dnsReady(const DnsRecords& rec);
    void geoReady(const GeoInfo& info);
    void ctReady(const CtResult& result);

private:
    void rdapForDomain(const QString& domain);
    void rdapForIp(const QString& ip);

    QNetworkAccessManager* m_net = nullptr;
};

} // namespace pts
