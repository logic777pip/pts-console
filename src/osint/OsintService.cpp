#include "osint/OsintService.h"

#include <QDnsLookup>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QSet>
#include <QSharedPointer>
#include <QUrl>
#include <QUrlQuery>

namespace pts {

namespace {

constexpr const char* kUserAgent = "pts-console/0.1 (authorized-assessment; osint)";

QNetworkRequest makeRequest(const QUrl& url)
{
    QNetworkRequest r(url);
    r.setHeader(QNetworkRequest::UserAgentHeader, QString::fromLatin1(kUserAgent));
    r.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
                   QNetworkRequest::NoLessSafeRedirectPolicy);
    r.setTransferTimeout(15000);
    return r;
}

bool looksLikeIp(const QString& s)
{
    QHostAddress a(s);
    return !a.isNull();
}

} // namespace

OsintService::OsintService(QObject* parent)
    : QObject(parent)
    , m_net(new QNetworkAccessManager(this))
{
}

// ------------------------------------------------------------------ RDAP

void OsintService::lookupRdap(const QString& query)
{
    if (looksLikeIp(query))
        rdapForIp(query);
    else
        rdapForDomain(query);
}

void OsintService::rdapForDomain(const QString& domain)
{
    const QUrl url(QStringLiteral("https://rdap.org/domain/") + domain);

    QNetworkReply* reply = m_net->get(makeRequest(url));
    connect(reply, &QNetworkReply::finished, this, [this, reply, domain] {
        reply->deleteLater();

        RdapInfo info;
        info.query = domain;

        if (reply->error() != QNetworkReply::NoError) {
            info.error = reply->errorString();
            emit rdapReady(info);
            return;
        }

        const QJsonObject o = QJsonDocument::fromJson(reply->readAll()).object();
        if (o.isEmpty()) {
            info.error = QStringLiteral("RDAP 返回空对象或非 JSON");
            emit rdapReady(info);
            return;
        }

        info.ok = true;
        info.handle = o.value(QStringLiteral("handle")).toString();
        info.name = o.value(QStringLiteral("ldhName")).toString();

        for (const QJsonValue& v : o.value(QStringLiteral("status")).toArray())
            info.status.append(v.toString());

        for (const QJsonValue& v : o.value(QStringLiteral("nameservers")).toArray()) {
            const QString ns = v.toObject().value(QStringLiteral("ldhName")).toString();
            if (!ns.isEmpty())
                info.nameservers.append(ns.toLower());
        }

        for (const QJsonValue& v : o.value(QStringLiteral("events")).toArray()) {
            const QJsonObject e = v.toObject();
            info.events.append(QStringLiteral("%1: %2")
                                   .arg(e.value(QStringLiteral("eventAction")).toString(),
                                        e.value(QStringLiteral("eventDate")).toString()));
        }

        for (const QJsonValue& v : o.value(QStringLiteral("entities")).toArray()) {
            const QJsonObject e = v.toObject();
            QString label = e.value(QStringLiteral("handle")).toString();
            const QJsonArray roles = e.value(QStringLiteral("roles")).toArray();
            QStringList roleNames;
            for (const QJsonValue& r : roles)
                roleNames.append(r.toString());
            if (!roleNames.isEmpty())
                label += QStringLiteral(" [") + roleNames.join(QLatin1Char(',')) + QLatin1Char(']');
            if (!label.isEmpty())
                info.entities.append(label);
        }

        emit rdapReady(info);
    });
}

void OsintService::rdapForIp(const QString& ip)
{
    const QUrl url(QStringLiteral("https://rdap.org/ip/") + ip);

    QNetworkReply* reply = m_net->get(makeRequest(url));
    connect(reply, &QNetworkReply::finished, this, [this, reply, ip] {
        reply->deleteLater();

        RdapInfo info;
        info.query = ip;

        if (reply->error() != QNetworkReply::NoError) {
            info.error = reply->errorString();
            emit rdapReady(info);
            return;
        }

        const QJsonObject o = QJsonDocument::fromJson(reply->readAll()).object();
        if (o.isEmpty()) {
            info.error = QStringLiteral("RDAP 返回空对象或非 JSON");
            emit rdapReady(info);
            return;
        }

        info.ok = true;
        info.handle = o.value(QStringLiteral("handle")).toString();
        info.name = o.value(QStringLiteral("name")).toString();
        if (info.name.isEmpty())
            info.name = o.value(QStringLiteral("startAddress")).toString()
                + QStringLiteral(" - ")
                + o.value(QStringLiteral("endAddress")).toString();

        for (const QJsonValue& v : o.value(QStringLiteral("status")).toArray())
            info.status.append(v.toString());

        for (const QJsonValue& v : o.value(QStringLiteral("events")).toArray()) {
            const QJsonObject e = v.toObject();
            info.events.append(QStringLiteral("%1: %2")
                                   .arg(e.value(QStringLiteral("eventAction")).toString(),
                                        e.value(QStringLiteral("eventDate")).toString()));
        }

        emit rdapReady(info);
    });
}

// ------------------------------------------------------------------ DNS

void OsintService::lookupDns(const QString& host)
{
    DnsRecords rec;
    rec.host = host;

    // Qt 的 QDnsLookup 一次只查一种类型，这里并发发起后统一聚合
    auto state = QSharedPointer<DnsRecords>::create();
    state->host = host;

    const QList<QDnsLookup::Type> types = {
        QDnsLookup::A, QDnsLookup::AAAA, QDnsLookup::MX, QDnsLookup::NS,
        QDnsLookup::TXT, QDnsLookup::CNAME
    };

    auto remaining = QSharedPointer<int>::create(types.size());
    // 共享收集错误，否则每个 lambda 各持一份副本，去重会失效
    auto errors = QSharedPointer<QStringList>::create();

    for (QDnsLookup::Type type : types) {
        auto* lookup = new QDnsLookup(this);
        lookup->setType(type);
        lookup->setName(host);

        connect(lookup, &QDnsLookup::finished, this,
                [this, lookup, type, state, remaining, errors]() mutable {
            if (lookup->error() == QDnsLookup::NoError) {
                switch (type) {
                case QDnsLookup::A:
                    for (const QDnsHostAddressRecord& r : lookup->hostAddressRecords())
                        state->a.append(r.value().toString());
                    break;
                case QDnsLookup::AAAA:
                    for (const QDnsHostAddressRecord& r : lookup->hostAddressRecords())
                        state->aaaa.append(r.value().toString());
                    break;
                case QDnsLookup::MX:
                    for (const QDnsMailExchangeRecord& r : lookup->mailExchangeRecords())
                        state->mx.append(QStringLiteral("%1 (prio %2)")
                                             .arg(r.exchange()).arg(r.preference()));
                    break;
                case QDnsLookup::NS:
                    for (const QDnsDomainNameRecord& r : lookup->nameServerRecords())
                        state->ns.append(r.value());
                    break;
                case QDnsLookup::TXT:
                    for (const QDnsTextRecord& r : lookup->textRecords()) {
                        QStringList parts;
                        for (const QByteArray& v : r.values())
                            parts.append(QString::fromUtf8(v));
                        state->txt.append(parts.join(QString()));
                    }
                    break;
                case QDnsLookup::CNAME:
                    for (const QDnsDomainNameRecord& r : lookup->canonicalNameRecords())
                        state->cname.append(r.value());
                    break;
                default:
                    break;
                }
            } else if (!errors->contains(lookup->errorString())) {
                errors->append(lookup->errorString());
            }

            lookup->deleteLater();
            if (--(*remaining) == 0) {
                state->ok = !(state->a.isEmpty() && state->aaaa.isEmpty()
                              && state->mx.isEmpty() && state->ns.isEmpty()
                              && state->txt.isEmpty() && state->cname.isEmpty());
                if (!state->ok)
                    state->error = errors->isEmpty()
                        ? QStringLiteral("无记录返回")
                        : errors->join(QStringLiteral("; "));
                emit dnsReady(*state);
            }
        });

        lookup->lookup();
    }
}

// ------------------------------------------------------------------ 地理定位

void OsintService::lookupGeo(const QString& ip)
{
    QUrl url(QStringLiteral("http://ip-api.com/json/") + ip);
    QUrlQuery q;
    q.addQueryItem(QStringLiteral("fields"),
                   QStringLiteral("status,message,country,regionName,city,lat,lon,isp,org,as,timezone"));
    url.setQuery(q);

    QNetworkReply* reply = m_net->get(makeRequest(url));
    connect(reply, &QNetworkReply::finished, this, [this, reply, ip] {
        reply->deleteLater();

        GeoInfo info;
        info.ip = ip;

        if (reply->error() != QNetworkReply::NoError) {
            info.error = reply->errorString();
            emit geoReady(info);
            return;
        }

        const QJsonObject o = QJsonDocument::fromJson(reply->readAll()).object();
        if (o.value(QStringLiteral("status")).toString() != QLatin1String("success")) {
            info.error = o.value(QStringLiteral("message")).toString();
            if (info.error.isEmpty())
                info.error = QStringLiteral("查询未成功");
            emit geoReady(info);
            return;
        }

        info.ok = true;
        info.country = o.value(QStringLiteral("country")).toString();
        info.region = o.value(QStringLiteral("regionName")).toString();
        info.city = o.value(QStringLiteral("city")).toString();
        info.isp = o.value(QStringLiteral("isp")).toString();
        info.org = o.value(QStringLiteral("org")).toString();
        info.asn = o.value(QStringLiteral("as")).toString();
        info.timezone = o.value(QStringLiteral("timezone")).toString();
        info.lat = o.value(QStringLiteral("lat")).toDouble();
        info.lon = o.value(QStringLiteral("lon")).toDouble();

        emit geoReady(info);
    });
}

// ------------------------------------------------------------------ CT 日志

void OsintService::lookupCt(const QString& domain)
{
    QUrl url(QStringLiteral("https://crt.sh/"));
    QUrlQuery q;
    q.addQueryItem(QStringLiteral("q"), QStringLiteral("%.") + domain);
    q.addQueryItem(QStringLiteral("output"), QStringLiteral("json"));
    url.setQuery(q);

    QNetworkReply* reply = m_net->get(makeRequest(url));
    connect(reply, &QNetworkReply::finished, this, [this, reply, domain] {
        reply->deleteLater();

        CtResult result;
        result.domain = domain;

        if (reply->error() != QNetworkReply::NoError) {
            result.error = reply->errorString();
            emit ctReady(result);
            return;
        }

        const QByteArray body = reply->readAll();
        QJsonParseError pe{};
        const QJsonDocument doc = QJsonDocument::fromJson(body, &pe);
        if (pe.error != QJsonParseError::NoError || !doc.isArray()) {
            result.error = QStringLiteral("crt.sh 返回非 JSON 数组（可能被限流）");
            emit ctReady(result);
            return;
        }

        result.ok = true;
        QSet<QString> seen;
        for (const QJsonValue& v : doc.array()) {
            const QJsonObject o = v.toObject();
            const QString nameValue = o.value(QStringLiteral("name_value")).toString();

            for (const QString& line : nameValue.split(QLatin1Char('\n'))) {
                QString sub = line.trimmed().toLower();
                if (sub.startsWith(QLatin1String("*.")))
                    sub = sub.mid(2);
                if (sub.isEmpty() || sub.contains(QLatin1Char(' ')))
                    continue;
                if (!seen.contains(sub)) {
                    seen.insert(sub);
                    result.subdomains.append(sub);
                }
            }

            CtEntry e;
            e.commonName = o.value(QStringLiteral("common_name")).toString();
            e.issuer = o.value(QStringLiteral("issuer_name")).toString();
            e.notBefore = o.value(QStringLiteral("not_before")).toString();
            e.notAfter = o.value(QStringLiteral("not_after")).toString();
            result.entries.append(e);
        }

        result.subdomains.sort();
        emit ctReady(result);
    });
}

} // namespace pts
