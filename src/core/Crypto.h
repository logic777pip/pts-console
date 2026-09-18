#pragma once

#include <QByteArray>
#include <QString>

// 自包含 SHA-256 / HMAC-SHA256。
// 不依赖 OpenSSL：便携包要实现"拷贝文件夹即用"，少一个 DLL 就少一类现场故障。
namespace pts::crypto {

QByteArray sha256(const QByteArray& data);
QByteArray hmacSha256(const QByteArray& key, const QByteArray& data);

QString toHex(const QByteArray& bytes);
QByteArray fromHex(const QString& hex);

// 定长比较，避免按字节短路泄露信息
bool constantTimeEquals(const QByteArray& a, const QByteArray& b);

} // namespace pts::crypto
