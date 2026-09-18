#include "core/Crypto.h"

#include <cstring>

namespace pts::crypto {
namespace {

constexpr quint32 K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcFu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

inline quint32 rotr(quint32 x, int n) { return (x >> n) | (x << (32 - n)); }
inline quint32 ch(quint32 x, quint32 y, quint32 z) { return (x & y) ^ (~x & z); }
inline quint32 maj(quint32 x, quint32 y, quint32 z) { return (x & y) ^ (x & z) ^ (y & z); }
inline quint32 bsig0(quint32 x) { return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22); }
inline quint32 bsig1(quint32 x) { return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25); }
inline quint32 ssig0(quint32 x) { return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3); }
inline quint32 ssig1(quint32 x) { return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10); }

class Sha256
{
public:
    Sha256()
    {
        m_h[0] = 0x6a09e667u; m_h[1] = 0xbb67ae85u; m_h[2] = 0x3c6ef372u; m_h[3] = 0xa54ff53au;
        m_h[4] = 0x510e527fu; m_h[5] = 0x9b05688cu; m_h[6] = 0x1f83d9abu; m_h[7] = 0x5be0cd19u;
    }

    void update(const quint8* data, size_t len)
    {
        m_totalBits += static_cast<quint64>(len) * 8u;
        for (size_t i = 0; i < len; ++i) {
            m_buf[m_bufLen++] = data[i];
            if (m_bufLen == 64) {
                transform(m_buf);
                m_bufLen = 0;
            }
        }
    }

    QByteArray finalize()
    {
        const quint64 bits = m_totalBits;

        const quint8 pad = 0x80;
        update(&pad, 1);
        const quint8 zero = 0x00;
        while (m_bufLen != 56)
            update(&zero, 1);

        quint8 lenBytes[8];
        for (int i = 0; i < 8; ++i)
            lenBytes[i] = static_cast<quint8>((bits >> (56 - 8 * i)) & 0xffu);
        update(lenBytes, 8);

        QByteArray out(32, '\0');
        for (int i = 0; i < 8; ++i) {
            out[i * 4 + 0] = static_cast<char>((m_h[i] >> 24) & 0xffu);
            out[i * 4 + 1] = static_cast<char>((m_h[i] >> 16) & 0xffu);
            out[i * 4 + 2] = static_cast<char>((m_h[i] >> 8) & 0xffu);
            out[i * 4 + 3] = static_cast<char>(m_h[i] & 0xffu);
        }
        return out;
    }

private:
    void transform(const quint8* p)
    {
        quint32 w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<quint32>(p[i * 4 + 0]) << 24)
                 | (static_cast<quint32>(p[i * 4 + 1]) << 16)
                 | (static_cast<quint32>(p[i * 4 + 2]) << 8)
                 | static_cast<quint32>(p[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i)
            w[i] = ssig1(w[i - 2]) + w[i - 7] + ssig0(w[i - 15]) + w[i - 16];

        quint32 a = m_h[0], b = m_h[1], c = m_h[2], d = m_h[3];
        quint32 e = m_h[4], f = m_h[5], g = m_h[6], h = m_h[7];

        for (int i = 0; i < 64; ++i) {
            const quint32 t1 = h + bsig1(e) + ch(e, f, g) + K[i] + w[i];
            const quint32 t2 = bsig0(a) + maj(a, b, c);
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }

        m_h[0] += a; m_h[1] += b; m_h[2] += c; m_h[3] += d;
        m_h[4] += e; m_h[5] += f; m_h[6] += g; m_h[7] += h;
    }

    quint32 m_h[8]{};
    quint64 m_totalBits = 0;
    quint8 m_buf[64]{};
    size_t m_bufLen = 0;
};

} // namespace

QByteArray sha256(const QByteArray& data)
{
    Sha256 s;
    s.update(reinterpret_cast<const quint8*>(data.constData()), static_cast<size_t>(data.size()));
    return s.finalize();
}

QByteArray hmacSha256(const QByteArray& key, const QByteArray& data)
{
    QByteArray k = key;
    if (k.size() > 64)
        k = sha256(k);
    k = k.leftJustified(64, '\0', true);

    QByteArray ipad(64, '\0');
    QByteArray opad(64, '\0');
    for (int i = 0; i < 64; ++i) {
        ipad[i] = static_cast<char>(static_cast<quint8>(k[i]) ^ 0x36);
        opad[i] = static_cast<char>(static_cast<quint8>(k[i]) ^ 0x5c);
    }

    QByteArray inner = ipad;
    inner.append(data);
    const QByteArray innerHash = sha256(inner);

    QByteArray outer = opad;
    outer.append(innerHash);
    return sha256(outer);
}

QString toHex(const QByteArray& bytes)
{
    return QString::fromLatin1(bytes.toHex());
}

QByteArray fromHex(const QString& hex)
{
    return QByteArray::fromHex(hex.toLatin1());
}

bool constantTimeEquals(const QByteArray& a, const QByteArray& b)
{
    if (a.size() != b.size())
        return false;
    quint8 diff = 0;
    for (int i = 0; i < a.size(); ++i)
        diff |= static_cast<quint8>(a[i]) ^ static_cast<quint8>(b[i]);
    return diff == 0;
}

} // namespace pts::crypto
