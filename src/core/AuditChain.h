#pragma once

#include <QDateTime>
#include <QString>
#include <QVector>

namespace pts {

struct AuditRecord
{
    quint64 seq = 0;
    QDateTime ts;
    QString actor;
    QString decision;     // allow | deny | needs_approval | approved | rejected
                          // | scope_loaded | scope_rejected | read_only
                          // | kill_switch_engaged | kill_switch_released | token_consumed
    QString target;
    QString action;
    QString tool;
    QString argsHash;
    QString scopeRef;
    QString rule;
    QString reason;
    bool approvalRequired = false;
    QString approvedBy;
    QDateTime approvedAt;
    QString prevHash;
    QString hash;
};

// 哈希链式追加日志。
// 每条记录含前一条的哈希，任一条被改动都会导致后续全链校验失败。
// 文件只追加，不轮转、不删除。
class AuditChain
{
public:
    bool open(const QString& filePath, QString* err);
    bool append(AuditRecord& rec, QString* err);

    // 从创世块重算校验全链
    bool verify(QString* err, quint64* firstBadSeq = nullptr) const;

    quint64 lastSeq() const { return m_lastSeq; }
    QString lastHash() const { return m_lastHash; }
    QString filePath() const { return m_path; }

    QVector<AuditRecord> tail(int n) const;

private:
    QByteArray serializeForHash(const AuditRecord& rec) const;

    // 从文件尾部重新读出真实的 lastSeq / lastHash。
    // 内存里的缓存可能已过期（同进程里存在多个 Kernel 对象，或者
    // 另一个实例往同一个文件里追加过）。用过期的值算 prevHash 会直接写断链。
    void refreshTail();

    QString m_path;
    QString m_lastHash;
    quint64 m_lastSeq = 0;
};

} // namespace pts
