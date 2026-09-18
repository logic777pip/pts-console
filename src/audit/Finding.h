#pragma once

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace pts::audit {

// 一条审计发现。
//
// confidence / verified 的语义与 skills/evidence-and-verification.md 一致：
// 工具报出来的东西默认只是线索，不等于已验证。
// 审计类工具（静态分析、依赖清单）的结论天然处在 L1-L2，
// 所以这里默认给 medium，且 verified 一律为 false —— 由人复核后改。
struct Finding
{
    QString id;            // 去重键：tool + ruleId + file + line
    QString title;
    QString category;      // 注入 / 配置 / 依赖 / 密钥 / 密码学 / 其他
    QString severity;      // 保留工具原词（HIGH/ERROR/WARNING…），不做跨工具归一
    QString confidence = QStringLiteral("medium");
    bool verified = false;

    QString tool;
    QString ruleId;
    QString file;
    int line = 0;

    QString message;
    QString remediation;
    QString evidenceRef;   // results/ 下的相对路径

    QStringList tags;
    QJsonObject raw;       // 原始条目，便于人工复核

    // 去重键
    static QString makeId(const QString& tool, const QString& ruleId,
                          const QString& file, int line)
    {
        return QStringLiteral("%1|%2|%3|%4").arg(tool, ruleId, file).arg(line);
    }
};

// 把严重度词归一到排序用的序数。仅用于展示排序，不改变原始字段。
int severityRank(const QString& severity);

// 各工具输出解析。全部按"字段缺失/类型不符都不崩"的口径写。
QVector<Finding> parseSemgrep(const QByteArray& json, const QString& tool,
                              const QString& evidenceRef);
QVector<Finding> parseBandit(const QByteArray& json, const QString& tool,
                             const QString& evidenceRef);
QVector<Finding> parseTrivy(const QByteArray& json, const QString& tool,
                            const QString& evidenceRef);
QVector<Finding> parseCheckov(const QByteArray& json, const QString& tool,
                              const QString& evidenceRef);
QVector<Finding> parseGitleaks(const QByteArray& json, const QString& tool,
                               const QString& evidenceRef);
QVector<Finding> parsePipAudit(const QByteArray& json, const QString& tool,
                               const QString& evidenceRef);

// 按 parser 名字分发。名字不认识时返回空并填 error。
QVector<Finding> parseByKind(const QString& kind, const QByteArray& json,
                             const QString& tool, const QString& evidenceRef,
                             QString* error);

// 合并去重：同一 (tool, ruleId, file, line) 只保留一条。
QVector<Finding> dedupe(const QVector<Finding>& in);

} // namespace pts::audit
