#pragma once

#include "core/Scope.h"

#include <QHash>
#include <QJsonArray>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace pts {

enum class ToolKind { Executable, BatchScript, PowerShellScript, PythonScript, Unknown };

QString toolKindToString(ToolKind k);

struct ToolParam
{
    QString name;
    QString flag;
    QString description;
    QString defaultValue;
    bool required = false;
};

// 一个可被调用的工具。
//
// 关键字段是 action：它决定这个工具在授权内核里属于哪一档。
// 没有声明 action 的工具（action == Unknown）在内核里会被直接拒绝 ——
// 这是刻意的：必须先说清楚一个工具会做什么，它才能碰任何东西。
struct ToolDescriptor
{
    QString id;
    QString displayName;
    QString description;
    QString category;
    QString path;
    ToolKind kind = ToolKind::Unknown;
    ActionClass action = ActionClass::Unknown;
    bool needsTarget = true;
    QStringList versionArgs;
    QString version;
    QStringList examples;
    QVector<ToolParam> params;
    QString source;           // builtin | manifest:<相对路径> | undeclared
    QStringList notes;

    bool declared() const { return action != ActionClass::Unknown; }
    bool valid() const { return !id.isEmpty() && !path.isEmpty(); }
};

// 工具发现与登记。
//
// 扫描 tools/ 目录，按内置知识库匹配已知工具，并用 tool.json 清单
// 覆盖或补充未知工具。发现过程只读文件系统，不启动任何进程。
class ToolRegistry : public QObject
{
    Q_OBJECT

public:
    explicit ToolRegistry(QObject* parent = nullptr);

    // 扫描目录。返回登记到的工具数量。
    int discover(const QString& toolsDir);

    int count() const { return m_tools.size(); }
    QVector<ToolDescriptor> all() const;
    QStringList categories() const;

    const ToolDescriptor* find(const QString& id) const;

    void setVersion(const QString& id, const QString& version);

    // 登记远端 MCP 工具。
    //
    // defaultActionClass 为空时，工具的动作类别为 Unknown —— 内核一律拒绝。
    // 这是刻意的：MCP 工具背后是什么语义我们不知道，
    // 必须先由操作员说清楚它能做什么。
    int registerMcpTools(const QString& server, const QJsonArray& tools,
                         const QString& defaultActionClass, const QString& endpoint);

    // 移除某个 MCP 服务端登记的全部工具
    void removeMcpTools(const QString& server);

    // 给 AI 代理消费的工具目录（JSON）。
    // 代理拿到这份描述后提出命令，命令再经内核裁决执行。
    QByteArray describeForAgent() const;

    // 为一个未声明工具生成 tool.json 模板，返回写入路径
    QString writeManifestTemplate(const QString& id, QString* err) const;

    QString toolsDir() const { return m_toolsDir; }
    QStringList warnings() const { return m_warnings; }

signals:
    void discovered(int count);

private:
    void scanDirectory(const QString& root);
    void registerCandidate(const QString& filePath, const QString& id, ToolKind kind);
    void loadManifests(const QString& root);

    QString m_toolsDir;
    QHash<QString, ToolDescriptor> m_tools;
    QStringList m_warnings;
};

} // namespace pts
