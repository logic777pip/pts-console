#pragma once

#include "core/Scope.h"
#include "tools/ToolRegistry.h"

#include <QString>
#include <QStringList>

namespace pts {

struct ParsedCommand
{
    bool ok = false;
    QString error;

    QString toolId;
    QString toolPath;
    QStringList args;

    QStringList targets;          // 从参数里提取到的目标候选
    QStringList targetListFlags;  // 用到了外部目标清单文件的选项
    QStringList skippedHostLike;  // 像域名但被保守跳过的 token（用于报错提示）

    ActionClass action = ActionClass::Unknown;
    bool needsTarget = false;
};

// 把一行命令解析成可交给内核裁决的请求。
//
// 设计原则是 fail closed：
//   · 认不出工具 -> 拒绝
//   · 工具未声明动作类别 -> 拒绝
//   · 需要目标却提取不到目标 -> 拒绝
//   · 用了外部目标清单文件（内容无法校验）-> 拒绝
class CommandParser
{
public:
    explicit CommandParser(const ToolRegistry* registry);

    ParsedCommand parse(const QString& commandLine) const;

    // 按 shell 习惯切分（支持单双引号）
    static QStringList tokenize(const QString& line);

    // 从参数里挑出目标候选。
    //
    // 口径（偏保守，宁可误拒不可放过）：
    //   · IP / CIDR / URL 没有歧义，一律当作目标，无论前面是不是选项。
    //     早期版本把"选项后面的 token"一律当成选项的值跳过，结果
    //     `nmap -sV 8.8.8.8 10.20.30.15` 会漏掉 8.8.8.8 并放行 —— 真实的越权路径。
    //   · 主机名与输出文件名长得一样（report.txt / hashes.json），
    //     只在它没有紧跟选项时才当作目标；被跳过的会在报错里点名。
    //   · `--` 之后的内容不再做任何跳过。
    static QStringList extractTargets(const QStringList& args, QStringList* skippedHostLike = nullptr);

    // 需要读外部文件才能知道全部目标的选项 —— 这些一律拒绝
    static QStringList targetListFlags();

private:
    const ToolRegistry* m_registry = nullptr;
};

} // namespace pts
