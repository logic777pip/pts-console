#pragma once

#include "agent/AgentTypes.h"

#include <QHash>
#include <QString>
#include <QStringList>

namespace pts::agent {

// 技能库。
//
// 每个 agent 的系统提示由三部分组成：
//   1. 共享技能（skills/*.md）        —— 所有 agent 都受的约束
//   2. 领域技能（skills/agents/<role>/*.md）—— 只给这个 agent
//   3. 运行时上下文（当前 scope、工具目录）—— 由 Agent 自己拼
//
// 技能写成 markdown 文件而不是硬编码字符串，有两个原因：
//   · 调行为不用重编译，也不用手改 C++
//   · 操作员能自己加一条"我们单位不接受 X 做法"，改完即生效
// 代价是提示词可能被文件系统改掉，所以技能的来源目录要在界面上可见。
class SkillLibrary
{
public:
    // 扫描技能根目录（通常是 <appDir>/skills）。
    // 目录不存在时静默降级为空技能，而不是让 agent 起不来 ——
    // 没有技能只是提示词弱一点，不该让整个功能不可用。
    void load(const QString& skillsRoot);

    QString forRole(AgentRole r) const;
    QStringList sharedSkillNames() const { return m_sharedNames; }
    QStringList roleSkillNames(AgentRole r) const;
    int totalFiles() const { return m_totalFiles; }
    QString root() const { return m_root; }
    QString error() const { return m_error; }

private:
    QHash<int, QString> m_byRole;        // role -> 拼接好的正文
    QHash<int, QStringList> m_names;     // role -> 该领域的技能文件名
    QStringList m_sharedNames;
    QString m_sharedBody;
    QString m_root;
    QString m_error;
    int m_totalFiles = 0;
};

} // namespace pts::agent
