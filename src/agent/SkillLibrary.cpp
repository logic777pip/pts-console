#include "agent/SkillLibrary.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QTextStream>

namespace pts::agent {

namespace {

// 读一个 markdown 文件。读不动就返回空串 —— 技能缺失不该是致命错误。
QString readSkillFile(const QString& path, QString* error)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) {
        if (error)
            *error += QStringLiteral("无法读取技能文件 %1：%2\n").arg(path, f.errorString());
        return QString();
    }
    QTextStream in(&f);
    in.setEncoding(QStringConverter::Utf8);
    return in.readAll().trimmed();
}

// 按文件名排序，保证提示词组装顺序稳定 ——
// 顺序不稳定的提示词会让同一输入产生不同输出，那样就没法复现问题了。
QStringList sortedMarkdown(const QString& dir)
{
    QDir d(dir);
    if (!d.exists())
        return {};
    QStringList names = d.entryList({ QStringLiteral("*.md") }, QDir::Files, QDir::Name);
    return names;
}

} // namespace

void SkillLibrary::load(const QString& skillsRoot)
{
    m_byRole.clear();
    m_names.clear();
    m_sharedNames.clear();
    m_sharedBody.clear();
    m_error.clear();
    m_totalFiles = 0;
    m_root = skillsRoot;

    const QDir root(skillsRoot);
    if (!root.exists()) {
        m_error = QStringLiteral("技能目录不存在：%1").arg(skillsRoot);
        return;
    }

    // ---- 共享技能
    for (const QString& name : sortedMarkdown(skillsRoot)) {
        const QString body = readSkillFile(root.filePath(name), &m_error);
        if (body.isEmpty())
            continue;
        m_sharedNames.append(name);
        m_sharedBody += QStringLiteral("\n\n----- 技能：%1 -----\n%2").arg(name, body);
        ++m_totalFiles;
    }

    // ---- 领域技能
    const QDir agentsDir(root.filePath(QStringLiteral("agents")));
    for (AgentRole role : domainRoles()) {
        const QString dirName = agentRoleToString(role);
        const QDir roleDir(agentsDir.filePath(dirName));
        if (!roleDir.exists())
            continue;

        QString body;
        QStringList names;
        for (const QString& name : sortedMarkdown(roleDir.absolutePath())) {
            const QString text = readSkillFile(roleDir.filePath(name), &m_error);
            if (text.isEmpty())
                continue;
            body += QStringLiteral("\n\n----- 技能：%1/%2 -----\n%3").arg(dirName, name, text);
            names.append(name);
            ++m_totalFiles;
        }
        if (!names.isEmpty()) {
            m_byRole.insert(static_cast<int>(role), body);
            m_names.insert(static_cast<int>(role), names);
        }
    }

    // 总 agent 也要有技能，但它没有独立领域 —— 用共享技能 + agents/orchestrator 目录
    const QDir orchDir(agentsDir.filePath(QStringLiteral("orchestrator")));
    if (orchDir.exists()) {
        QString body;
        QStringList names;
        for (const QString& name : sortedMarkdown(orchDir.absolutePath())) {
            const QString text = readSkillFile(orchDir.filePath(name), &m_error);
            if (text.isEmpty())
                continue;
            body += QStringLiteral("\n\n----- 技能：orchestrator/%1 -----\n%2").arg(name, text);
            names.append(name);
            ++m_totalFiles;
        }
        if (!names.isEmpty()) {
            m_byRole.insert(static_cast<int>(AgentRole::Orchestrator), body);
            m_names.insert(static_cast<int>(AgentRole::Orchestrator), names);
        }
    }
}

QString SkillLibrary::forRole(AgentRole r) const
{
    QString out = m_sharedBody;
    out += m_byRole.value(static_cast<int>(r));
    return out;
}

QStringList SkillLibrary::roleSkillNames(AgentRole r) const
{
    return m_names.value(static_cast<int>(r));
}

} // namespace pts::agent
