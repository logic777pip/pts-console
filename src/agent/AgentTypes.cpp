#include "agent/AgentTypes.h"

namespace pts::agent {

QString agentRoleToString(AgentRole r)
{
    switch (r) {
    case AgentRole::Orchestrator: return QStringLiteral("orchestrator");
    case AgentRole::Recon:        return QStringLiteral("recon");
    case AgentRole::Network:      return QStringLiteral("network");
    case AgentRole::Web:          return QStringLiteral("web");
    case AgentRole::CodeAudit:    return QStringLiteral("code_audit");
    case AgentRole::Cloud:        return QStringLiteral("cloud");
    case AgentRole::Threat:       return QStringLiteral("threat");
    }
    return QStringLiteral("unknown");
}

QString agentRoleLabel(AgentRole r)
{
    switch (r) {
    case AgentRole::Orchestrator: return QStringLiteral("总控");
    case AgentRole::Recon:        return QStringLiteral("情报侦察");
    case AgentRole::Network:      return QStringLiteral("网络服务");
    case AgentRole::Web:          return QStringLiteral("Web 应用");
    case AgentRole::CodeAudit:    return QStringLiteral("代码审计");
    case AgentRole::Cloud:        return QStringLiteral("云态势");
    case AgentRole::Threat:       return QStringLiteral("威胁建模");
    }
    return QStringLiteral("未知");
}

AgentRole agentRoleFromString(const QString& s)
{
    const QString t = s.trimmed().toLower();
    if (t == QLatin1String("orchestrator")) return AgentRole::Orchestrator;
    if (t == QLatin1String("recon"))        return AgentRole::Recon;
    if (t == QLatin1String("network"))      return AgentRole::Network;
    if (t == QLatin1String("web"))          return AgentRole::Web;
    if (t == QLatin1String("code_audit") || t == QLatin1String("codeaudit"))
        return AgentRole::CodeAudit;
    if (t == QLatin1String("cloud"))        return AgentRole::Cloud;
    if (t == QLatin1String("threat"))       return AgentRole::Threat;
    return AgentRole::Recon;   // 未知领域退到最保守的情报侦察
}

QVector<AgentRole> domainRoles()
{
    return { AgentRole::Recon, AgentRole::Network, AgentRole::Web,
             AgentRole::CodeAudit, AgentRole::Cloud, AgentRole::Threat };
}

} // namespace pts::agent
