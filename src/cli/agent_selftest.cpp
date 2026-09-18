// pts-agent-selftest —— 多 agent 框架的离线自检
//
// 只测不依赖网络的部分：端点白名单匹配、URL 解析、技能加载。
// 模型推理本身需要真实端点，不在自检范围内（那属于集成测试）。
//
// 重点在端点白名单：模型推理是一条真实的外联通道，白名单判断错了
// 就等于目标信息会流到未授权的地方。这个必须逐条验证。
//
// 退出码：0 = 全部通过；1 = 有失败

#include "agent/LlmClient.h"
#include "agent/SkillLibrary.h"
#include "core/AppPaths.h"

#include <QCoreApplication>
#include <QDir>
#include <QTextStream>

#ifdef Q_OS_WIN
#  include <windows.h>
#endif

using namespace pts;

namespace {

QTextStream& out() { static QTextStream s(stdout); return s; }

int g_pass = 0;
int g_fail = 0;

void check(bool ok, const QString& name, const QString& detail = QString())
{
    if (ok) {
        ++g_pass;
        out() << "  PASS  " << name << Qt::endl;
    } else {
        ++g_fail;
        out() << "  FAIL  " << name;
        if (!detail.isEmpty())
            out() << "  <- " << detail;
        out() << Qt::endl;
    }
}

void section(const QString& title)
{
    out() << Qt::endl << "== " << title << Qt::endl;
}

// 造一个只有 baseUrl/model 的客户端用于白名单测试
bool allowed(const QString& baseUrl, const QStringList& allowlist, QString* why = nullptr)
{
    LlmClient c;
    LlmSettings s;
    s.baseUrl = baseUrl;
    s.model = QStringLiteral("test");
    c.setSettings(s);
    c.setAllowedEndpoints(allowlist);
    return c.endpointAllowed(why);
}

void testHostOf()
{
    section(QStringLiteral("URL / host 解析"));

    struct Case { const char* in; const char* want; };

    const Case cases[] = {
        { "http://127.0.0.1:11434/v1",     "127.0.0.1" },
        { "https://api.openai.com/v1",     "api.openai.com" },
        { "http://API.Example.COM/v1",     "api.example.com" },
        { "127.0.0.1:8080",                "127.0.0.1" },
        { "localhost",                     "localhost" },
        { "localhost:1234",                "localhost" },
        { "http://[::1]:8080/v1",          "::1" },
        { "http://10.0.0.5",               "10.0.0.5" },
        { "",                              "" },
    };

    for (const Case& c : cases) {
        const QString got = LlmClient::hostOf(QString::fromLatin1(c.in));
        check(got == QString::fromLatin1(c.want),
              QStringLiteral("hostOf(\"%1\") == \"%2\"")
                  .arg(QString::fromLatin1(c.in), QString::fromLatin1(c.want)),
              QStringLiteral("实际得到 \"%1\"").arg(got));
    }
}

void testEndpointAllowlist()
{
    section(QStringLiteral("端点白名单（安全边界）"));

    QString why;

    // 空白名单必须一律拒绝 —— 这是"没授权就一个字节都不发"的底线
    check(!allowed(QStringLiteral("http://127.0.0.1:11434/v1"), {}, &why),
          QStringLiteral("白名单为空 → 拒绝"), why);

    // 精确匹配
    check(allowed(QStringLiteral("http://127.0.0.1:11434/v1"),
                  { QStringLiteral("127.0.0.1") }, &why),
          QStringLiteral("精确主机匹配 → 放行"), why);

    // 端口不参与匹配（端点白名单管的是"发到哪台机器"）
    check(allowed(QStringLiteral("http://127.0.0.1:9999/v1"),
                  { QStringLiteral("127.0.0.1:11434") }, &why),
          QStringLiteral("同主机不同端口 → 放行"), why);

    // 不同主机必须拒绝
    check(!allowed(QStringLiteral("http://evil.example.com/v1"),
                   { QStringLiteral("127.0.0.1") }, &why),
          QStringLiteral("白名单外主机 → 拒绝"), why);

    // 通配域名匹配子域
    check(allowed(QStringLiteral("https://api.example.com/v1"),
                  { QStringLiteral("*.example.com") }, &why),
          QStringLiteral("*.example.com 匹配 api.example.com → 放行"), why);

    // 通配域名不匹配裸域本身（*.example.com 不含 example.com）
    check(!allowed(QStringLiteral("https://example.com/v1"),
                   { QStringLiteral("*.example.com") }, &why),
          QStringLiteral("*.example.com 不匹配 example.com → 拒绝"), why);

    // 通配域名不能跨级匹配（*.example.com 不含 a.b.example.com）
    check(!allowed(QStringLiteral("https://a.b.example.com/v1"),
                   { QStringLiteral("*.example.com") }, &why),
          QStringLiteral("*.example.com 不匹配 a.b.example.com → 拒绝"), why);

    // 后缀相似但不是子域，必须拒绝
    check(!allowed(QStringLiteral("https://notexample.com/v1"),
                   { QStringLiteral("*.example.com") }, &why),
          QStringLiteral("*.example.com 不匹配 notexample.com → 拒绝"), why);

    // 白名单条目写成完整 URL 也要能工作
    check(allowed(QStringLiteral("http://10.0.0.5:8000/v1"),
                  { QStringLiteral("http://10.0.0.5:8000/v1") }, &why),
          QStringLiteral("白名单条目为完整 URL → 放行"), why);

    // 多条目里命中任意一条即可
    check(allowed(QStringLiteral("http://10.0.0.7/v1"),
                  { QStringLiteral("127.0.0.1"), QStringLiteral("10.0.0.7"),
                    QStringLiteral("*.corp.example") }, &why),
          QStringLiteral("多条目中命中一条 → 放行"), why);

    // 空字符串 baseUrl 必须拒绝，不能因为"主机名为空"就放行
    check(!allowed(QString(), { QStringLiteral("127.0.0.1") }, &why),
          QStringLiteral("服务地址为空 → 拒绝"), why);
}

void testSkillLibrary(const QString& skillsRoot)
{
    section(QStringLiteral("技能库"));

    agent::SkillLibrary lib;
    lib.load(skillsRoot);

    out() << "  技能根目录：" << skillsRoot << Qt::endl;
    out() << "  载入文件数：" << lib.totalFiles() << Qt::endl;

    if (!lib.error().isEmpty())
        out() << "  说明：" << lib.error() << Qt::endl;

    check(lib.totalFiles() > 0, QStringLiteral("至少载入一个技能文件"));
    check(!lib.sharedSkillNames().isEmpty(), QStringLiteral("有共享技能"));

    // 每个领域 agent 都该有自己的技能 —— 这是"领域专精"的载体，
    // 缺了就退化成通用 agent 了。
    for (agent::AgentRole role : agent::domainRoles()) {
        const QString body = lib.forRole(role);
        const bool hasRoleSpecific = !lib.roleSkillNames(role).isEmpty();
        check(hasRoleSpecific && !body.isEmpty(),
              QStringLiteral("领域 %1 有专属技能").arg(agent::agentRoleToString(role)),
              hasRoleSpecific ? QStringLiteral("技能正文为空")
                              : QStringLiteral("没有找到 skills/agents/%1/ 下的技能文件")
                                    .arg(agent::agentRoleToString(role)));
    }

    check(!lib.forRole(agent::AgentRole::Orchestrator).isEmpty(),
          QStringLiteral("总控有技能"));

    // 领域技能应当只出现在对应领域里，不能串台
    const QString webBody = lib.forRole(agent::AgentRole::Web);
    const QString cloudBody = lib.forRole(agent::AgentRole::Cloud);
    check(!webBody.contains(QStringLiteral("云态势")) || webBody == cloudBody,
          QStringLiteral("Web 领域提示词里不混入云态势技能"));

    // 目录不存在时应降级而不是崩
    agent::SkillLibrary empty;
    empty.load(skillsRoot + QStringLiteral("/__no_such_dir__"));
    check(empty.totalFiles() == 0 && !empty.error().isEmpty(),
          QStringLiteral("技能目录不存在 → 降级为空且给出说明"));
}

} // namespace

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);

#ifdef Q_OS_WIN
    SetConsoleOutputCP(CP_UTF8);
#endif

    out() << "==========================================================" << Qt::endl;
    out() << "  多 agent 框架自检" << Qt::endl;
    out() << "==========================================================" << Qt::endl;

    testHostOf();
    testEndpointAllowlist();

    const QString skillsRoot =
        QDir(AppPaths::appDir()).filePath(QStringLiteral("skills"));
    testSkillLibrary(skillsRoot);

    out() << Qt::endl << "----------------------------------------------------------" << Qt::endl;
    out() << "  通过 " << g_pass << "   失败 " << g_fail << Qt::endl;
    out() << "----------------------------------------------------------" << Qt::endl;

    return g_fail == 0 ? 0 : 1;
}
