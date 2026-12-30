// pts-modelctl —— llama.cpp 模型模块管理（模块化导入）
//
// 用法：
//   pts-modelctl --list                                列出已导入的模型模块
//   pts-modelctl --import <file.gguf> [--name N] [--ctx 8192] [--ngl 99] [--port 8080]
//                                     [--base-url URL] [--served-name M] [--api-key K]
//                                     [--notes TEXT]
//   pts-modelctl --use <module-id>                     设为当前模型（写 config/llm.json）
//   pts-modelctl --remove <module-id>                  移除模块（只删 models/<id>/，不删 GGUF）
//   pts-modelctl --active                              当前激活的模块
//   pts-modelctl --selftest                            离线自检
//
// 模块 = <appDir>/models/<id>/model.json（只读描述 + GGUF 文件头校验）。
// 本工具不解析权重、不执行任何程序；激活只写 config/llm.json 的 base_url/model/api_key。

#include "agent/LlmClient.h"
#include "agent/ModelRegistry.h"
#include "core/AppPaths.h"
#include "core/Console.h"

#include <QCommandLineParser>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QTemporaryDir>
#include <QTextStream>

#ifdef Q_OS_WIN
#  include <windows.h>
#endif

using namespace pts;

namespace {

using pts::console::out;
using pts::console::err;

int fail(const QString& msg)
{
    err() << "错误: " << msg << Qt::endl;
    return 2;
}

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

bool writeBytes(const QString& path, const QByteArray& data)
{
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate))
        return false;
    f.write(data);
    f.close();
    return true;
}

int cmdList()
{
    QString errStr;
    const QVector<ModelModule> mods = ModelRegistry::scan(&errStr);
    const QString active = ModelRegistry::activeId();
    out() << "模型模块目录: " << ModelRegistry::modulesDir() << Qt::endl;
    if (mods.isEmpty()) {
        out() << "  （还没有模块。用 --import <file.gguf> 导入）" << Qt::endl;
        return 0;
    }
    const LlmSettings s = LlmSettings::load();
    out() << "当前 config/llm.json: base_url=" << s.baseUrl << "  model=" << s.model << Qt::endl;
    for (const ModelModule& m : mods) {
        QString state = m.ggufPresent ? (m.ggufValid ? QStringLiteral("GGUF v%1").arg(m.ggufVersion)
                                                      : QStringLiteral("GGUF 校验失败"))
                                      : QStringLiteral("GGUF 缺失");
        out() << (m.id == active ? "  * " : "    ") << m.id
              << "  name=" << m.name
              << "  [" << state << "]"
              << "  base_url=" << m.effectiveBaseUrl()
              << "  model=" << m.effectiveServedName()
              << "  ctx=" << m.ctx << " ngl=" << m.ngl << Qt::endl;
        out() << "        gguf=" << m.ggufPath << Qt::endl;
    }
    if (!errStr.isEmpty())
        err() << "提示: " << errStr << Qt::endl;
    return 0;
}

int cmdImport(const QString& path, const QCommandLineParser& p)
{
    QString id;
    QString errStr;
    if (!ModelRegistry::importGguf(path,
                                   p.value(QStringLiteral("name")),
                                   p.value(QStringLiteral("ctx")).toInt() > 0 ? p.value(QStringLiteral("ctx")).toInt() : 8192,
                                   p.isSet(QStringLiteral("ngl")) ? p.value(QStringLiteral("ngl")).toInt() : 99,
                                   p.value(QStringLiteral("port")).toInt() > 0 ? p.value(QStringLiteral("port")).toInt() : 8080,
                                   p.value(QStringLiteral("base-url")),
                                   p.value(QStringLiteral("served-name")),
                                   p.value(QStringLiteral("api-key")),
                                   p.value(QStringLiteral("notes")),
                                   &id, &errStr)) {
        return fail(errStr);
    }
    out() << "已导入模块: " << id << "  (" << QDir(ModelRegistry::modulesDir()).filePath(id + "/model.json") << ")" << Qt::endl;
    out() << "用 --use " << id << " 设为当前模型。" << Qt::endl;
    return 0;
}

int selftest()
{
    QTemporaryDir tmp;
    if (!tmp.isValid())
        return fail(QStringLiteral("无法创建临时目录"));
    AppPaths::setAppDirOverride(tmp.path());

    const QString gguf = QDir(tmp.path()).filePath(QStringLiteral("qwen2.5-14b-instruct-q4_k_m.gguf"));
    QByteArray bytes("GGUF", 4);
    bytes.append(char(3)); bytes.append(char(0)); bytes.append(char(0)); bytes.append(char(0)); // version 3 LE
    bytes.append(QByteArray(64, '\0'));
    writeBytes(gguf, bytes);

    const QString fake = QDir(tmp.path()).filePath(QStringLiteral("not-a-model.gguf"));
    writeBytes(fake, "this is not gguf");

    out() << "== llm.json 初始" << Qt::endl;
    {
        LlmSettings s = LlmSettings::load();
        check(s.baseUrl.isEmpty() && s.model.isEmpty(), QStringLiteral("初始无 llm.json → 空配置"));
    }

    out() << "== 导入校验" << Qt::endl;
    {
        QString id, e;
        check(!ModelRegistry::importGguf(fake, QStringLiteral("x"), 4096, 99, 8080, {}, {}, {}, {}, &id, &e),
              QStringLiteral("非 GGUF 文件被拒绝"), e);
        check(e.contains(QStringLiteral("GGUF")), QStringLiteral("拒绝原因说明不是 GGUF"), e);
        check(!ModelRegistry::importGguf(QDir(tmp.path()).filePath(QStringLiteral("missing.gguf")),
                                         QStringLiteral("x"), 4096, 99, 8080, {}, {}, {}, {}, &id, &e),
              QStringLiteral("不存在的文件被拒绝"));
        check(!ModelRegistry::importGguf(gguf, QStringLiteral("x"), 0, 99, 8080, {}, {}, {}, {}, &id, &e),
              QStringLiteral("非法 ctx 被拒绝"));
        check(!ModelRegistry::importGguf(gguf, QStringLiteral("x"), 4096, 99, 0, {}, {}, {}, {}, &id, &e),
              QStringLiteral("非法 port 被拒绝"));
    }

    out() << "== 导入 / 扫描 / 激活" << Qt::endl;
    QString id;
    {
        QString e;
        check(ModelRegistry::importGguf(gguf, QStringLiteral("Qwen2.5-14B Instruct"), 8192, 99, 8081,
                                        QString(), QString(), QString(), QStringLiteral("selftest"),
                                        &id, &e),
              QStringLiteral("合法 GGUF 导入成功"), e);
        check(id == QStringLiteral("qwen2.5-14b-instruct"), QStringLiteral("模块 id = slug(名称)"), id);
        check(QFileInfo::exists(QDir(tmp.path()).filePath(QStringLiteral("models/%1/model.json").arg(id))),
              QStringLiteral("models/<id>/model.json 已生成"));

        QString scanErr;
        const QVector<ModelModule> mods = ModelRegistry::scan(&scanErr);
        check(mods.size() == 1, QStringLiteral("scan 发现 1 个模块"), QString::number(mods.size()));
        if (mods.size() == 1) {
            const ModelModule& m = mods.first();
            check(m.ggufPresent && m.ggufValid && m.ggufVersion == 3, QStringLiteral("GGUF 头校验通过（v3）"));
            check(m.effectiveBaseUrl() == QStringLiteral("http://127.0.0.1:8081/v1"),
                  QStringLiteral("base_url 由 port 推导"), m.effectiveBaseUrl());
            check(m.effectiveServedName() == QStringLiteral("qwen2.5-14b-instruct-q4_k_m"),
                  QStringLiteral("served model 缺省取 GGUF 文件名"), m.effectiveServedName());
            check(m.ctx == 8192 && m.ngl == 99, QStringLiteral("ctx/ngl 落盘正确"));
        }

        QString e2;
        check(ModelRegistry::activate(id, &e2), QStringLiteral("activate 成功"), e2);
        const LlmSettings s = LlmSettings::load();
        check(s.baseUrl == QStringLiteral("http://127.0.0.1:8081/v1")
                  && s.model == QStringLiteral("qwen2.5-14b-instruct-q4_k_m"),
              QStringLiteral("config/llm.json 已写入 base_url + model"),
              s.baseUrl + QStringLiteral(" | ") + s.model);
        check(ModelRegistry::activeId() == id, QStringLiteral("activeId 反查到当前模块"));
        check(!ModelRegistry::activate(QStringLiteral("no-such-module"), &e2),
              QStringLiteral("激活不存在的模块被拒绝"));
    }

    // 覆盖导入（同名覆盖）+ 自定义 base_url/served_name
    {
        QString e;
        QString id2;
        ModelRegistry::importGguf(gguf, QStringLiteral("Qwen2.5-14B Instruct"), 4096, 99, 8082,
                                  QStringLiteral("http://127.0.0.1:9000/v1"), QStringLiteral("custom"),
                                  QString(), QString(), &id2, &e);
        const QVector<ModelModule> mods = ModelRegistry::scan(&e);
        check(mods.size() == 1 && mods.first().ctx == 4096, QStringLiteral("同名导入覆盖旧模块"));
        if (!mods.isEmpty()) {
            check(mods.first().effectiveBaseUrl() == QStringLiteral("http://127.0.0.1:9000/v1"),
                  QStringLiteral("自定义 base_url 优先生效"));
            check(mods.first().effectiveServedName() == QStringLiteral("custom"),
                  QStringLiteral("自定义 served_name 优先生效"));
        }
    }

    out() << "== 移除" << Qt::endl;
    {
        QString e;
        check(!ModelRegistry::removeModule(QStringLiteral("../etc"), &e), QStringLiteral("路径穿越的模块 id 被拒绝"));
        check(ModelRegistry::removeModule(id, &e), QStringLiteral("移除模块成功"), e);
        check(ModelRegistry::scan().isEmpty(), QStringLiteral("移除后 scan 为空"));
        check(QFileInfo::exists(gguf), QStringLiteral("移除模块不删除源 GGUF 文件"));
    }

    out() << Qt::endl << "pts-modelctl selftest: " << g_pass << "/" << (g_pass + g_fail) << " passed" << Qt::endl;
    return g_fail == 0 ? 0 : 1;
}

} // namespace

int main(int argc, char** argv)
{
#ifdef Q_OS_WIN
    pts::console::initUtf8();
#endif
    QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("pts-modelctl"));
    AppPaths::initialize();

    QCommandLineParser p;
    p.setApplicationDescription(QStringLiteral("PTS Console llama.cpp 模型模块管理（模块化导入）"));
    p.addHelpOption();
    p.addOption({QStringLiteral("list"), QStringLiteral("列出模型模块")});
    p.addOption({QStringLiteral("import"), QStringLiteral("导入 GGUF 为模块"), QStringLiteral("file")});
    p.addOption({QStringLiteral("use"), QStringLiteral("设为当前模型（写 config/llm.json）"), QStringLiteral("id")});
    p.addOption({QStringLiteral("remove"), QStringLiteral("移除模块（不删 GGUF）"), QStringLiteral("id")});
    p.addOption({QStringLiteral("active"), QStringLiteral("显示当前激活的模块")});
    p.addOption({QStringLiteral("selftest"), QStringLiteral("离线自检")});
    p.addOption({QStringLiteral("name"), QStringLiteral("模块展示名"), QStringLiteral("name")});
    p.addOption({QStringLiteral("ctx"), QStringLiteral("上下文长度"), QStringLiteral("n")});
    p.addOption({QStringLiteral("ngl"), QStringLiteral("GPU 层数"), QStringLiteral("n")});
    p.addOption({QStringLiteral("port"), QStringLiteral("llama-server 端口"), QStringLiteral("n")});
    p.addOption({QStringLiteral("base-url"), QStringLiteral("OpenAI 兼容端点（覆盖由 port 推导）"), QStringLiteral("url")});
    p.addOption({QStringLiteral("served-name"), QStringLiteral("请求体里的 model 字段"), QStringLiteral("name")});
    p.addOption({QStringLiteral("api-key"), QStringLiteral("API Key（本地模型留空）"), QStringLiteral("key")});
    p.addOption({QStringLiteral("notes"), QStringLiteral("备注"), QStringLiteral("text")});
    
    {
        const int rc = pts::console::parseCommon(p);
        if (rc >= 0)
            return rc;
    }

    if (p.isSet(QStringLiteral("selftest")))
        return selftest();
    if (p.isSet(QStringLiteral("list")))
        return cmdList();
    if (p.isSet(QStringLiteral("import")))
        return cmdImport(p.value(QStringLiteral("import")), p);
    if (p.isSet(QStringLiteral("use"))) {
        QString e;
        if (!ModelRegistry::activate(p.value(QStringLiteral("use")), &e))
            return fail(e);
        const LlmSettings s = LlmSettings::load();
        out() << "已激活: base_url=" << s.baseUrl << "  model=" << s.model << Qt::endl;
        out() << "提示: 端点主机仍需在 scope 的 targets.llm_endpoints 白名单内，agent 才会发请求。" << Qt::endl;
        return 0;
    }
    if (p.isSet(QStringLiteral("remove"))) {
        QString e;
        if (!ModelRegistry::removeModule(p.value(QStringLiteral("remove")), &e))
            return fail(e);
        out() << "已移除模块。" << Qt::endl;
        return 0;
    }
    if (p.isSet(QStringLiteral("active"))) {
        const QString a = ModelRegistry::activeId();
        out() << (a.isEmpty() ? QStringLiteral("（无激活模块）") : a) << Qt::endl;
        return 0;
    }
    pts::console::printHelp(p, 1);
    return 2;
}
