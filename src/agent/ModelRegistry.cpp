#include "agent/ModelRegistry.h"

#include "agent/LlmClient.h"
#include "core/AppPaths.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QRegularExpression>

namespace pts {

QString ModelModule::effectiveBaseUrl() const
{
    if (!baseUrl.trimmed().isEmpty())
        return baseUrl.trimmed();
    const int p = (port > 0 && port <= 65535) ? port : 8080;
    return QStringLiteral("http://127.0.0.1:%1/v1").arg(p);
}

QString ModelModule::effectiveServedName() const
{
    if (!servedName.trimmed().isEmpty())
        return servedName.trimmed();
    if (!ggufPath.isEmpty())
        return QFileInfo(ggufPath).completeBaseName();
    return name;
}

QJsonObject ModelModule::toJson() const
{
    QJsonObject o;
    o[QStringLiteral("name")] = name;
    o[QStringLiteral("engine")] = engine;
    o[QStringLiteral("format")] = format;
    o[QStringLiteral("gguf")] = ggufPath;
    o[QStringLiteral("ctx")] = ctx;
    o[QStringLiteral("ngl")] = ngl;
    o[QStringLiteral("port")] = port;
    if (!baseUrl.trimmed().isEmpty())
        o[QStringLiteral("base_url")] = baseUrl.trimmed();
    if (!servedName.trimmed().isEmpty())
        o[QStringLiteral("served_name")] = servedName.trimmed();
    if (!apiKey.isEmpty())
        o[QStringLiteral("api_key")] = apiKey;
    if (!notes.isEmpty())
        o[QStringLiteral("notes")] = notes;
    o[QStringLiteral("imported_at")] = importedAt;
    return o;
}

ModelModule ModelModule::fromJson(const QString& id, const QJsonObject& o)
{
    ModelModule m;
    m.id = id;
    m.name = o.value(QStringLiteral("name")).toString(id);
    m.engine = o.value(QStringLiteral("engine")).toString(QStringLiteral("llama.cpp"));
    m.format = o.value(QStringLiteral("format")).toString(QStringLiteral("gguf"));
    m.ggufPath = o.value(QStringLiteral("gguf")).toString();
    if (!m.ggufPath.isEmpty() && QFileInfo(m.ggufPath).isRelative())
        m.ggufPath = QDir(AppPaths::appDir()).absoluteFilePath(m.ggufPath);
    m.ctx = o.value(QStringLiteral("ctx")).toInt(4096);
    m.ngl = o.value(QStringLiteral("ngl")).toInt(99);
    m.port = o.value(QStringLiteral("port")).toInt(8080);
    m.baseUrl = o.value(QStringLiteral("base_url")).toString();
    m.servedName = o.value(QStringLiteral("served_name")).toString();
    m.apiKey = o.value(QStringLiteral("api_key")).toString();
    m.notes = o.value(QStringLiteral("notes")).toString();
    m.importedAt = o.value(QStringLiteral("imported_at")).toString();

    const QFileInfo fi(m.ggufPath);
    m.ggufPresent = !m.ggufPath.isEmpty() && fi.isFile();
    if (m.ggufPresent)
        m.ggufValid = ModelRegistry::readGgufHeader(m.ggufPath, &m.ggufVersion);
    return m;
}

QString ModelRegistry::modulesDir()
{
    return QDir(AppPaths::appDir()).filePath(QStringLiteral("models"));
}

bool ModelRegistry::readGgufHeader(const QString& path, quint32* version, QString* err)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        if (err)
            *err = QStringLiteral("无法读取 %1：%2").arg(path, f.errorString());
        return false;
    }
    const QByteArray head = f.read(8);
    f.close();
    if (head.size() < 8) {
        if (err)
            *err = QStringLiteral("%1 过小，不是 GGUF 文件").arg(path);
        return false;
    }
    if (head.left(4) != QByteArrayLiteral("GGUF")) {
        if (err)
            *err = QStringLiteral("%1 不是 GGUF（llama.cpp）格式：文件头不是 GGUF").arg(path);
        return false;
    }
    const quint32 v = static_cast<quint32>(static_cast<quint8>(head[4]))
                    | (static_cast<quint32>(static_cast<quint8>(head[5])) << 8)
                    | (static_cast<quint32>(static_cast<quint8>(head[6])) << 16)
                    | (static_cast<quint32>(static_cast<quint8>(head[7])) << 24);
    if (v < 1 || v > 4) {
        if (err)
            *err = QStringLiteral("%1 的 GGUF 版本 %2 不受支持（1..4）").arg(path).arg(v);
        return false;
    }
    if (version)
        *version = v;
    return true;
}

QString ModelRegistry::slugFor(const QString& name)
{
    QString s = name.toLower().trimmed();
    s.replace(QRegularExpression(QStringLiteral("[^a-z0-9._-]+")), QStringLiteral("-"));
    while (s.startsWith(QLatin1Char('-')) || s.startsWith(QLatin1Char('.')))
        s.remove(0, 1);
    while (s.endsWith(QLatin1Char('-')) || s.endsWith(QLatin1Char('.')))
        s.chop(1);
    if (s.isEmpty())
        s = QStringLiteral("model");
    return s.left(64);
}

QVector<ModelModule> ModelRegistry::scan(QString* err)
{
    QVector<ModelModule> out;
    const QDir dir(modulesDir());
    if (!dir.exists())
        return out;
    const QFileInfoList entries = dir.entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
    for (const QFileInfo& e : entries) {
        const QString descPath = QDir(e.absoluteFilePath()).filePath(QStringLiteral("model.json"));
        QFile f(descPath);
        if (!f.open(QIODevice::ReadOnly))
            continue;
        QJsonParseError pe{};
        const QJsonDocument doc = QJsonDocument::fromJson(f.readAll(), &pe);
        f.close();
        if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
            if (err)
                *err = QStringLiteral("模块 %1 的 model.json 不是合法 JSON：%2").arg(e.fileName(), pe.errorString());
            continue;
        }
        ModelModule m = ModelModule::fromJson(e.fileName(), doc.object());
        // 仅 llama.cpp / gguf 模块进入 registry
        if (!m.engine.compare(QStringLiteral("llama.cpp"), Qt::CaseInsensitive) &&
            m.format.compare(QStringLiteral("gguf"), Qt::CaseInsensitive) == 0) {
            out.append(m);
        }
    }
    return out;
}

bool ModelRegistry::importGguf(const QString& ggufPath, const QString& name, int ctx, int ngl, int port,
                               const QString& baseUrl, const QString& servedName, const QString& apiKey,
                               const QString& notes, QString* moduleId, QString* err)
{
    const QFileInfo fi(ggufPath);
    if (!fi.isFile()) {
        if (err)
            *err = QStringLiteral("找不到 GGUF 文件：%1").arg(ggufPath);
        return false;
    }
    quint32 ver = 0;
    if (!readGgufHeader(fi.absoluteFilePath(), &ver, err))
        return false;
    if (ctx <= 0 || ctx > 1024 * 1024) {
        if (err)
            *err = QStringLiteral("ctx 非法：%1").arg(ctx);
        return false;
    }
    if (ngl < 0 || ngl > 999) {
        if (err)
            *err = QStringLiteral("ngl 非法：%1").arg(ngl);
        return false;
    }
    if (port <= 0 || port > 65535) {
        if (err)
            *err = QStringLiteral("port 非法：%1").arg(port);
        return false;
    }

    const QString display = name.trimmed().isEmpty() ? fi.completeBaseName() : name.trimmed();
    const QString id = slugFor(display);
    const QDir modDir(QDir(modulesDir()).filePath(id));
    if (!QDir().mkpath(modDir.absolutePath())) {
        if (err)
            *err = QStringLiteral("无法创建模块目录：%1").arg(modDir.absolutePath());
        return false;
    }

    ModelModule m;
    m.id = id;
    m.name = display;
    m.ggufPath = fi.absoluteFilePath();
    m.ctx = ctx;
    m.ngl = ngl;
    m.port = port;
    m.baseUrl = baseUrl.trimmed();
    m.servedName = servedName.trimmed();
    m.apiKey = apiKey;
    m.notes = notes;
    m.importedAt = QDateTime::currentDateTime().toString(Qt::ISODate);

    QFile f(modDir.filePath(QStringLiteral("model.json")));
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (err)
            *err = QStringLiteral("无法写入 %1：%2").arg(f.fileName(), f.errorString());
        return false;
    }
    f.write(QJsonDocument(m.toJson()).toJson(QJsonDocument::Indented));
    f.close();
    if (moduleId)
        *moduleId = id;
    return true;
}

bool ModelRegistry::removeModule(const QString& id, QString* err)
{
    if (id.isEmpty() || id.contains(QLatin1Char('/')) || id.contains(QLatin1Char('\\'))
        || id == QStringLiteral(".") || id == QStringLiteral("..")) {
        if (err)
            *err = QStringLiteral("非法模块 id：%1").arg(id);
        return false;
    }
    const QString dirPath = QDir(modulesDir()).filePath(id);
    if (!QDir(dirPath).exists()) {
        if (err)
            *err = QStringLiteral("模块不存在：%1").arg(id);
        return false;
    }
    // 模块目录里只有 model.json（导入时不拷贝 GGUF），整目录删除安全。
    if (!QDir(dirPath).removeRecursively()) {
        if (err)
            *err = QStringLiteral("无法删除模块目录：%1").arg(dirPath);
        return false;
    }
    return true;
}

bool ModelRegistry::activate(const QString& id, QString* err)
{
    const QVector<ModelModule> mods = scan(err);
    for (const ModelModule& m : mods) {
        if (m.id != id)
            continue;
        LlmSettings s = LlmSettings::load();
        s.baseUrl = m.effectiveBaseUrl();
        s.model = m.effectiveServedName();
        s.apiKey = m.apiKey;
        if (!LlmSettings::save(s, err))
            return false;
        return true;
    }
    if (err)
        *err = QStringLiteral("找不到模块：%1").arg(id);
    return false;
}

QString ModelRegistry::activeId()
{
    const LlmSettings s = LlmSettings::load();
    if (s.baseUrl.trimmed().isEmpty() && s.model.trimmed().isEmpty())
        return QString();
    const QVector<ModelModule> mods = scan();
    for (const ModelModule& m : mods) {
        if (m.effectiveBaseUrl().compare(s.baseUrl.trimmed(), Qt::CaseInsensitive) == 0
            && m.effectiveServedName() == s.model.trimmed())
            return m.id;
    }
    return QString();
}

} // namespace pts
