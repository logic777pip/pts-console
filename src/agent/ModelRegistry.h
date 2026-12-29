#pragma once

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace pts {

// 一个 llama.cpp 模型「模块」：models/<id>/model.json。
//
// 模块化导入 = 把任意一个 GGUF 文件（llama.cpp 格式）登记成一个独立的模块目录，
// 切换模型只需激活对应模块（写 config/llm.json），不绑定内置模型清单。
// 只读描述文件 + 校验 GGUF 魔数，不解析权重、不执行任何程序。
struct ModelModule
{
    QString id;                                   // 目录名（稳定标识）
    QString name;                                 // 展示名
    QString engine = QStringLiteral("llama.cpp");
    QString format = QStringLiteral("gguf");
    QString ggufPath;                             // 绝对路径（导入时规范化）
    int ctx = 4096;
    int ngl = 99;
    int port = 8080;
    QString baseUrl;                              // 为空时由 port 推导
    QString servedName;                           // 请求体的 model 字段；为空时用 gguf 文件名
    QString apiKey;
    QString notes;
    QString importedAt;
    bool ggufPresent = false;
    bool ggufValid = false;
    quint32 ggufVersion = 0;

    QString effectiveBaseUrl() const;
    QString effectiveServedName() const;
    QJsonObject toJson() const;
    static ModelModule fromJson(const QString& id, const QJsonObject& o);
};

class ModelRegistry
{
public:
    static QString modulesDir();                  // <appDir>/models

    // 扫描 models/*/model.json；不存在的目录返回空列表。
    static QVector<ModelModule> scan(QString* err = nullptr);

    // 校验 GGUF 文件头：魔数 "GGUF" + 版本（1..4）。
    static bool readGgufHeader(const QString& path, quint32* version, QString* err = nullptr);

    // 导入一个 GGUF 为模块；返回模块 id。
    static bool importGguf(const QString& ggufPath, const QString& name, int ctx, int ngl, int port,
                           const QString& baseUrl, const QString& servedName, const QString& apiKey,
                           const QString& notes, QString* moduleId, QString* err = nullptr);

    static bool removeModule(const QString& id, QString* err = nullptr);

    // 把一个模块设为当前模型：写 config/llm.json（base_url / model / api_key）。
    static bool activate(const QString& id, QString* err = nullptr);

    // 当前激活的模块 id（按 config/llm.json 的 base_url + model 反查）；无匹配返回空。
    static QString activeId();

    static QString slugFor(const QString& name);
};

} // namespace pts
