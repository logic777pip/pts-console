#pragma once

#include <QString>

namespace pts {

// 应用目录解析。便携应用：一切路径相对可执行文件，不写注册表、不写 %APPDATA%。
class AppPaths
{
public:
    static void initialize();

    // 仅供测试：覆盖应用目录，使运行时数据落到临时位置
    static void setAppDirOverride(const QString& dir);

    static QString appDir();      // 可执行文件所在目录
    static QString keysDir();     // keys/     密钥（受 ACL 保护，不入版本控制）
    static QString auditDir();    // audit/    审计链
    static QString resultsDir();  // results/  任务输出
    static QString configDir();   // config/   运行时配置（不含授权信息）
    static QString toolsDir();    // tools/    已有工具
    static QString workspaceDir();// workspace/ agent 工作区（沙箱）

    // 把 path 解析成一个**确定落在 workspace/ 内**的绝对路径。
    //
    // 越界（含 ../ 穿越、绝对路径、符号链接指向外部）时返回空串。
    // 这是 workspace 写入唯一的把关点 —— 档位拦不住路径，只有这里能拦。
    static QString resolveInWorkspace(const QString& relativePath);

    // 确保目录存在，失败返回 false
    static bool ensureRuntimeDirs();
};

} // namespace pts
