# 构建与打包

## 依赖

| 组件 | 版本 | 说明 |
|---|---|---|
| CMake | ≥ 3.21 | 需要 `CMAKE_MSVC_RUNTIME_LIBRARY` 支持 |
| Qt | ≥ 6.4 | 组件：Core / Gui / Widgets / Network |
| 编译器 | MSVC 2022 或 MinGW 13+ | 见下方取舍 |

本机检测结果（2026-09-17）：

- 已有：MinGW g++ 15.2.0（`D:\x86_64-15.2.0-...\mingw64\bin`）、Visual Studio（`D:\visual studio`）、winget、dotnet、python
- **缺少：CMake、Qt6** —— 这两项需要先装

## 装依赖

### 方案 A：MSVC + Qt 官方安装器（推荐）

官方安装器需要 Qt 账号，但装出来的 MSVC 版本与本机 Visual Studio 直接匹配，最省事。

1. 装 CMake：`winget install Kitware.CMake`
2. 装 Qt：从 https://www.qt.io/download-qt-installer 下 `qt-online-installer`，
   勾选 **Qt 6.8.x → MSVC 2022 64-bit**，以及 **Developer and Designer Tools → CMake / Ninja**
3. 构建时用「x64 Native Tools Command Prompt for VS 2022」

### 方案 B：aqtinstall（不需要管理员、不需要 Qt 账号）

用现有的 python 装：

```powershell
pip install aqtinstall cmake ninja
aqt install-qt windows desktop 6.8.3 win64_mingw
aqt install-tool windows desktop tools_mingw1310
```

装到当前目录下 `6.8.3\mingw_64\`。注意 aqt 装的是 **MinGW 13.1** 编译的 Qt，
必须配套使用它装下来的 mingw1310 工具链，不能拿本机那个 MinGW 15.2 去链——
ABI 版本不同的 MinGW 之间不保证二进制兼容，会在链接期报一堆 `undefined reference`。

### 方案 C：只用本机 MinGW 15.2

需要自行从源码构建 Qt，不推荐（几小时起步）。

## 编译

```powershell
cmake -S . -B build/release -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build/release
```

MSVC 用：

```powershell
cmake -S . -B build/release -G "Visual Studio 17 2022" -A x64
cmake --build build/release --config Release
```

产物：

| 目标 | 用途 |
|---|---|
| `pts-console.exe` | GUI 主程序 |
| `pts-scope-sign.exe` | 授权范围签发/校验（离线用） |
| `pts-kernel-selftest.exe` | 授权内核自检，不联网、不接触目标 |

## 先跑自检

改任何内核代码之后都应该跑一遍：

```powershell
.\build\release\pts-kernel-selftest.exe
```

它覆盖：scope 验签、时间窗、CIDR/域名匹配（含通配符边界）、默认拒绝、
硬性禁止类别不可放开、二次确认不可复用、解析地址越界阻断、并发上限、
审计链篡改与断链检出、急停与锁定跨重启持久化。

退出码 0 表示全部通过。全部在临时目录内完成，不产生副作用。

## 签发授权范围

```powershell
# 1) 生成密钥（一次即可）
.\build\release\pts-scope-sign.exe --generate-key keys\operator.key

# 2) 生成模板
.\build\release\pts-scope-sign.exe --template config\scope.json

# 3) 编辑 scope.json：填 targets / excluded / permitted_actions / 时间窗

# 4) 签发
.\build\release\pts-scope-sign.exe --sign config\scope.json `
    --key keys\operator.key --out config\engagement.scope.json

# 5) 校验
.\build\release\pts-scope-sign.exe --verify config\engagement.scope.json --key keys\operator.key
```

签发后不要手工改 scope 文件——任何改动都会让验签失败，只能重新签发。

## 打包便携版

```powershell
powershell -ExecutionPolicy Bypass -File packaging\portable.ps1 `
    -BuildDir build\release -OutDir dist -QtBin "C:\Qt\6.8.3\msvc2022_64\bin"
```

脚本会：

1. 收集三个 exe
2. 建出 `keys/ audit/ results/ config/ tools/ docs/ skills/` 目录
3. 用 `windeployqt` 把 Qt DLL 与 `platforms\qwindows.dll` 放进应用目录
4. 拷 MinGW 运行时 DLL（仅 MinGW 构建需要；MSVC 已静态链接 CRT）
5. 生成 `windows_start.bat` / `kernel_selftest.bat` / `scope_sign.bat`
6. **自动跑一遍内核自检**，不通过会告警

产出 `dist\PTS-Console\`，整个文件夹可直接拷到别的 Windows 机器运行，
目标机器不需要装 Qt，也不需要 VC 运行时。

## 关于地图瓦片

默认使用 `https://tile.openstreetmap.org`。该服务有使用政策限制，
正式评估建议改成自建瓦片服务 —— 改 `src/ui/MapView.cpp` 里的 `kTileTemplate` 即可。

离线环境可以把瓦片预下载到本地后用 `file://` 或本地 HTTP 服务，
地图会退化成灰底 + 打点，但坐标换算与标记逻辑仍然可用。
