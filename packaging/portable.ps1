# 把构建产物打包成一个可拷贝即用的 Windows 便携文件夹。
#
# 用法：
#   powershell -ExecutionPolicy Bypass -File packaging\portable.ps1 `
#       -BuildDir build -OutDir dist `
#       -QtBin "C:\Qt\6.8.3\mingw_64\bin" `
#       -MinGW "C:\Qt\Tools\mingw1310_64\bin"
#
# Debug 构建打包（需先用 build.bat ... Debug 构建）：
#   ... -BuildDir build-debug -Config Debug
#   默认输出目录会自动变成 PTS-Console-Debug，不会把 Release 包冲掉。
#
# 【Qt Debug 库的现实】
# Qt 官方 MinGW 预编译包**只带 Release 库**（没有 Qt6Cored.dll）。
# 所以 Debug 构建只能链接 Release 版 Qt DLL。本脚本会先探测再决定
# windeployqt 用 --debug 还是 --release —— 硬写 --debug 会直接失败。
# MinGW 下这么做是可行的：调试/发布共用同一套 libstdc++/libgcc 运行时，
# 不存 MSVC 那种 CRT 分裂。代价是 Qt 内部断言不会生效。
#
# 【重要】本文件必须保留 UTF-8 BOM。
# Windows PowerShell 5.1 对没有 BOM 的 .ps1 会按 ANSI/OEM 代码页解码，
# 中文注释里的字节会被误读成引号，导致整个脚本解析失败。
# 编辑时请用「UTF-8 with BOM」保存，不要存成 UTF-8。

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $BuildDir,
    [string] $OutDir = "dist",
    [string] $QtBin,
    [string] $MinGW,
    [string] $AppName = "",
    [ValidateSet("Release", "Debug")] [string] $Config = "Release",
    [switch] $SkipToolLink
)

$ErrorActionPreference = "Stop"

# Debug 默认输出到另一个目录，避免把已有的 Release 包冲掉。
if (-not $AppName) {
    $AppName = if ($Config -eq "Debug") { "PTS-Console-Debug" } else { "PTS-Console" }
}

function Step($m) { Write-Host "==> $m" -ForegroundColor Cyan }
function Ok($m)   { Write-Host "    $m" -ForegroundColor Green }
function Warn($m) { Write-Host "    [注意] $m" -ForegroundColor Yellow }

# ---------------------------------------------------------------- 定位产物

$exes = @("pts-console.exe", "pts-scope-sign.exe", "pts-kernel-selftest.exe", "pts-toolctl.exe", "pts-threat.exe", "pts-agent-selftest.exe", "pts-modelctl.exe", "pts-oakridge-sync.exe", "pts-bridge-selftest.exe")
$resolved = @{}

foreach ($exe in $exes) {
    $found = Get-ChildItem -Path $BuildDir -Filter $exe -Recurse -File -ErrorAction SilentlyContinue |
             Select-Object -First 1
    if (-not $found) {
        if ($exe -eq "pts-console.exe") { throw "找不到 $exe —— GUI 必须构建成功才能打包" }
        Warn "未找到 $exe，跳过"
        continue
    }
    $resolved[$exe] = $found.FullName
}

# 校验构建产物确实是指定的配置。CMake 会把配置写进 build-config.txt，
# 拿它比对可以防住"把 Release 当成 Debug 打出去"这种错 ——
# 打错了不会报错，但拿到包的人会以为自己在调试一个有符号的构建。
$configFile = Join-Path $BuildDir "build-config.txt"
if (Test-Path $configFile) {
    $actual = (Get-Content $configFile -Raw).Trim()
    if ($actual -ne $Config) {
        Warn "构建目录里的配置是 '$actual'，但打包请求的是 '$Config'"
        Warn "用 build.bat <build_dir> <qt_dir> $Config 重新构建，否则这个包是名不副实的"
    } else {
        Ok "构建配置校验通过：$actual"
    }
} else {
    Warn "构建目录里没有 build-config.txt，无法校验构建配置"
}

# ---------------------------------------------------------------- 目录结构

$target = Join-Path $OutDir $AppName
if (Test-Path $target) {
    Step "清理旧的 $target"
    Remove-Item -Recurse -Force $target
}

Step "创建目录结构"
foreach ($d in @("", "keys", "audit", "results", "config", "tools", "docs", "skills", "rag", "threat-models")) {
    New-Item -ItemType Directory -Force -Path (Join-Path $target $d) | Out-Null
}
Ok $target

# ---------------------------------------------------------------- 拷贝可执行文件

Step "拷贝可执行文件"
foreach ($kv in $resolved.GetEnumerator()) {
    Copy-Item $kv.Value -Destination (Join-Path $target $kv.Key) -Force
    Ok $kv.Key
}

# ---------------------------------------------------------------- 部署 Qt 运行时

if (-not $QtBin) {
    foreach ($c in @("C:\Qt\6.8.3\mingw_64\bin",
                     "C:\Qt\6.8.3\mingw_64\bin",
                     "C:\Qt\6.8.3\msvc2022_64\bin")) {
        if (Test-Path (Join-Path $c "windeployqt.exe")) { $QtBin = $c; break }
    }
}

$guiExe = Join-Path $target "pts-console.exe"

if ($QtBin -and (Test-Path (Join-Path $QtBin "windeployqt.exe"))) {
    # 先探测本机 Qt 有没带 Debug 库，再决定给 windeployqt 传哪个开关。
    $qtDebugLibs = Test-Path (Join-Path $QtBin "Qt6Cored.dll")
    $deployFlag = if ($qtDebugLibs -and $Config -eq "Debug") { "--debug" } else { "--release" }

    if ($Config -eq "Debug" -and -not $qtDebugLibs) {
        Warn "本机 Qt 未带 Debug 库（无 Qt6Cored.dll），Debug 构建将链接 Release 版 Qt DLL"
        Warn "MinGW 下可行（共用 libstdc++/libgcc），但 Qt 内部断言不会生效"
    }

    Step "windeployqt 部署 Qt 运行时（$deployFlag）"
    $env:Path = "$QtBin;$env:Path"
    & (Join-Path $QtBin "windeployqt.exe") `
        $deployFlag --no-translations --no-system-d3d-compiler --no-opengl-sw `
        --no-compiler-runtime $guiExe

    if ($LASTEXITCODE -ne 0) { Warn "windeployqt 返回 $LASTEXITCODE" }
    else { Ok "Qt DLL 与平台插件已就位" }

    # windeployqt 只部署它认为必要的平台插件（qwindows.dll）。
    # pts-threat --png 需要 offscreen 才能无头出图，这里显式补上 ——
    # 缺了它，在没装 Qt 的机器上出图会让进程直接崩掉。
    $offscreen = Join-Path (Split-Path $QtBin -Parent) "plugins\platforms\qoffscreen.dll"
    if (Test-Path $offscreen) {
        Copy-Item $offscreen -Destination (Join-Path $target "platforms") -Force
        Ok "platforms\qoffscreen.dll（pts-threat --png 无头出图用）"
    } else {
        Warn "未找到 qoffscreen.dll —— pts-threat --png 在目标机上不可用"
    }
} else {
    Warn "未找到 windeployqt，Qt DLL 不会自动部署"
    Warn "请通过 -QtBin 指定，或手工拷贝 Qt6Core/Gui/Widgets/Network.dll"
    Warn "以及 platforms\qwindows.dll 到应用目录"
}

# MinGW 构建还需要这三支运行时 DLL。
# MSVC 构建（静态 CRT）不需要，本脚本会跳过。
if (-not $MinGW) {
    foreach ($c in @("C:\Qt\Tools\mingw1310_64\bin",
                     "C:\Qt\Tools\mingw1310_64\bin")) {
        if (Test-Path (Join-Path $c "libstdc++-6.dll")) { $MinGW = $c; break }
    }
}

if ($MinGW) {
    Step "拷贝 MinGW 运行时 DLL"
    $copied = 0
    foreach ($dll in @("libgcc_s_seh-1.dll", "libstdc++-6.dll", "libwinpthread-1.dll")) {
        $src = Join-Path $MinGW $dll
        if (Test-Path $src) {
            Copy-Item $src -Destination $target -Force
            Ok $dll
            $copied++
        } else {
            Warn "缺少 $dll"
        }
    }

    # 少数构建（开了栈保护时）会额外依赖这支，存在才拷，缺了不算错。
    foreach ($dll in @("libssp-0.dll")) {
        $src = Join-Path $MinGW $dll
        if (Test-Path $src) {
            Copy-Item $src -Destination $target -Force
            Ok "$dll（栈保护运行时）"
        }
    }

    if ($copied -eq 0) { Warn "一支都没拷到，请检查 -MinGW 路径" }
} else {
    Ok "未指定 -MinGW（MSVC 构建不需要这三支 DLL）"
}

# ---------------------------------------------------------------- 内置资料

Step "拷贝文档与 skills"
foreach ($item in @("docs", "skills")) {
    if (Test-Path $item) { Copy-Item "$item\*" -Destination (Join-Path $target $item) -Recurse -Force }
}
if (Test-Path "README.md") { Copy-Item "README.md" -Destination $target -Force }

# 威胁模型样例。
if (Test-Path "threat-models") {
    Copy-Item "threat-models\*" -Destination (Join-Path $target "threat-models") -Recurse -Force
    Ok "threat-models"
}

# RAG 服务源码。不打包 Python 环境（虚拟环境不可移植），
# 目标机器需要自己装依赖，见 rag\README.md。
if (Test-Path "rag") {
    Copy-Item "rag\*" -Destination (Join-Path $target "rag") -Recurse -Force
    Get-ChildItem (Join-Path $target "rag") -Recurse -Directory -Filter "__pycache__" |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
}
Ok "docs / skills / rag / README.md"

if (-not $SkipToolLink) {
    Step "检查工作文件夹里的已有工具"
    foreach ($t in @("nmap", "xray", "Wafw00f", "hashcat")) {
        $src = Join-Path ".." $t
        if (Test-Path $src) {
            Warn "$t 存在但未随包拷贝（体积大）。需要时手工放到 tools\$t\"
        }
    }
}

# ---------------------------------------------------------------- 密钥与模板

Step "生成 scope 模板与示例密钥"
$signExe = Join-Path $target "pts-scope-sign.exe"
if (Test-Path $signExe) {
    & $signExe --template (Join-Path $target "config\scope-template.json") | Out-Null
    & $signExe --generate-key (Join-Path $target "keys\operator.key") | Out-Null
    Ok "config\scope-template.json"
    Ok "keys\operator.key（请立即设置 ACL，仅授权操作员可读）"
} else {
    Warn "缺少 pts-scope-sign.exe，跳过模板生成"
}

# ---------------------------------------------------------------- tools 目录说明

Step "写 tools 目录说明"
$toolsReadme = @"
# tools 目录

把要接入的工具放在这里，子目录随意，应用会自动扫描。

## 自动识别

应用内置了一张已知工具表（nmap / xray / wafw00f / nuclei / sslyze /
semgrep / bandit / gitleaks / trufflehog / pip-audit / trivy / grype /
syft / checkov / scoutsuite / prowler / hashcat / dig / whois）。

只要子目录里的可执行文件名对得上，就会自动拿到它对应的动作类别。
例如：

    tools\nmap\nmap.exe             -> active_scan，需在授权范围内
    tools\semgrep\semgrep.exe       -> audit_static，本地只读
    tools\hashcat\hashcat.exe       -> credential_use，每次需当次批准

## 未在内置表里的工具

会在「工具」页签里显示为「未声明」，动作类别 Unknown，**一律不可执行**。
这是刻意的：必须先说清楚一个工具会做什么，它才能碰任何东西。

给它在同目录下放一个 tool.json：

    {
      "id": "mytool",
      "display_name": "My Tool",
      "description": "它会做什么",
      "category": "自定义",
      "action_class": "audit_static",
      "needs_target": false,
      "version_args": ["--version"],
      "examples": ["mytool --scan <path>"]
    }

action_class 取值：osint_lookup / passive_recon / audit_static /
audit_dependency / audit_config / audit_cloud_posture / active_scan /
service_fingerprint / content_discovery / auth_testing / exploit_verification /
credential_use / write_action / cloud_mutation

注意：denial_of_service / data_exfiltration / persistence / social_engineering /
physical / supply_chain / llm_data_extraction / destructive_llm_test
写进清单也没用 —— 这几类在代码里硬性禁止，授权范围也放不开。

## 查看与调用

命令行：

    pts-toolctl.exe --list  --tools-dir tools
    pts-toolctl.exe --catalog --tools-dir tools --scope config\engagement.scope.json --key keys\operator.key
    pts-toolctl.exe --explain "nmap -sV 10.0.0.1" --tools-dir tools --scope ... --key ...

--catalog 输出给 AI 代理消费的 JSON（工具清单 + 当前授权约束）。
--explain 只做解析与授权判定，**不执行**。

界面：「工具」页签可直接填入控制台；「控制台」页签由内核裁决后执行。
"@
Set-Content -Path (Join-Path $target "tools\README.md") -Value $toolsReadme -Encoding UTF8
Ok "tools\README.md"

# ---------------------------------------------------------------- threat-models 说明

Step "写 threat-models 目录说明"
$threatReadme = @"
# threat-models 目录

威胁建模推演引擎的输入。一个 JSON 文件描述一条业务流程：节点、转换、不变式。

## 这是什么

把一条业务流程写成图，然后让程序去算那些人眼容易漏掉的结构性问题：

  · 权限跃迁 —— 低权限起点能走到需要高信任的节点
  · 未校验的转换 —— 某一跳没有鉴权，或鉴权状态还没查过
  · 跨信任边界 —— 过边界时没有重新校验身份
  · 不变式冲突 —— 路径上的可逆/可重复/异步步可能破坏业务不变式
  · 时序异常 —— 抵达关键动作的路径包含可乱序的步
  · 缺失保护 —— 关键动作没有强鉴权入口

## 这不是什么

输出**全部是假设**，不是漏洞。分析器只看得见你写进模型的东西：
模型没写全，它就看不出来；模型写错了，结论就跟着错。
每条结论默认置信度 low，并带一条可证伪点 —— 也就是"什么观测能推翻它"。

引擎内没有 LLM，不联网，不接触任何目标。只是一个本地图算法。

## 命令行

    pts-threat.exe --model threat-models\order-flow.json
    pts-threat.exe --model threat-models\order-flow.json --json
    pts-threat.exe --model threat-models\order-flow.json --validate
    pts-threat.exe --model threat-models\order-flow.json --png out.png

--json   输出给 AI 代理消费的上下文（模型 + 确定性发现 + 契约说明）
--png    无头渲染模型图，用于放进报告

## 关键字段

边上的 auth_check 是整个推演里最要紧的一个字段：

    none     确认没有鉴权
    weak     有，但只判登录不判对象归属之类
    strong   有，且覆盖到对象级/状态级
    unknown  还没查过

unknown 与 none 必须分开写。前者是"还没查"，后者是"确认没有"，
两者混在一起，报告就分不清"已知的洞"和"待查项"。

边的步态属性 reversible / repeatable / async（是否可回退 / 可重复提交 /
异步竞态）**默认都是 false**，必须显式写成 true。这是故意的：默认 true 的话
几乎每条路径都会触发时序告警，真正的信号会被淹没。

不变式（invariants）决定推演有没有意义。没有不变式，"这条路径有没有问题"
就没有判据 —— 只能说路径存在，不能说它破坏了什么规则。

## 界面

「威胁建模」页签：载入模型 → 自动推演 → 点左侧结论高亮图中对应路径。
图中线型表示鉴权强度（实线=强，虚线=弱，点线=未确认，红点线=确认无鉴权），
绿点=有检测点，红圈=可疑且无检测点，橙色边框=该节点出现在某条结论里。
"@
Set-Content -Path (Join-Path $target "threat-models\README.md") -Value $threatReadme -Encoding UTF8
Ok "threat-models\README.md"

# ---------------------------------------------------------------- 启动脚本
# 这些 .bat 用 OEM 代码页写盘，cmd 才能正确显示；

Step "写启动脚本"

$startBat = @"
@echo off
rem 便携启动：所有路径相对于本目录，不写注册表、不写 %%APPDATA%%
setlocal
cd /d "%~dp0"
title PTS Console
echo ============================================================
echo   PTS Console - 授权范围内的安全评估工作台
echo ============================================================
echo   当前目录: %CD%
echo.
if not exist "keys\operator.key" (
    echo   [提示] 未找到 keys\operator.key，应用将以只读模式启动。
    echo          只读模式仅允许公开数据源查询，不会向目标发包。
    echo.
)
start "" "pts-console.exe"
endlocal
"@

$selftestBat = @"
@echo off
rem 授权内核自检。不联网、不接触任何目标，全部在临时目录内完成。
setlocal
cd /d "%~dp0"
title PTS Kernel Selftest
pts-kernel-selftest.exe
echo.
echo 退出码: %ERRORLEVEL%   ^(0 = 全部通过^)
pause
endlocal
"@

$signBat = @"
@echo off
setlocal
cd /d "%~dp0"
title PTS Scope Signer
echo ============================================================
echo   授权范围签发工具（离线执行，私钥不离开本机）
echo ============================================================
echo.
echo  1^) 生成密钥（仅需一次）
echo       pts-scope-sign.exe --generate-key keys\operator.key
echo.
echo  2^) 生成 scope 模板
echo       pts-scope-sign.exe --template config\scope.json
echo.
echo  3^) 编辑 config\scope.json，填好 targets / excluded / permitted_actions / 时间窗
echo.
echo  4^) 签发
echo       pts-scope-sign.exe --sign config\scope.json --key keys\operator.key --out config\engagement.scope.json
echo.
echo  5^) 校验
echo       pts-scope-sign.exe --verify config\engagement.scope.json --key keys\operator.key
echo.
echo   注意：签发后不可手工编辑 scope 文件，任何改动都会导致验签失败。
echo.
cmd /k
endlocal
"@

Set-Content -Path (Join-Path $target "windows_start.bat")    -Value $startBat    -Encoding OEM
Set-Content -Path (Join-Path $target "kernel_selftest.bat")  -Value $selftestBat -Encoding OEM
Set-Content -Path (Join-Path $target "scope_sign.bat")       -Value $signBat     -Encoding OEM
Ok "windows_start.bat / kernel_selftest.bat / scope_sign.bat"

# ---------------------------------------------------------------- 打包自检

Step "对打包结果跑一遍内核自检"
$selftestExe = Join-Path $target "pts-kernel-selftest.exe"
if (Test-Path $selftestExe) {
    $env:Path = "$target;$env:Path"
    & $selftestExe | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Warn "内核自检未全部通过（退出码 $LASTEXITCODE），不要分发这一版"
    } else {
        Ok "内核自检全部通过"
    }
}

# ---------------------------------------------------------------- 汇总

$files = Get-ChildItem $target -Recurse -File
$sizeMb = ($files | Measure-Object -Property Length -Sum).Sum / 1MB

Write-Host ""
Step "打包完成"
Write-Host "    输出目录 : $target"
Write-Host ("    文件数   : {0}" -f $files.Count)
Write-Host ("    体积     : {0:N1} MB" -f $sizeMb)
Write-Host ""
Write-Host "    启动     : $(Join-Path $target 'windows_start.bat')"
Write-Host "    自检     : $(Join-Path $target 'kernel_selftest.bat')"
Write-Host "    签发范围 : $(Join-Path $target 'scope_sign.bat')"
Write-Host ""
Ok "该文件夹可整体拷贝到其他 Windows 机器直接运行，目标机不需要装 Qt"
Warn "audit\ 与 keys\ 含审计记录与密钥，分发前务必清理"
