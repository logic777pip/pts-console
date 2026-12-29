cmake_minimum_required(VERSION 3.21)
project(pts-console VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

# 把构建配置写进构建目录根部。打包脚本会拿它比对请求的配置，
# 防住"把 Release 当成 Debug 打出去"这种错 —— 打错了不会报任何错，
# 但拿到包的人会以为自己在用一个带符号的构建。
file(GENERATE OUTPUT "${CMAKE_BINARY_DIR}/build-config.txt" CONTENT "${CMAKE_BUILD_TYPE}")

# 单文件夹便携：静态链接 CRT，不依赖 VC 运行时分发
if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    add_compile_options(/utf-8 /W4 /permissive-)
elseif(MINGW)
    # MinGW 下 libstdc++ 保持动态链接：Qt 的 win64_mingw 包是按共享
    # libstdc++ 构建的，混用静态版会在 DLL 边界上出问题。
    # 打包脚本会把 libgcc_s_seh-1 / libstdc++-6 / libwinpthread-1 一并带上。
    add_compile_options(-Wall -Wextra -Wno-unused-parameter)
endif()

find_package(Qt6 6.4 REQUIRED COMPONENTS Core Gui Widgets Network)

# ---------------------------------------------------------------- core
# 授权内核。
#
# 注意：需要 Qt6::Network —— QHostAddress（地址解析与归一化）属于 Network
# 模块而非 Core。目标范围判定是安全边界（决定能不能向某个地址发包），
# 这里用 Qt 久经测试的地址解析，而不是自己手写 IPv6 压缩格式处理。
add_library(pts-core STATIC
    src/core/Crypto.h
    src/core/Crypto.cpp
    src/core/AppPaths.h
    src/core/AppPaths.cpp
    src/core/Scope.h
    src/core/Scope.cpp
    src/core/TargetMatcher.h
    src/core/TargetMatcher.cpp
    src/core/AuditChain.h
    src/core/AuditChain.cpp
    src/core/Kernel.h
    src/core/Kernel.cpp
    src/tools/ToolRegistry.h
    src/tools/ToolRegistry.cpp
    src/tools/ProcessRunner.h
    src/tools/ProcessRunner.cpp
    src/tools/CommandParser.h
    src/tools/CommandParser.cpp
    src/audit/Finding.h
    src/audit/OutputParser.cpp
    src/audit/AuditPipeline.h
    src/audit/AuditPipeline.cpp
    src/rag/RagClient.h
    src/rag/RagClient.cpp
    src/mcp/McpConfig.h
    src/mcp/McpConfig.cpp
    src/mcp/McpClient.h
    src/mcp/McpClient.cpp
    src/threat/ThreatModel.h
    src/threat/ThreatModel.cpp
    src/threat/FlowAnalyzer.h
    src/threat/FlowAnalyzer.cpp
    src/agent/AgentTypes.h
    src/agent/AgentTypes.cpp
    src/agent/SkillLibrary.h
    src/agent/SkillLibrary.cpp
    src/agent/LlmClient.h
    src/agent/LlmClient.cpp
    src/agent/ModelRegistry.h
    src/agent/ModelRegistry.cpp
    src/agent/Agent.h
    src/agent/Agent.cpp
    src/agent/Orchestrator.h
    src/agent/Orchestrator.cpp
    src/bridge/OakridgeClient.h
    src/bridge/OakridgeClient.cpp
)
target_include_directories(pts-core PUBLIC src)
target_link_libraries(pts-core PUBLIC Qt6::Core Qt6::Network)

# ---------------------------------------------------------------- tools
# 签发 scope 文件（需在离线环境用密钥执行）
add_executable(pts-scope-sign src/cli/scope_sign.cpp)
target_link_libraries(pts-scope-sign PRIVATE pts-core)

# 内核自检：验证 allow / deny / needs-approval / 审计链完整性
add_executable(pts-kernel-selftest src/cli/kernel_selftest.cpp)
target_link_libraries(pts-kernel-selftest PRIVATE pts-core)

# 工具发现与代理目录输出。AI 代理通过它拿到当前可用的工具清单
# 及当前授权范围的约束。
add_executable(pts-toolctl src/cli/toolctl.cpp)
target_link_libraries(pts-toolctl PRIVATE pts-core)

# 威胁建模推演。纯本地图分析，不联网。
#
# ThreatGraphView 同时编进这里，是为了支持 --png 无头出图：
# 界面与报告导出复用同一套渲染代码，不会出现"界面上是对的、
# 导出的是另一套"这种偏差。
add_executable(pts-threat
    src/cli/threat_analyze.cpp
    src/ui/ThreatGraphView.h
    src/ui/ThreatGraphView.cpp
)
target_link_libraries(pts-threat PRIVATE pts-core Qt6::Widgets)

# 多 agent 框架的离线自检（端点白名单、URL 解析、技能加载）。
# 模型推理需要真实端点，不在自检范围内。
add_executable(pts-agent-selftest src/cli/agent_selftest.cpp)
target_link_libraries(pts-agent-selftest PRIVATE pts-core)

# llama.cpp 模型模块管理（模块化导入 GGUF → models/<id>/model.json → 激活写 config/llm.json）
add_executable(pts-modelctl src/cli/modelctl.cpp)
target_link_libraries(pts-modelctl PRIVATE pts-core)

# oakridge 本地桥接同步（headless）：取已签发 scope + 授权任务 + 回报结果（仅回环地址）
add_executable(pts-oakridge-sync src/cli/oakridge_sync.cpp)
target_link_libraries(pts-oakridge-sync PRIVATE pts-core)

# oakridge 桥接 + 模型模块自检（进程内假 oakridge，离线）
add_executable(pts-bridge-selftest src/cli/bridge_selftest.cpp)
target_link_libraries(pts-bridge-selftest PRIVATE pts-core)

# ---------------------------------------------------------------- gui
add_executable(pts-console WIN32
    src/main.cpp
    src/ui/MainWindow.h
    src/ui/MainWindow.cpp
    src/ui/MapView.h
    src/ui/MapView.cpp
    src/ui/OsintPanel.h
    src/ui/OsintPanel.cpp
    src/ui/ToolPanel.h
    src/ui/ToolPanel.cpp
    src/ui/ConsolePanel.h
    src/ui/ConsolePanel.cpp
    src/ui/AuditPanel.h
    src/ui/AuditPanel.cpp
    src/ui/ThreatGraphView.h
    src/ui/ThreatGraphView.cpp
    src/ui/ThreatPanel.h
    src/ui/ThreatPanel.cpp
    src/ui/AgentPanel.h
    src/ui/AgentPanel.cpp
    src/ui/SettingsDialog.h
    src/ui/SettingsDialog.cpp
    src/osint/OsintService.h
    src/osint/OsintService.cpp
)
target_link_libraries(pts-console PRIVATE pts-core Qt6::Gui Qt6::Widgets Qt6::Network)

# 便携打包（windeployqt + 资源归集）
install(TARGETS pts-console pts-scope-sign pts-kernel-selftest pts-toolctl pts-threat pts-agent-selftest pts-modelctl pts-oakridge-sync pts-bridge-selftest RUNTIME DESTINATION .)
