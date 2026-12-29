# oakridge 本地桥接 + llama.cpp 模型模块

oakridge 是独立编排层（桌面应用）：只做情报分析、任务编排、人工确认后签发 scope，
不执行任何目标操作。它把任务下发给三个执行 agent：PTS-Console（红队）、
bluebox（蓝队应急）、MemDebug（沙箱动态 payload 分析）。

本文档只描述 **PTS-Console 这一端** 的两项新增能力。

## 1. llama.cpp 模型模块（模块化导入）

### 模块目录

```
<appDir>/
  models/
    <id>/
      model.json          # 一个模型模块（只读描述）
  config/
    llm.json              # 当前生效模型（OpenAI 兼容端点）
```

`model.json` 字段：

```json
{
  "name": "Qwen2.5-14B Instruct",
  "engine": "llama.cpp",
  "format": "gguf",
  "gguf": "D:/models/qwen2.5-14b-instruct-q4_k_m.gguf",
  "ctx": 8192, "ngl": 99, "port": 8080,
  "base_url": "",          // 留空 → http://127.0.0.1:<port>/v1
  "served_name": "",       // 留空 → gguf 文件名去扩展名（llama-server 可接受任意 model 字段）
  "api_key": "", "notes": "", "imported_at": "..."
}
```

### CLI（`pts-modelctl`）

```bash
pts-modelctl --import <file.gguf> [--name N] [--ctx 8192] [--ngl 99] [--port 8080]
                                  [--base-url URL] [--served-name M] [--api-key K] [--notes TEXT]
pts-modelctl --list
pts-modelctl --use <module-id>      # 写 config/llm.json
pts-modelctl --remove <module-id>   # 只删 models/<id>/，不删 GGUF
pts-modelctl --active
pts-modelctl --selftest
```

### 约束

- 只接受 GGUF 文件头：魔数 `GGUF` + 版本 1..4（`ModelRegistry::readGgufHeader`）。
- 不解析权重、不执行任何程序；导入只写 `model.json`（不拷贝/不修改 GGUF）。
- 激活只写 `config/llm.json` 的 `base_url` / `model` / `api_key`。
- 模型端点仍受 `LlmClient::endpointAllowed` 约束：必须在签名 scope 的
  `targets.llm_endpoints` 白名单内，否则一个字节都不发（既有安全模型不变）。
- 设置 → 模型 → 「llama.cpp 模型模块（模块化导入）」提供同样的导入/激活/移除/刷新按钮。

## 2. oakridge 本地接口（有且仅有本机回环地址）

### 配置：`config/oakridge.json`

```json
{ "enabled": true, "base_url": "http://127.0.0.1:8721", "token": "<X-Oakridge-Token>" }
```

- `base_url` 必须是 `http://` + 回环主机（127.0.0.0/8、`::1`、`localhost`）。
  其他地址在 `available()` 阶段即被拒绝（`OakridgeClient::isLoopbackUrl`），请求不会发出。
- `token` 来自 oakridge 的 `data/oakridge_endpoint.json`。
- 设置 → 模型 → 「oakridge 本地桥接」可图形化填写并校验。

### 协议（oakridge 侧提供）

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/oakridge/v1/health` | `{"ok":true,"service":"oakridge"}` |
| GET | `/oakridge/v1/scope` | `{"ok":true,"scope":{...已签名 scope...}}`；未签发时 404 `no_signed_scope` |
| GET | `/oakridge/v1/tasks?agent=red` | `{"ok":true,"tasks":[{id,title,objective,action,targets,hints,max_steps,scope_ref}]}` |
| POST | `/oakridge/v1/tasks/<id>/result` | 回报 `{status, summary}` |

除 `/health` 外都要求请求头 `X-Oakridge-Token`。

### pts-console 侧行为

- **工具栏「从 oakridge 同步…」**：
  1. `fetchScope` → 写 `config/engagement.oakridge.scope.json` →
     `Kernel::loadScope(path, operator.key)`（**内核同一口径验签**；失败照旧降级只读/锁定）。
  2. `fetchTasks` → `AgentPanel::enqueueOakridgeTasks` → 逐条调用现有 `Orchestrator::run(objective, targets)`
     （agent 只能提议，动作仍由内核裁决 + 人工确认）。
  3. 每条任务结束 `reportResult(taskId, "done", report)`；失败/中止回报 `failed`。
- **headless**：`pts-oakridge-sync`

```bash
pts-oakridge-sync                                  # 取 scope → 验签 → 落盘；打印任务
pts-oakridge-sync --scope-out config/engagement.scope.json --tasks-json
pts-oakridge-sync --report red-0001 --status done --summary "扫描完成"
```

### 自检（离线）

`pts-bridge-selftest`（43 项，进程内假 oakridge，QTcpServer 127.0.0.1）：

- 回环判定 9 条（含 `127.0.0.1.evil.com`、`0.0.0.0`、https 等拒绝用例）
- 配置读写
- 非回环地址 → `available()` 假 + 请求 0 字节
- 取 scope → `Scope::load`（内核口径）验签通过；篡改字段/错误密钥 → 验签失败
- 取任务字段解析；回报 POST 路径与 body；错误 token → 401；parseTasks 边界
- 模型模块：非 GGUF 拒绝、导入、扫描、GGUF 头 v3、缺省 base_url/served model、
  激活写 llm.json、activeId 反查、移除不删 GGUF

## 文件清单（本次改动）

| 文件 | 说明 |
|---|---|
| `src/agent/ModelRegistry.h/.cpp` | GGUF 模型模块注册表（导入/扫描/激活/移除） |
| `src/bridge/OakridgeClient.h/.cpp` | 回环限定的 oakridge 本地接口客户端 |
| `src/cli/modelctl.cpp` | `pts-modelctl` |
| `src/cli/oakridge_sync.cpp` | `pts-oakridge-sync` |
| `src/cli/bridge_selftest.cpp` | `pts-bridge-selftest` |
| `src/ui/SettingsDialog.*` | 模型模块组 + oakridge 桥接组 |
| `src/ui/MainWindow.*` | 「从 oakridge 同步…」动作 + 同步逻辑 |
| `src/ui/AgentPanel.*` | oakridge 任务队列（逐条执行 + 结果回报） |
| `CMakeLists.txt` | 新源文件与新可执行目标 |
