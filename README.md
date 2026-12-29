# PTS Console — 授权范围内的安全评估工作台

[中文](README.md) | [English](README.en.md)

便携式 Windows 应用：整个文件夹拷贝即用，不依赖安装。

**定位**：把已有工具链（nmap / xray / wafw00f / hashcat / 云存储枚举 / OSINT）统一到一个人工监管的编排层下。所有动作默认拒绝，仅在签名授权的 scope 文件覆盖范围内执行。

---

## ⚠️ 使用前提（请先读这一段）

- 本项目是 AI 辅助的授权安全评估 / 红蓝对抗编排层，不是“一键入侵工具”。
- 必须在合法授权下使用：只对你拥有或已获得书面授权的系统进行评估。
- 本项目不包含利用代码、0day 自动验证、社会工程自动化，也不构建任何无人工确认的自动化执行路径。
- 默认拒绝：未在 scope 文件中显式允许的目标与动作，一律不执行。

---

## 安全模型（不可配置、不可绕过）

这是本项目的核心，不是可选项：

1. **默认拒绝**——未在 scope 文件中显式允许的目标与动作，一律不执行。
2. **内核在执行路径之下**——适配层拿不到 `AuthorizationToken` 就无法启动进程。UI 被绕过、脚本直接调用适配器，仍然会被拒绝。
3. **全程人工监管**——AI 只做分析与建议，动作由人批准。
4. **敏感命令二次确认**——绑定到动作指纹（目标+工具+参数哈希+时间戳），当次有效，不可缓存、不可批量。
5. **执行前二次校验**——目标解析出的每一个地址都要在范围内，挡住 DNS 重绑定与重定向逃逸。
6. **防篡改审计链**——哈希链式追加日志，任一条被改动或删除都能检出。不可关闭。
7. **急停 + 锁定持久化**——一键停止全部任务并锁定；锁定状态写盘，重启不可绕过。
8. **自主度只能收紧，不能放松**——多 agent 协同时，自主度由签发方在 scope 中用密钥设定，agent 与模型都改不了；只提供“更严”的选项。
9. **原始终端在安全模型之外，且 AI 不可达**——原始终端模式只对操作员开放，每条命令以 `raw_shell` 记入审计链；agent 的唯一执行出口是 `ProcessRunner`，要求内核签发令牌。

设计理念与 vervet、stavros-dsh-redteamer 等“scope-guarded”框架同源：硬约束在代码里，不在模型里；空 scope = fail-closed；授权是类型系统/内核的属性，不是可以忘记的约定。

---

## 能力边界

### 已实现

- **授权与范围强制内核（C++，依赖 Qt Core + Network）**——签名 scope、目标白名单、排除优先、CIDR 完整包含判定、时间窗、默认拒绝、并发上限、速率限制、审计链。
- **工具发现与调用**——扫描 `tools/` 自动识别工具、内置知识库匹配、`tool.json` 清单扩展、受内核管控的命令控制台、面向 AI 代理的目录接口。
- **漏洞审计流水线**——编排本地只读审计工具（semgrep / bandit / trivy / checkov / gitleaks / pip-audit），输出归一到统一结构并去重，导出 Markdown。
- **RAG 渗透测试知识库（基于 LangChain，独立 Python 服务）**——高置信度/已验证结果清洗后入库，支持中文检索，按 engagement 隔离。
- **MCP 接口**——可配置 MCP 服务端，自动发现远端工具并登记进工具表。
- **OSINT 情报面板**——RDAP/WHOIS、DNS、IP 地理定位、CT 日志子域枚举；基于公开数据源，不接触评估目标。
- **地图视图**——自绘瓦片地图，支持平移缩放与 OSINT 结果打点，不引 QtWebEngine。
- **内核自检**——`pts-kernel-selftest`，105 个用例，含 NIST / RFC 4231 密码学向量。
- **签发工具**——`pts-scope-sign`，离线签发/校验 scope。
- **代理接口**——`pts-toolctl`，输出工具清单 + 当前授权约束 JSON。
- **威胁建模推演引擎**——把业务流程写成图，穷举路径后产出六类结构性结论；默认置信度 low，带可证伪点。
- **多 agent 协同**——总控 + 6 个领域 agent（情报侦察 / 网络服务 / Web 应用 / 代码审计 / 云态势 / 威胁建模）；agent 只能提议，绕不过内核。
- **AI 工作区**——写入硬限在 `workspace/` 沙箱内；写入不等于执行，脚本要跑须先登记成工具并归类。
- **批量批准**——待批准列表多选放行，但每条仍各自签发一次性令牌、各自重新校验 scope。
- **AI 工具归类**——模型只提议动作类别，最终由操作员确认后写入 `tool.json`。

### 待实现

- 报告与复现管理。

### 明确不构建

- 将发现自动转化为可用利用代码（武器化）。
- 0day 主动验证（审计止步于线索，验证一律人工）。
- 对 AI 系统的破坏性攻击。
- 社会工程学自动化。
- 任何无人工确认的自动化执行路径。

---

## 报告纪律（硬性）

以下规则已写入 `skills/`，不是建议，是执行约束：

- 禁止仅凭版本号或路由相似性关联 CVE。
- 禁止以错误页面、重定向、单一带外回调作为可利用性证明。
- 禁止提交“读起来合理”但未实际执行过的 PoC。
- 未完成验证的发现一律标为低置信度，不得进报告主表。

---

## 快速开始

### 构建

```bash
cmake -B build
cmake --build build
```

产物包含 `pts-console` 主程序、`pts-kernel-selftest`、`pts-scope-sign`、`pts-toolctl`、`pts-threat`、`pts-agent-selftest`，以及 oakridge 对接相关的 `pts-modelctl`、`pts-oakridge-sync`、`pts-bridge-selftest`。完整构建与打包说明见 `docs/BUILD.md`。

### 签发 scope 并启动

```bash
# 1. 离线签发 scope
pts-scope-sign

# 2. 启动控制台，导入 scope 文件
pts-console
```

### 自检

```bash
pts-kernel-selftest      # 授权内核（105）
pts-agent-selftest       # 多 agent（端点白名单/技能加载）
pts-bridge-selftest      # oakridge 本地桥接 + llama.cpp 模型模块（43）
pts-modelctl --selftest  # 模型模块导入/激活/移除（25）
```

### 与 oakridge 编排层对接（本机桥接 + llama.cpp 模型模块）

oakridge 是只做编排的独立桌面应用：它分析情报、编排任务、**人工确认后签发 scope**，
再把授权任务下发到三个执行 agent。pts-console 这一端只新增两块能力：

**1）`llama.cpp` 模型模块化导入**（`pts-modelctl` / 设置 → 模型 → 模型模块）

```bash
pts-modelctl --import C:\models\qwen2.5-14b-instruct-q4_k_m.gguf --name Qwen2.5-14B --ctx 8192 --port 8080
pts-modelctl --list          # ★ = 当前激活模块
pts-modelctl --use qwen2.5-14b          # 写 config/llm.json：base_url=http://127.0.0.1:8080/v1, model=<served name>
```

- 任意 GGUF（llama.cpp 格式）都能导入为模块：`models/<id>/model.json`（只读描述）。
- 只校验 GGUF 文件头（魔数 `GGUF` + 版本 1..4），**不解析权重、不执行任何程序**；移除模块不删 GGUF。
- 激活只写 `config/llm.json`（OpenAI 兼容端点）——端点仍必须在签名 scope 的 `targets.llm_endpoints` 白名单内。

**2）oakridge 本地接口（有且仅有本机回环地址）**

pts-console 通过一个**只允许本机回环地址**（127.0.0.1 / ::1 / localhost）的本地接口，
从 oakridge 获取**授权任务**与**scope 签名**（`config/oakridge.json`）：

```json
{ "enabled": true, "base_url": "http://127.0.0.1:8721", "token": "<oakridge data/oakridge_endpoint.json 里的 token>" }
```

- 工具栏「**从 oakridge 同步…**」：`GET /oakridge/v1/scope` → 落盘 `config/engagement.oakridge.scope.json`
  → 交给**内核**验签加载（验签失败照旧降级只读）；`GET /oakridge/v1/tasks?agent=red` → 加入 AgentPanel 任务队列，
  逐条走现有总控/领域 agent 编排（agent 仍绕不过内核）；完成后 `POST /oakridge/v1/tasks/<id>/result` 回报。
- 非回环地址在加载/请求前即被拒绝，**一个字节都不会发出**（`pts-bridge-selftest` 覆盖）。
- headless：`pts-oakridge-sync [--scope-out <file>] [--tasks-json] [--report <task_id> --status done --summary "..."]`
- 详见 [`docs/OAKRIDGE-BRIDGE.md`](docs/OAKRIDGE-BRIDGE.md)。

---

## 目录结构

```text
pts-console/
├─ CMakeLists.txt
├─ README.md
├─ docs/
│  ├─ ARCHITECTURE.md       分层设计与数据流
│  ├─ SCOPE-FILE-SPEC.md    scope 格式、6 个强制点、只读降级
│  └─ BUILD.md              构建与打包
├─ skills/                  AI 代理技能定义（与语言无关）
├─ agents/                  各领域 agent 的专属技能
├─ orchestrator/            总控：任务拆解与汇总口径
├─ recon/                   情报侦察：资产发现
├─ network/                 网络服务：存活与版本识别
├─ web/                     Web 应用：应用层评估
├─ code_audit/              代码审计：静态分析与证据分层
├─ cloud/                   云态势：配置层评估
└─ threat/                  威胁建模：结构性推演
```

完整说明见 `docs/ARCHITECTURE.md` 与 `docs/SCOPE-FILE-SPEC.md`。

---

## 与同类框架的关系

PTS Console 不试图替代 Metasploit / Cobalt Strike / Sliver 等工具链，而是在它们之上加一层“授权—审计—急停”的编排内核。它的差异化在于：

- 内核强制，而不是靠模型自觉或上层脚本检查；
- 默认拒绝 + 签名 scope，空 scope 即 fail-closed；
- 原始终端与 AI 隔离，agent 无法触及不受管路径；
- 多 agent 只能提议，最终裁决权在内核与操作员。

这与 vervet（Ed25519 签名 scope manifest、authorize→engage→emit 单一审计管线）和 stavros-dsh-redteamer（scope-check、confirm-tiers、audit trails、空 scope 阻断一切）的设计哲学同构：硬约束在代码里，不在模型里。

---

## 许可证

本项目采用 MIT License。MIT 允许使用、复制、修改、合并、发布、分发、再许可和销售，唯一条件是保留版权声明与许可文本。

注意：MIT 是宽松许可证，不提供任何担保。作者不对使用本工具造成的任何直接或间接损害承担责任。使用者应自行确保使用场景符合当地法律法规与授权边界。

---

## 免责声明

本项目仅用于合法授权范围内的安全评估、红蓝对抗演练与安全研究。使用者必须确保对评估目标拥有明确授权，并遵守所在地区法律法规。任何未经授权的使用均与本项目作者无关。
