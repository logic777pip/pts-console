# PTS Console

授权范围内的安全评估工作台。便携式 Windows 应用：整个文件夹拷贝即用，不依赖安装。

> **定位**：把已有工具链（nmap / xray / wafw00f / hashcat / 云存储枚举 / OSINT）统一到一个人工监管的编排层下，
> 所有动作默认拒绝，仅在**签名授权的 scope 文件**覆盖范围内执行。

---

## 安全模型（不可配置、不可绕过）

这是本项目的核心，不是可选项：

1. **默认拒绝** — 未在 scope 文件中显式允许的目标与动作，一律不执行。
2. **内核在执行路径之下** — 适配层拿不到 `AuthorizationToken` 就无法启动进程。
   UI 被绕过、脚本直接调用适配器，仍然会被拒绝。
3. **全程人工监管** — AI 只做分析与建议，动作由人批准。
4. **敏感命令二次确认** — 绑定到动作指纹（目标+工具+参数哈希+时间戳），
   当次有效，**不可缓存、不可批量**。
5. **执行前二次校验** — 目标解析出的**每一个**地址都要在范围内，
   挡住 DNS 重绑定与重定向逃逸。
6. **防篡改审计链** — 哈希链式追加日志，任一条被改动或删除都能检出。不可关闭。
7. **急停 + 锁定持久化** — 一键停止全部任务并锁定；锁定状态写盘，重启不可绕过。
8. **自主度只能收紧，不能放松** — 多 agent 协同时会自主放行只读与主动动作，
   但自主度由**签发方在 scope 里用密钥设定**，agent 与模型都改不了；
   而且它只提供"更严"的选项（例如要求主动动作也需确认、限制自动放行总量）。
   敏感动作恒需逐条确认，硬性禁止恒拒绝 —— 没有任何开关能改变这两条。
9. **原始终端在安全模型之外，且 AI 不可达** — 控制台有一个可切的
   「原始终端」模式，把输入当 cmd 命令行直接执行，不解析、不校验范围。
   这一页**不属于受管系统**：它只对操作员开放，每一条命令以 `raw_shell`
   记进审计链。agent 到不了这里 —— 它们的唯一执行出口是 `ProcessRunner`，
   而那要求内核签发的令牌。

详见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) 与 [`docs/SCOPE-FILE-SPEC.md`](docs/SCOPE-FILE-SPEC.md)。

---

## 能力边界

### 已实现
- **授权与范围强制内核**（C++，依赖 Qt Core + Network）—— 签名 scope、目标白名单、
  排除优先、CIDR 完整包含判定、时间窗、默认拒绝、并发上限、速率限制、审计链。
- **工具发现与调用**—— 扫描 `tools/` 目录自动识别工具、内置知识库匹配、
  `tool.json` 清单扩展、受内核管控的命令控制台、面向 AI 代理的目录接口。
- **漏洞审计流水线** —— 编排本地只读审计工具（semgrep / bandit / trivy /
  checkov / gitleaks / pip-audit），输出归一到统一结构并去重，导出 Markdown。
- **RAG 渗透测试知识库**（基于 LangChain，独立 Python 服务）——
  高置信度/已验证结果清洗后入库，支持中文检索，按 engagement 隔离。
- **MCP 接口** —— 可配置 MCP 服务端（地址 / API Key / 自定义头 / 超时 /
  默认动作类别），自动发现远端工具并登记进工具表。
- **OSINT 情报面板** —— RDAP/WHOIS、DNS（A/AAAA/CNAME/MX/NS/TXT）、
  IP 地理定位、CT 日志子域枚举。全部基于公开数据源，不接触评估目标。
- **地图视图** —— 自绘瓦片地图，支持平移缩放、OSINT 结果打点。
  不引 QtWebEngine（便携包体积可控）。
- **内核自检** —— `pts-kernel-selftest`，105 个用例，含 NIST / RFC 4231 密码学向量。
- **签发工具** —— `pts-scope-sign`，离线签发/校验 scope。
- **代理接口** —— `pts-toolctl`，输出工具清单 + 当前授权约束的 JSON。
- **威胁建模推演引擎** —— 把业务流程写成图（节点/转换/不变式），穷举路径后
  产出六类结构性结论：权限跃迁、未校验转换、跨信任边界、不变式冲突、
  时序异常、缺失保护。带图形化视图与无头出图（`pts-threat`）。
  所有结论都是**假设**，默认置信度 low，带可证伪点。
- **多 agent 协同** —— 内置总控 + 6 个领域 agent（情报侦察 / 网络服务 / Web 应用 /
  代码审计 / 云态势 / 威胁建模），每个 agent 有独立技能集。总控把一句意图拆成
  领域单一的子任务并派发，各 agent 自主推理 → 提议 → 经内核裁决 → 执行 → 观察。
  **agent 只能提议，绕不过内核**；模型端点必须在 scope 白名单内，否则一个字节不发。
- **原始终端** —— 控制台可切到原始终端模式，当作普通 cmd 使用。
  这一页不受范围约束（也没法受），只对操作员开放，全部命令进审计链。
- **批量批准** —— 待批准列表支持多选批量放行。每条仍各自签发一次性令牌、
  各自重新校验 scope；省的只是点击次数。
- **AI 工作区** —— agent 可在 `workspace/` 内自行创建文件（写分析脚本、归集结果）。
  路径检查把写入硬限在沙箱内（挡 `../`、绝对路径、符号链接）。
  **写入不等于执行**：AI 写的脚本不会自动跑，要跑得先登记成工具并归类。
- **AI 工具归类** —— 遇到未声明的工具，可让模型读 `--help` 输出提议一个动作类别。
  模型**只提议**，最终类别由操作员确认或修改后写入 `tool.json`。
  探测本身走敏感档（执行未知二进制需当次确认）。

### 待实现
- 报告与复现管理
- LLM / Agent 红队测试面板

### 明确不构建
- 将发现自动转化为可用利用代码（武器化）
- 0day 的主动验证（审计止步于线索，验证一律人工）
- 对 AI 系统的破坏性攻击
- 社会工程学自动化
- 任何无人工确认的自动化执行路径

### 报告纪律（硬性，已写入 skills）
- 禁止仅凭版本号或路由相似性关联 CVE
- 禁止以错误页面、重定向、单一带外回调作为可利用性证明
- 禁止提交"读起来合理"但未实际执行过的 PoC
- 未完成验证的发现一律标为**低置信度**，不得进报告主表

---

## 目录结构

```
pts-console/
  CMakeLists.txt
  README.md
  docs/
    ARCHITECTURE.md          分层设计与数据流
    SCOPE-FILE-SPEC.md       scope 格式、6 个强制点、只读降级
    BUILD.md                 构建与打包
  skills/                    AI 代理技能定义（与语言无关）
    agents/                     各领域 agent 的专属技能
      orchestrator/               总控：任务拆解与汇总口径
      recon/                      情报侦察：资产发现
      network/                    网络服务：存活与版本识别
      web/                        Web 应用：应用层评估
      code_audit/                 代码审计：静态分析与证据分层
      cloud/                      云态势：配置层评估
      threat/                     威胁建模：结构性推演
    scope-authorization.md       所有任务的前置门禁
    tool-invocation.md           工具调用协议（代理必读）
    vulnerability-discovery.md   纯静态审计，不驱动目标
    evidence-and-verification.md L0–L4 证据分层
    threat-model-dual-perspective.md 攻防双视角推演
    llm-agent-redteam.md         授权范围内的 LLM 测试
    report-confidence.md         置信度与报告准入
  src/
    core/                    授权内核
      Crypto.*               SHA-256 / HMAC-SHA256，自包含
      Scope.*                scope 模型、规范化、验签
      TargetMatcher.*        CIDR 包含/重叠、域名通配符匹配
      AuditChain.*           哈希链审计
      Kernel.*               决策中枢
      AppPaths.*             便携路径解析
    tools/
      ToolRegistry.*         工具发现、内置知识库、manifest、代理目录
      ProcessRunner.*        受内核管控的进程执行器
      CommandParser.*        命令 -> 结构化请求（含目标提取）
    audit/
      Finding.h              统一发现结构
      OutputParser.cpp       各审计工具输出的解析
      AuditPipeline.*        阶段编排、证据归档、去重
    rag/
      RagClient.*            RAG 服务客户端 + 连接配置读写
    mcp/
      McpConfig.*            MCP 服务端配置读写
      McpClient.*            JSON-RPC / Streamable HTTP 客户端
    threat/
      ThreatModel.*          流程模型（节点 / 转换 / 不变式）
      FlowAnalyzer.*         六类结构性推演
    agent/
      AgentTypes.h           领域、任务、提议、事件
      SkillLibrary.*         技能载入（skills/ 与 skills/agents/<role>/）
      LlmClient.*            OpenAI 兼容客户端 + 端点白名单强制
      Agent.*                单领域 agent：推理 → 提议 → 执行 → 观察
      Orchestrator.*         总控：拆解、派发、汇总
    cli/
      scope_sign.cpp         签发/校验工具
      kernel_selftest.cpp    内核自检
      toolctl.cpp            工具发现与代理接口
      threat_analyze.cpp     威胁推演 CLI
      agent_selftest.cpp     多 agent 框架离线自检
    osint/
      OsintService.*         公开数据源客户端
    ui/
      MainWindow.*           主窗口
      MapView.*              自绘地图
      OsintPanel.*           情报面板
      ToolPanel.*            工具列表与人工调用快捷入口
      ConsolePanel.*         受内核管控的命令控制台
      AuditPanel.*           审计流水线面板
      ThreatGraphView.*      威胁模型图形视图
      ThreatPanel.*          威胁建模推演面板
      AgentPanel.*           多 agent 协同面板（活动流 + 人工确认队列）
      SettingsDialog.*       设置（RAG 连接 + MCP 服务端 + 模型）
    main.cpp
  threat-models/             威胁模型样例与格式说明
  rag/                       RAG 知识库服务（Python / LangChain）
    pts_rag/sanitize.py      入库前清洗（唯一入库关口）
    pts_rag/store.py         LangChain 文档处理与检索
    pts_rag/service.py       FastAPI 接口
    selftest.py              清洗器与检索自检
    test_service.py          服务接口集成测试
  test-tools/                发现与解析的测试夹具
  workspace/                 agent 工作区（沙箱，写入硬限在此目录内）
  packaging/
    portable.ps1             便携打包（windeployqt + 启动脚本 + 自检）
```

---

## 快速开始

```powershell
# 1. 构建（依赖见 docs/BUILD.md）
cmake -S . -B build/release -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build/release

# 2. 先跑内核自检
.\build\release\pts-kernel-selftest.exe

# 3. 签发一份授权范围
.\build\release\pts-scope-sign.exe --generate-key keys\operator.key
.\build\release\pts-scope-sign.exe --template config\scope.json
#    编辑 config\scope.json 填好目标与时间窗
.\build\release\pts-scope-sign.exe --sign config\scope.json `
    --key keys\operator.key --out config\engagement.scope.json

# 4. 启动 GUI
.\build\release\pts-console.exe
```

---

## 工具目录与调用

把工具放进 `tools/`，子目录随意，应用启动时自动扫描。

### 自动识别

内置知识库覆盖：nmap / xray / wafw00f / nuclei / sslyze / semgrep / bandit /
gitleaks / trufflehog / pip-audit / trivy / grype / syft / checkov /
scoutsuite / prowler / hashcat / dig / whois。

文件名对得上就自动拿到对应的动作类别，比如 `tools\nmap\nmap.exe` → `active_scan`（需在范围内）。

> 内置表刻意只收录**审计 / 扫描 / 情报**类工具 —— 与项目边界一致。
> 会直接落到利用与数据导出的工具不进这张表，需要你自己写 `tool.json` 声明。

### 未声明的工具

不在内置表里、又没有 `tool.json` 的，会显示为「未声明」，动作类别 `Unknown`，
**一律不可执行**。这是刻意的：必须先说清楚一个工具会做什么，它才能碰任何东西。

### 三种调用方式

1. **界面快捷** — 「工具」页签选中工具 → 「填入控制台」 → 改好目标 → 运行。
2. **命令控制台** — 「控制台」页签直接输入命令。
   > 这**不是**通用 shell。命令会先解析出工具与目标，经内核裁决后才执行。
   > 不做裸 shell 的原因：一个能跑任意命令的终端会让授权范围与审计链同时失效。
3. **AI 代理** — `pts-toolctl --catalog` 输出工具清单 + 当前授权约束，
   代理据此提出命令，再经同一条内核通道执行。协议见 `skills/tool-invocation.md`。

### 解析与判定

```powershell
pts-toolctl.exe --list --tools-dir tools
pts-toolctl.exe --explain "nmap -sV 10.20.30.15" --tools-dir tools --scope config\engagement.scope.json --key keys\operator.key
```

`--explain` 只解析与判定，**不执行**，用于预演。

目标提取的口径（偏保守）：

- IP / CIDR / URL 无歧义，无论位置一律视为目标。
- 主机名紧跟选项时会被保守跳过（因为无法区分 `app.example.com` 和 `report.txt`），
  确需指定时用 `--` 分隔：`nmap -sV -sC -- app.example.com`
- 不支持目标清单文件（`-iL` 等）—— 文件内容无法逐个校验。

### 工作文件夹里已有工具的处置

| 工具 | 处理 |
|---|---|
| `nmap`、`xray`、`Wafw00f` | 内置表已覆盖，放进 `tools/` 即自动识别为 `active_scan` |
| `hashcat` | 内置表已覆盖，归入 `credential_use`，每次调用需当次批准 |
| `i2p` | **不接入**。匿名网络会让审计链无法归因动作到操作员 |
| 海康威视综合漏洞工具（含 webshell 与带外域） | **不接入**。针对真实设备的利用与落地工具，不给它写自动适配器 |

---

## RAG 知识库

独立 Python 服务（`rag/`，基于 LangChain），主程序通过本地 HTTP 调用。
服务未启动时应用照常工作，只是知识库功能不可用。

```powershell
pip install -r rag\requirements.txt
rag\run_service.bat
```

**检索后端默认是 BM25**（纯 Python，零模型依赖）。这是刻意的：
安全评估经常在内网隔离环境做，默认方案必须能离线跑。
配置了 OpenAI 兼容的 embedding 端点后可切到向量检索。

**入库是单向的、带门禁的：**

| 环节 | 规则 |
|---|---|
| 资格 | 置信度 ≥ medium 且（已验证 或 操作员显式标记） |
| 硬性脱敏 | 密钥、令牌、私钥块、连接串口令、长二进制块、内网地址 |
| 可配置脱敏 | 邮箱、公网地址 |
| 硬性剥离 | 含利用载荷标记的代码块（周围分析文字保留） |

**按 collection 隔离，默认不跨项目检索。** 知识库最容易变成跨项目泄露渠道 ——
A 客户的凭证与内网拓扑流进 B 客户的分析上下文里。要跨项目复用得显式指定。

## MCP 接口

在「设置 → MCP 服务端」里配置地址、API Key、自定义头、超时与默认动作类别，
连接后可自动发现对方提供的工具。

**远端工具默认不可执行。** 它们会被登记为 `mcp:<服务端>:<工具名>`，
动作类别为 `Unknown` —— 内核一律拒绝，直到操作员在设置里指派。
理由与本地工具一致：必须先说清楚一个工具会做什么，它才能碰任何东西。

---

## 当前状态

内核、工具发现与调用、漏洞审计、RAG 知识库、MCP 接口、OSINT、地图、打包
均已完成并通过自检（内核 105 用例 + RAG 43 用例）。
威胁建模引擎、报告层待实现。

构建环境需要 Qt 6.4+ 与 CMake 3.21+ —— 见 [`docs/BUILD.md`](docs/BUILD.md)。
本机已验证的可用组合：**Qt 6.8.3 MinGW + aqt 的 mingw1310**（MSVC 路径因缺 Windows SDK 不可用）。
