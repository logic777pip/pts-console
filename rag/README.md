# RAG 渗透测试知识库

基于 LangChain 的本地知识库服务。把**已完成验证**的发现与报告清洗后存入，
后续评估时做检索增强。

## 为什么是独立进程

主程序是 C++/Qt，LangChain 是 Python。这里是一个本地 HTTP 服务，
只监听 127.0.0.1，由主程序通过 `RagClient` 调用。

主程序在知识库服务不可用时会降级运行（只提示，不影响其他功能）。

## 检索后端

| 后端 | 依赖 | 何时用 |
|---|---|---|
| **BM25**（默认） | `rank-bm25`，纯 Python | 离线可用，零模型依赖 |
| 向量 | 需要 embedding 端点 | 配置了 embedding 后才启用 |

默认走 BM25 是刻意的：向量检索要么下一个 2GB 的本地模型，
要么依赖外部 API。安全评估经常在内网隔离环境里做，
默认方案必须是能离线跑的。配置了 embedding 端点（OpenAI 兼容接口）
后可以切到向量检索，两者也可混合。

## 安装

```powershell
D:\pts-venv\Scripts\python.exe -m pip install -r rag\requirements.txt
```

> 虚拟环境在 `D:\pts-venv`（不在工程目录里）。原因是工程所在的 E 盘整体已满 ——
> 把 537 MB 的 Python 环境放到 D 盘可以腾出空间，也让工程目录只留源码。
> 换机器时需要重新建 venv，并同步修改 `build.bat` 与 `run_service.bat` 里的路径。

可选（按需）：

```powershell
# 向量检索后端
pip install chromadb
# 用 OpenAI 兼容接口做 embedding 时
pip install openai
```

## 启动

```powershell
rag\run_service.bat
```

或手动：

```powershell
D:\pts-venv\Scripts\python.exe -m uvicorn pts_rag.service:app --host 127.0.0.1 --port 8899 --app-dir rag
```

## 配置

环境变量（都有默认值）：

| 变量 | 默认 | 说明 |
|---|---|---|
| `PTS_RAG_HOST` | `127.0.0.1` | 监听地址。**不要**改成 0.0.0.0 |
| `PTS_RAG_PORT` | `8765` | 端口 |
| `PTS_RAG_DATA` | `rag_data` | 数据目录 |
| `PTS_RAG_TOKEN` | 空 | 访问令牌。为空时只允许本机且不校验 |
| `PTS_RAG_EMBED_BASE` | 空 | OpenAI 兼容 embedding 端点，如 `https://api.openai.com/v1` |
| `PTS_RAG_EMBED_MODEL` | 空 | embedding 模型名 |
| `PTS_RAG_EMBED_KEY` | 空 | embedding 端点密钥 |
| `PTS_RAG_REQUIRE_VERIFIED` | `1` | 只接受已验证/高置信度内容 |

## 接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/health` | 服务状态、后端、总文档数 |
| GET | `/stats` | 各 collection 的文档数 |
| POST | `/ingest` | 入库（经清洗器过滤） |
| POST | `/query` | 检索 |
| DELETE | `/collection/{name}` | 删除一个 collection |

## 数据隔离

**按 collection 隔离，默认不跨项目检索。** 一个 collection 通常对应一次
engagement。检索时如果不指定 collection，只会搜默认 collection。

这是刻意的：知识库最容易变成跨项目泄露渠道 —— A 客户的凭证、
内网拓扑、提取到的数据，流进 B 客户的分析上下文里。
要做跨项目复用，得显式指定 `collections` 列表。

## 入库过滤

所有内容必须经过 `sanitize.py`，它是唯一入库通道：

**硬性脱敏（不可关闭）**
- 各类密钥与令牌（AWS / GitHub / Slack / JWT / Bearer / 私钥块 / 通用 password=… 形式）
- 长 base64 / hex 二进制块（通常是 shellcode 或二进制载荷）
- 私网地址（泄露内网拓扑）

**可配置脱敏（默认开）**
- 邮箱、公网地址、主机名

**拒收**
- 清洗后内容过短的
- 命中"有效载荷"标记的代码块

**只收**
- 置信度 ≥ medium 且（已验证 或 操作员显式标记）

规则在 `sanitize.py` 里只收紧不放松。要放宽得改代码 ——
这是刻意的，因为"临时放宽一下"正是这类系统出事的典型路径。
