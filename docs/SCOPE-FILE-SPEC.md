# Scope 文件规范 v1.0

授权范围是**唯一**能解锁动作的凭据。没有有效 scope 文件时，应用以纯只读模式启动（仅 OSINT 公开数据查询）。

## 文件格式

JSON，UTF-8，扩展名 `.scope.json`。示例：

```json
{
  "scope_version": "1.0",
  "engagement_id": "engagement-2026-Q3-001",
  "issued_by": {
    "organization": "Example Corp Security",
    "contact": "security@example.com",
    "authorization_ref": "AUTH-2026-0871"
  },
  "issued_at": "2026-09-01T09:00:00+08:00",
  "not_before": "2026-09-01T00:00:00+08:00",
  "not_after": "2026-09-30T23:59:59+08:00",

  "targets": {
    "cidrs": ["10.20.30.0/24", "203.0.113.10/32"],
    "domains": ["app.example.com", "*.test.example.com"],
    "urls": ["https://app.example.com/"],
    "cloud_accounts": ["aws:111122223333", "aliyun:acct-xxxx"],
    "llm_endpoints": ["https://llm.example.com/v1"],
    "mobile_base_stations": []
  },

  "excluded": {
    "cidrs": ["10.20.30.240/28"],
    "domains": ["billing.example.com"],
    "reason": "生产计费系统，不在本次范围"
  },

  "permitted_actions": [
    "passive_recon",
    "osint_lookup",
    "active_scan",
    "service_fingerprint",
    "content_discovery",
    "auth_testing",
    "fuzzing"
  ],

  "denied_actions": [
    "denial_of_service",
    "data_exfiltration",
    "persistence",
    "social_engineering",
    "physical",
    "supply_chain",
    "llm_data_extraction"
  ],

  "requires_approval": [
    "exploit_verification",
    "credential_use",
    "write_action",
    "cloud_mutation"
  ],

  "limits": {
    "max_concurrency": 2,
    "max_requests_per_second": 5,
    "max_scan_duration_minutes": 120
  },

  "signature": {
    "alg": "HMAC-SHA256",
    "key_id": "operator-key-2026",
    "value": "base64:..."
  }
}
```

## 签名与验证

1. `signature` 字段置空后，对**其余全部字段**做规范化 JSON 序列化（键排序、无多余空白），UTF-8 编码。
2. 用 `key_id` 对应的密钥做 HMAC-SHA256，与 `signature.value` 比对。
3. 密钥存于 OS 凭据管理器或应用目录下 `keys/`（受 NTFS ACL 保护，不入版本控制）。
4. 验签失败 → 拒绝启动到活动模式，仅保留只读模式，并在 UI 显著位置提示。
5. 任何字段被修改都会导致验签失败——**scope 不可在应用内编辑**，只能替换为新签名文件。

## 强制点

| 阶段 | 校验内容 | 失败行为 |
|---|---|---|
| 启动 | 验签、时间窗、文件存在性 | 降级只读模式 |
| 计划生成 | 每个目标是否在 `targets` 且不在 `excluded`；动作是否在 `permitted_actions` | 拒绝加入计划，提示原因 |
| 令牌签发 | 同上 + 动作是否属 `requires_approval` + 并发与速率上限 | 拒绝签发；需批准则弹二次确认 |
| 适配器 spawn | 解析后的最终目标再次校验（防参数拼接/DNS 重绑定） | 终止进程，写审计 |
| 运行中 | 每 30s 复查时间窗与 kill switch | 超窗即终止全部任务并锁定 |
| 出站 | 目标 IP 归属校验（防重定向逃逸） | 阻断连接，写审计 |

### 目标匹配规则
- CIDR：标准包含判断，`excluded` 优先于 `targets`。
- 域名：精确匹配 + 通配符 `*.x.com` 仅匹配一级子域，**不匹配**多级或裸域。
- URL：主机须命中 domains 或 cidrs 之一；协议与端口须在允许集内。
- 匹配前先解析 DNS 并校验解析结果 IP 也在范围内；解析结果变化时重新校验（防 DNS 重绑定）。

### 默认拒绝
`permitted_actions` 未列出的动作一律拒绝。新增动作类型需更新 scope 并重新签名，不能在应用内临时放开。

## Kill switch

- UI 常驻按钮 + 全局快捷键。
- 触发后：终止全部子进程、清空任务队列、锁定至手动解锁。
- 解锁需重新验签 scope 并输入操作员凭据。
- 解锁事件写入审计链，标记为高优先级。

## 时间窗

`not_before` 之前与 `not_after` 之后均不可执行任何非只读动作。过期状态持久化到磁盘，
进程重启后仍然生效，避免通过重启规避。

## 只读模式

无有效 scope、验签失败、超窗、锁定状态下，应用进入只读模式：

- 允许：OSINT 公开数据查询（RDAP/WHOIS、DNS、CT 日志、ASN、TLS 证书、被动 DNS）、本地已有结果浏览、报告查看。
- 禁止：任何向目标发包的动作，包括端口扫描与指纹识别。
