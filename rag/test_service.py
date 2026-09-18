"""RAG 服务接口集成测试。

需要服务已在运行。用法：

    E:\\apt_tool\\.venv\\Scripts\\python.exe rag\\test_service.py [base_url]

默认 base_url 为 http://127.0.0.1:8899
"""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8899"

PASS = 0
FAIL = 0


def check(ok: bool, name: str, detail: str = "") -> None:
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  PASS  {name}")
    else:
        FAIL += 1
        print(f"  FAIL  {name}  <- {detail}")


def call(method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    url = BASE + path
    data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json; charset=utf-8")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode("utf-8"))
        except Exception:
            return e.code, {}


def section(t: str) -> None:
    print(f"\n== {t}")


# --------------------------------------------------------------------- 健康检查

section("服务状态")

status, health = call("GET", "/health")
check(status == 200, "/health 可达", str(status))
if status == 200:
    cfg = health.get("config", {})
    check(cfg.get("auth_enabled") is False or cfg.get("auth_enabled") is True, "返回配置摘要")
    check("BM25" in str(cfg.get("embedding_backend", "")) or "http" in str(cfg.get("embedding_backend", "")),
          "报告检索后端", str(cfg.get("embedding_backend")))
    print(f"        数据目录: {cfg.get('data_dir')}")
    print(f"        检索后端: {cfg.get('embedding_backend')}")

# --------------------------------------------------------------------- 清洗预览

section("清洗预览（只跑清洗器，不写库）")

SECRET_TEXT = (
    "受影响主机 10.20.30.15 的配置文件里硬编码了访问密钥 "
    "AKIAIOSFODNN7EXAMPLE，并带有会话令牌 "
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop。"
    "该问题可导致凭证泄露，攻击者可直接访问对象存储。"
)

status, pv = call("POST", "/preview", {"title": "预览测试", "text": SECRET_TEXT})
check(status == 200, "/preview 可达", str(status))
if status == 200:
    counts = pv.get("redaction_counts", {})
    check("AKIAIOSFODNN7EXAMPLE" not in pv.get("text", ""), "预览里 AWS 密钥已被抹除")
    check("10.20.30.15" not in pv.get("text", ""), "预览里内网地址已被抹除")
    check(counts.get("aws_access_key", 0) >= 1, "统计了密钥脱敏", str(counts))
    check(counts.get("private_ip", 0) >= 1, "统计了内网地址脱敏", str(counts))
    check("可导致凭证泄露" in pv.get("text", ""), "分析文字保留")
    print(f"        脱敏统计: {counts}")
    print(f"        结果: {pv.get('text', '')[:100]}...")

# --------------------------------------------------------------------- 入库

section("入库门禁")

GOOD = {
    "title": "订单接口水平越权",
    "text": (
        "已认证用户可通过替换订单 ID 读取他人订单数据。"
        "服务端未做对象级归属校验，仅依赖前端隐藏 ID。"
        "验证方式：使用账号 A 的会话请求账号 B 的订单号，返回了对方完整数据。"
        "缓解措施：服务端增加对象级授权校验，且响应不区分「无权限」与「不存在」。"
    ),
    "confidence": "high",
    "verified": True,
    "engagement_id": "eng-demo",
    "tool": "manual",
}

BAD = {
    "title": "疑似注入",
    "text": "这个参数看起来可能存在注入问题，但没有实际验证过。",
    "confidence": "low",
    "verified": False,
}

status, ing = call("POST", "/ingest", {
    "collection": "eng-demo",
    "documents": [GOOD, BAD],
})
check(status == 200, "/ingest 可达", str(status))
if status == 200:
    check(ing.get("accepted") == 1, "只接受符合门禁的一条", json.dumps(ing, ensure_ascii=False)[:200])
    check(ing.get("rejected") == 1, "未验证的被拒")
    check(ing.get("chunks", 0) >= 1, "产生了分块")
    for d in ing.get("details", []):
        print(f"        - {d.get('title')}: {d.get('status')} {d.get('reason', '')}"
              f"{d.get('chunks', '')}")

# --------------------------------------------------------------------- 检索

section("中文检索")

status, q = call("POST", "/query", {
    "text": "越权 订单",
    "collections": ["eng-demo"],
    "top_k": 3,
})
check(status == 200, "/query 可达", str(status))
if status == 200:
    check(q.get("count", 0) >= 1, "检索到内容", f"count={q.get('count')}")
    for h in q.get("hits", []):
        meta = h.get("metadata", {})
        text = h.get("text", "")
        print(f"        [verified={meta.get('verified')} conf={meta.get('confidence')}] "
              f"{text[:60]}...")
    if q.get("hits"):
        check(bool(q["hits"][0]["metadata"].get("verified")), "元数据保留已验证标记")

section("collection 隔离")

status, q2 = call("POST", "/query", {
    "text": "越权 订单",
    "collections": ["另一个项目"],
    "top_k": 3,
})
check(status == 200, "跨 collection 查询不报错", str(status))
check(q2.get("count") == 0, "默认不会跨项目检索", f"count={q2.get('count')}")

# --------------------------------------------------------------------- 汇总

print()
print("-" * 44)
print(f"  通过 {PASS}   失败 {FAIL}")
print("-" * 44)

sys.exit(0 if FAIL == 0 else 1)
