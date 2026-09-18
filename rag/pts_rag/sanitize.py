"""入库前的清洗与格式化。

这是知识库的**唯一**入库关口。所有内容都必须过这里。

设计原则：宁可把有用的东西也抹掉，也不能让凭据或客户数据跨项目流动。
知识库一旦混入 A 客户的凭证或内网拓扑，它在 B 客户的分析上下文里
被检索出来只是时间问题。

分类：
  · 硬性脱敏  —— 密钥、令牌、私钥块、连接串口令（不可关闭）
  · 硬性剥离  —— 长 base64/hex 二进制块、可执行载荷代码块（不可关闭）
  · 硬性脱敏  —— 私网地址（泄露内网拓扑）
  · 可配置    —— 邮箱、公网地址
  · 拒收      —— 清洗后过短、或整体就是一段载荷
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# --------------------------------------------------------------------- 硬性规则

# 每条 (名称, 正则)。名称会出现在脱敏标记里，便于事后核对抹掉了什么。
_HARD_SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("private_key_block",
     re.compile(r"-----BEGIN[^-]{0,40}PRIVATE KEY-----.*?-----END[^-]{0,40}PRIVATE KEY-----",
                re.S)),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("stripe_key", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}")),
    ("basic_auth_url", re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s:@]{1,64}:[^/\s@]{1,128}@")),
    ("assigned_secret",
     re.compile(r"(?i)\b(?:password|passwd|pwd|secret|token|api[_\-]?key|apikey|access[_\-]?key"
                r"|client[_\-]?secret|private[_\-]?key)\b\s*[:=]\s*"
                r"(?!\s*(?:null|none|nil|true|false|undefined|redacted|\*{3,}|x{3,}|\.\.\.|"
                r"\[已脱敏[^\]]*\]|\[已剥离[^\]]*\]))"
                r"[\"']?([^\s\"',;]{6,})")),
]

# 长二进制块：通常是 shellcode、序列化载荷、导出的密钥材料
_HARD_BINARY_BLOB = re.compile(
    r"(?<![\w+/])(?:[A-Za-z0-9+/]{240,}={0,2}|(?:[0-9a-fA-F]{2}){240,})(?![\w+/])"
)

# 私网地址：泄露内网拓扑，而知识复用时几乎不需要具体地址
_HARD_PRIVATE_IPV4 = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|169\.254\.\d{1,3}\.\d{1,3})\b"
)

# --------------------------------------------------------------------- 可配置规则

_EMAIL = re.compile(r"\b[\w.+\-]+@[\w\-]+\.[\w.\-]{2,}\b")
_ANY_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# --------------------------------------------------------------------- 载荷剥离

# 这些标记出现在代码块里，说明该块是"可直接运行的利用载荷"。
# 只剥代码块，不动周围的分析文字 —— 报告里提到工具名本身是正常的。
_PAYLOAD_MARKERS: list[re.Pattern] = [
    re.compile(r"(?i)\bmsfvenom\b"),
    re.compile(r"(?i)\bmeterpreter\b"),
    re.compile(r"(?i)\bmimikatz\b"),
    re.compile(r"(?i)\b(?:nc|ncat|netcat)\b[^\n]{0,40}\s-e\s"),
    re.compile(r"(?i)/dev/tcp/"),
    re.compile(r"(?i)\b-bash\s+-i\b"),
    re.compile(r"(?i)\bpowershell\b[^\n]{0,80}-(?:enc|encodedcommand)\b"),
    re.compile(r"(?i)-windowstyle\s+hidden"),
    re.compile(r"(?i)\bIEX\s*\("),
    re.compile(r"(?i)New-Object\s+(?:Net\.)?WebClient"),
    re.compile(r"(?i)\bDownloadString\s*\("),
    re.compile(r"(?i)\bimport\s+socket[^\n]{0,40}\bsubprocess\b"),
    re.compile(r"(?i)\bshellcode\b"),
    re.compile(r"(?i)\basm\s*\(\s*['\"]"),
    re.compile(r"(?i)\bmmap\s*\([^)]*PROT_EXEC"),
    re.compile(r"(?i)\bfrom\s+ctypes\s+import[^\n]{0,40}VirtualAlloc"),
]

_FENCED_BLOCK = re.compile(r"```[^\n]*\n(.*?)```", re.S)
_INLINE_CODE = re.compile(r"`([^`\n]{1,400})`")

# 归一化用
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")


@dataclass
class SanitizePolicy:
    redact_emails: bool = True
    redact_public_ips: bool = False
    strip_payload_blocks: bool = True
    max_chars: int = 200_000
    min_chars: int = 40


@dataclass
class SanitizeResult:
    ok: bool = False
    text: str = ""
    redactions: list[str] = field(default_factory=list)
    rejects: list[str] = field(default_factory=list)

    @property
    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for label in self.redactions:
            out[label] = out.get(label, 0) + 1
        return out


def normalize(text: str) -> str:
    """去掉终端控制序列、异常字符，规范空白。"""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _ANSI.sub("", text)
    text = _ZERO_WIDTH.sub("", text)
    text = _CONTROL.sub("", text)
    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n{4,}", "\n\n\n", text)
    return text.strip()


def _mark(kind: str) -> str:
    return f"[已脱敏:{kind}]"


def _strip_payload_blocks(text: str, result: SanitizeResult) -> tuple[str, int]:
    """剥掉含利用载荷标记的代码块。返回 (处理后的文本, 被剥掉的字符数)。

    只剥代码块本身。报告里出现 "msfvenom" 这个词是正常的（工具说明、
    方法论章节），把整篇拒掉会损失真正的知识。
    """
    removed = 0

    def block_repl(m: re.Match) -> str:
        nonlocal removed
        body = m.group(1)
        for marker in _PAYLOAD_MARKERS:
            if marker.search(body):
                result.redactions.append("payload_block")
                removed += len(m.group(0))
                return "[已剥离:可执行载荷代码块]"
        return m.group(0)

    text = _FENCED_BLOCK.sub(block_repl, text)

    def inline_repl(m: re.Match) -> str:
        nonlocal removed
        body = m.group(1)
        for marker in _PAYLOAD_MARKERS:
            if marker.search(body):
                result.redactions.append("payload_inline")
                removed += len(m.group(0))
                return "[已剥离:载荷片段]"
        return m.group(0)

    text = _INLINE_CODE.sub(inline_repl, text)
    return text, removed


def sanitize(text: str, policy: SanitizePolicy | None = None) -> SanitizeResult:
    """清洗一段内容，决定它能不能进知识库。"""
    policy = policy or SanitizePolicy()
    result = SanitizeResult()

    if not text or not text.strip():
        result.rejects.append("空内容")
        return result

    work = normalize(text)
    original_len = len(work)

    if len(work) > policy.max_chars:
        work = work[: policy.max_chars]
        result.redactions.append("truncated")

    # ---- 硬性剥离：载荷 ----
    payload_removed = 0
    if policy.strip_payload_blocks:
        work, payload_removed = _strip_payload_blocks(work, result)

    # ---- 硬性脱敏：密钥 ----
    for name, pattern in _HARD_SECRET_PATTERNS:
        def repl(_m: re.Match, n: str = name) -> str:
            result.redactions.append(n)
            return _mark(n)

        work = pattern.sub(repl, work)

    # ---- 硬性脱敏：二进制块 ----
    def blob_repl(_m: re.Match) -> str:
        result.redactions.append("binary_blob")
        return "[已脱敏:二进制块]"

    work = _HARD_BINARY_BLOB.sub(blob_repl, work)

    # ---- 硬性脱敏：私网地址 ----
    def priv_repl(_m: re.Match) -> str:
        result.redactions.append("private_ip")
        return "[已脱敏:内网地址]"

    work = _HARD_PRIVATE_IPV4.sub(priv_repl, work)

    # ---- 可配置脱敏 ----
    if policy.redact_emails:
        def mail_repl(_m: re.Match) -> str:
            result.redactions.append("email")
            return "[已脱敏:邮箱]"

        work = _EMAIL.sub(mail_repl, work)

    if policy.redact_public_ips:
        # 放在私网地址之后，此时私网已被替换掉
        def ip_repl(_m: re.Match) -> str:
            result.redactions.append("public_ip")
            return "[已脱敏:地址]"

        work = _ANY_IPV4.sub(ip_repl, work)

    work = normalize(work)

    # ---- 长度与内容门槛 ----
    if len(work) < policy.min_chars:
        result.rejects.append(f"清洗后过短（{len(work)} 字符）")

    # 载荷剥离掉的字符占比过高 -> 这篇本来就是一段利用代码。
    #
    # 注意这里度量的是"被剥掉的载荷"，不是"所有被抹掉的东西"。
    # 早期写法是把所有 [已…] 标记都扣掉再比长度，结果是：
    # 做过密钥脱敏的正常记录剩余长度不够，被当成载荷误拒 ——
    # 脱敏越成功越容易被误拒，恰好把清洗器的作用倒过来了。
    if payload_removed and original_len and (payload_removed / original_len) > 0.7:
        result.rejects.append("清洗后无有效内容（原文基本是可执行载荷）")

    result.text = work
    result.ok = not result.rejects
    return result


# --------------------------------------------------------------------- 入库资格

_CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}


def eligible_for_ingest(
    *,
    confidence: str,
    verified: bool,
    require_verified: bool,
    operator_override: bool = False,
) -> tuple[bool, str]:
    """判断一条记录是否有资格入库。

    默认口径：置信度 >= medium 且（已验证 或 操作员显式标记）。

    这条规则的意义在于：知识库里的东西会被当成"已知结论"复用。
    把未验证的推测放进去，等于把推测洗成了事实 ——
    这正是无效报告在组织内传播的方式。
    """
    rank = _CONFIDENCE_RANK.get((confidence or "low").lower(), 0)

    if not verified and not operator_override:
        return False, "未验证（需要已验证状态，或操作员显式标记）"

    if rank < _CONFIDENCE_RANK["medium"]:
        return False, f"置信度不足（{confidence}）"

    if require_verified and not verified and not operator_override:
        return False, "服务端要求必须已验证"

    if operator_override and not verified:
        return True, "已入库（操作员显式标记，未验证）"

    return True, "已入库"
