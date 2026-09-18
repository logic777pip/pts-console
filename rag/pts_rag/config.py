"""服务配置。

全部可通过环境变量覆盖，便于主程序在启动子进程时注入。
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _env_bool(name: str, default: bool) -> bool:
    raw = _env(name)
    if not raw:
        return default
    return raw.lower() in {"1", "true", "yes", "on"}


@dataclass
class EmbeddingConfig:
    """OpenAI 兼容的 embedding 端点配置。留空则只用 BM25。"""

    base_url: str = field(default_factory=lambda: _env("PTS_RAG_EMBED_BASE"))
    model: str = field(default_factory=lambda: _env("PTS_RAG_EMBED_MODEL"))
    api_key: str = field(default_factory=lambda: _env("PTS_RAG_EMBED_KEY"))
    timeout: int = 30

    @property
    def enabled(self) -> bool:
        return bool(self.base_url and self.model)

    def key_or_placeholder(self) -> str:
        # 自建的 OpenAI 兼容端点往往不校验密钥
        return self.api_key or "not-needed"


@dataclass
class Config:
    host: str = field(default_factory=lambda: _env("PTS_RAG_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: int(_env("PTS_RAG_PORT", "8765")))
    data_dir: Path = field(
        default_factory=lambda: Path(_env("PTS_RAG_DATA", "rag_data")).resolve()
    )
    token: str = field(default_factory=lambda: _env("PTS_RAG_TOKEN"))

    embedding: EmbeddingConfig = field(default_factory=EmbeddingConfig)

    # 只接受已验证或高置信度内容。可以在配置里关掉，但默认开。
    require_verified: bool = field(
        default_factory=lambda: _env_bool("PTS_RAG_REQUIRE_VERIFIED", True)
    )

    # 清洗器开关。注意：密钥脱敏与二进制块剥离是硬性的，这里控制不了。
    redact_emails: bool = field(default_factory=lambda: _env_bool("PTS_RAG_REDACT_EMAILS", True))
    redact_public_ips: bool = field(
        default_factory=lambda: _env_bool("PTS_RAG_REDACT_PUBLIC_IPS", False)
    )
    strip_payload_blocks: bool = field(
        default_factory=lambda: _env_bool("PTS_RAG_STRIP_PAYLOAD_BLOCKS", True)
    )

    # 分块
    chunk_size: int = 1200
    chunk_overlap: int = 150

    # 单条文档长度上限，超过截断
    max_document_chars: int = 200_000

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)

    def describe(self) -> dict:
        return {
            "host": self.host,
            "port": self.port,
            "data_dir": str(self.data_dir),
            "auth_enabled": bool(self.token),
            "embedding_backend": (
                f"{self.embedding.base_url} ({self.embedding.model})"
                if self.embedding.enabled
                else "disabled (BM25 only)"
            ),
            "require_verified": self.require_verified,
            "redact_emails": self.redact_emails,
            "redact_public_ips": self.redact_public_ips,
            "strip_payload_blocks": self.strip_payload_blocks,
        }


CONFIG = Config()
