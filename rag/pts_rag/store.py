"""知识库存储与检索。

LangChain 承担的部分：文档模型（Document）、文本分块
（RecursiveCharacterTextSplitter）、检索器（BM25 / Ensemble）。
"""

from __future__ import annotations

import json
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from langchain_community.retrievers import BM25Retriever
from langchain_core.documents import Document
from langchain_text_splitters import RecursiveCharacterTextSplitter

from .config import CONFIG
from .sanitize import SanitizePolicy, SanitizeResult, eligible_for_ingest, sanitize


def tokenize(text: str) -> list[str]:
    """分词器。

    LangChain 的 BM25Retriever 默认按空白切分，对中文等于把整句当成一个词，
    检索基本失效。这里按字符切分 CJK、按词切分 ASCII。
    """
    tokens: list[str] = []
    buf: list[str] = []

    def flush() -> None:
        if buf:
            tokens.append("".join(buf))
            buf.clear()

    for ch in text.lower():
        if "\u4e00" <= ch <= "\u9fff" or "\u3040" <= ch <= "\u30ff":
            flush()
            tokens.append(ch)
        elif ch.isalnum() or ch in "_-./:":
            buf.append(ch)
        else:
            flush()
    flush()
    return tokens


_SPLITTER = RecursiveCharacterTextSplitter(
    chunk_size=CONFIG.chunk_size,
    chunk_overlap=CONFIG.chunk_overlap,
    # 中文标点放在前面，避免优先在英文句点上切
    separators=["\n\n", "\n", "。", "；", "！", "？", ". ", " ", ""],
    keep_separator=True,
)


@dataclass
class IngestOutcome:
    accepted: int = 0
    rejected: int = 0
    chunks: int = 0
    details: list[dict[str, Any]] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.details is None:
            self.details = []


class Collection:
    """一个 collection ≈ 一次 engagement。按 collection 隔离是默认行为。"""

    def __init__(self, name: str, path: Path):
        self.name = name
        self.path = path
        self._docs: list[Document] = []
        self._retriever: Any = None
        self._dirty = True
        self._loaded = False

    # ------------------------------------------------------------ 持久化

    def load(self) -> None:
        if self._loaded:
            return
        self._docs = []
        if self.path.exists():
            with self.path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        # 单行损坏不该让整个 collection 打不开
                        continue
                    self._docs.append(
                        Document(page_content=rec.get("text", ""),
                                 metadata=rec.get("metadata", {}))
                    )
        self._loaded = True
        self._dirty = True

    def append(self, docs: list[Document]) -> None:
        self.load()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as fh:
            for doc in docs:
                fh.write(json.dumps(
                    {"text": doc.page_content, "metadata": doc.metadata},
                    ensure_ascii=False,
                ))
                fh.write("\n")
        self._docs.extend(docs)
        self._dirty = True

    # ------------------------------------------------------------ 检索

    def _build_retriever(self) -> None:
        if not self._dirty and self._retriever is not None:
            return
        self.load()
        self._dirty = False

        if not self._docs:
            self._retriever = None
            return

        retrievers: list[Any] = []
        weights: list[float] = []

        bm25 = BM25Retriever.from_documents(
            self._docs,
            preprocess_func=tokenize,
            k=8,
        )
        retrievers.append(bm25)
        weights.append(0.6)

        # 向量检索：只有配置了 embedding 端点才启用。
        # 默认不启用是刻意的 —— 安全评估经常在内网隔离环境做，
        # 默认方案必须能离线跑。
        if CONFIG.embedding.enabled:
            vector = self._try_vector_retriever()
            if vector is not None:
                retrievers.append(vector)
                weights.append(0.4)

        if len(retrievers) == 1:
            self._retriever = retrievers[0]
        else:
            from langchain_community.retrievers import EnsembleRetriever

            total = sum(weights)
            self._retriever = EnsembleRetriever(
                retrievers=retrievers,
                weights=[w / total for w in weights],
            )

    def _try_vector_retriever(self) -> Any:
        try:
            from langchain_community.vectorstores import Chroma
        except ImportError:
            return None

        try:
            embeddings = self._make_embeddings()
            if embeddings is None:
                return None

            persist = CONFIG.data_dir / "chroma"
            persist.mkdir(parents=True, exist_ok=True)
            store = Chroma.from_documents(
                documents=self._docs,
                embedding=embeddings,
                collection_name=f"pts_{self.name}"[:63],
                persist_directory=str(persist),
            )
            return store.as_retriever(search_kwargs={"k": 8})
        except Exception:
            # 向量后端只是增强项，出问题就退回纯 BM25，不要让检索整个不可用
            return None

    @staticmethod
    def _make_embeddings() -> Any:
        try:
            from langchain_openai import OpenAIEmbeddings  # type: ignore
        except ImportError:
            try:
                from langchain_community.embeddings import OpenAIEmbeddings  # type: ignore
            except ImportError:
                return None

        try:
            return OpenAIEmbeddings(
                base_url=CONFIG.embedding.base_url,
                model=CONFIG.embedding.model,
                api_key=CONFIG.embedding.key_or_placeholder(),
                timeout=CONFIG.embedding.timeout,
            )
        except Exception:
            return None

    def search(self, query: str, k: int = 5) -> list[tuple[Document, float | None]]:
        self._build_retriever()
        if self._retriever is None:
            return []

        try:
            if hasattr(self._retriever, "k"):
                self._retriever.k = max(k, 1)
            hits = self._retriever.invoke(query)
        except Exception:
            return []

        out: list[tuple[Document, float | None]] = []
        for doc in hits[:k]:
            score = doc.metadata.get("score")
            out.append((doc, score if isinstance(score, (int, float)) else None))
        return out

    @property
    def count(self) -> int:
        self.load()
        return len(self._docs)

    def drop(self) -> None:
        self._docs = []
        self._retriever = None
        self._dirty = True
        self._loaded = True
        if self.path.exists():
            self.path.unlink()


class KnowledgeStore:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._collections: dict[str, Collection] = {}
        CONFIG.ensure_dirs()

    # ------------------------------------------------------------ collection

    def _collection(self, name: str) -> Collection:
        name = (name or "default").strip() or "default"
        if name not in self._collections:
            path = CONFIG.data_dir / "collections" / f"{name}.jsonl"
            self._collections[name] = Collection(name, path)
        return self._collections[name]

    def list_collections(self) -> dict[str, int]:
        with self._lock:
            base = CONFIG.data_dir / "collections"
            names = {c.name for c in self._collections.values()}
            if base.exists():
                for p in base.glob("*.jsonl"):
                    names.add(p.stem)
            return {n: self._collection(n).count for n in sorted(names)}

    def drop_collection(self, name: str) -> None:
        with self._lock:
            self._collection(name).drop()
            self._collections.pop(name, None)

    # ------------------------------------------------------------ 入库

    def ingest(
        self,
        *,
        collection: str,
        records: Iterable[dict[str, Any]],
        extra_policy: dict[str, Any] | None = None,
    ) -> IngestOutcome:
        policy = SanitizePolicy(
            redact_emails=CONFIG.redact_emails,
            redact_public_ips=CONFIG.redact_public_ips,
            strip_payload_blocks=CONFIG.strip_payload_blocks,
            max_chars=CONFIG.max_document_chars,
        )

        outcome = IngestOutcome()

        with self._lock:
            col = self._collection(collection)
            accepted_docs: list[Document] = []

            for rec in records:
                title = str(rec.get("title") or "").strip()
                body = str(rec.get("text") or "")
                confidence = str(rec.get("confidence") or "low")
                verified = bool(rec.get("verified"))
                override = bool(rec.get("operator_override"))

                ok, reason = eligible_for_ingest(
                    confidence=confidence,
                    verified=verified,
                    require_verified=CONFIG.require_verified,
                    operator_override=override,
                )
                if not ok:
                    outcome.rejected += 1
                    outcome.details.append({
                        "title": title, "status": "rejected", "reason": reason,
                    })
                    continue

                payload = f"{title}\n\n{body}" if title else body
                result: SanitizeResult = sanitize(payload, policy)
                if not result.ok:
                    outcome.rejected += 1
                    outcome.details.append({
                        "title": title,
                        "status": "rejected",
                        "reason": "；".join(result.rejects),
                    })
                    continue

                doc_id = str(rec.get("id") or uuid.uuid4())
                base_meta = {
                    "doc_id": doc_id,
                    "collection": col.name,
                    "title": title,
                    "source": str(rec.get("source") or ""),
                    "engagement_id": str(rec.get("engagement_id") or ""),
                    "confidence": confidence,
                    "verified": verified,
                    "operator_override": override,
                    "tool": str(rec.get("tool") or ""),
                    "action_class": str(rec.get("action_class") or ""),
                    "tags": list(rec.get("tags") or []),
                    "redactions": result.counts,
                    "ingested_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                }

                chunks = _SPLITTER.split_text(result.text)
                for idx, chunk in enumerate(chunks):
                    meta = dict(base_meta)
                    meta["chunk_index"] = idx
                    meta["chunk_total"] = len(chunks)
                    accepted_docs.append(Document(page_content=chunk, metadata=meta))

                outcome.accepted += 1
                outcome.chunks += len(chunks)
                outcome.details.append({
                    "title": title,
                    "status": "accepted",
                    "doc_id": doc_id,
                    "chunks": len(chunks),
                    "redactions": result.counts,
                })

            if accepted_docs:
                col.append(accepted_docs)

        return outcome

    # ------------------------------------------------------------ 检索

    def query(
        self,
        *,
        text: str,
        collections: list[str] | None = None,
        top_k: int = 5,
    ) -> list[dict[str, Any]]:
        names = [c.strip() for c in (collections or []) if c and c.strip()]
        if not names:
            names = ["default"]

        results: list[tuple[Document, float | None, str]] = []

        with self._lock:
            for name in names:
                col = self._collection(name)
                for doc, score in col.search(text, k=top_k):
                    results.append((doc, score, name))

        # 合并后按分数排（BM25 分数不可跨库比较，这里保持稳定顺序：
        # 有分数的排前面，同分按 collection 顺序）
        results.sort(key=lambda t: (t[1] is None, -(t[1] or 0.0)))

        out: list[dict[str, Any]] = []
        for doc, score, name in results[:top_k]:
            meta = dict(doc.metadata)
            meta["matched_collection"] = name
            out.append({
                "text": doc.page_content,
                "metadata": meta,
                "score": score,
            })
        return out


STORE = KnowledgeStore()
