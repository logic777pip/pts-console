"""FastAPI 服务。

只监听本机。没配访问令牌时强制要求来源为本机地址 ——
不要把这个服务暴露到网络上：里面是历次评估的发现摘要。
"""

from __future__ import annotations

import hmac
import logging
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

from .config import CONFIG
from .sanitize import SanitizePolicy, sanitize
from .store import STORE

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("pts-rag")

app = FastAPI(title="PTS RAG 知识库", version="0.1.0")

_LOCAL_HOSTS = {"127.0.0.1", "::1", "localhost"}


def require_auth(request: Request,
                 authorization: str | None = Header(default=None)) -> None:
    if CONFIG.token:
        expected = f"Bearer {CONFIG.token}"
        if not authorization or not hmac.compare_digest(authorization, expected):
            raise HTTPException(status_code=401, detail="令牌无效")
        return

    # 没配令牌：只接受本机来源
    host = request.client.host if request.client else ""
    if host not in _LOCAL_HOSTS:
        raise HTTPException(
            status_code=403,
            detail="服务未配置访问令牌，只接受本机请求",
        )


# --------------------------------------------------------------------- 模型


class DocumentIn(BaseModel):
    text: str
    title: str = ""
    source: str = ""
    engagement_id: str = ""
    confidence: str = "low"
    verified: bool = False
    operator_override: bool = False
    tool: str = ""
    action_class: str = ""
    tags: list[str] = Field(default_factory=list)
    id: str | None = None


class IngestRequest(BaseModel):
    collection: str = "default"
    documents: list[DocumentIn]


class QueryRequest(BaseModel):
    text: str
    collections: list[str] = Field(default_factory=list)
    top_k: int = 5


class PreviewRequest(BaseModel):
    text: str
    title: str = ""


# --------------------------------------------------------------------- 接口


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "config": CONFIG.describe(),
        "collections": STORE.list_collections(),
    }


@app.get("/stats")
def stats() -> dict[str, Any]:
    cols = STORE.list_collections()
    return {
        "collections": cols,
        "total_documents": sum(cols.values()),
    }


@app.post("/ingest", dependencies=[Depends(require_auth)])
def ingest(req: IngestRequest) -> dict[str, Any]:
    if not req.documents:
        raise HTTPException(status_code=400, detail="documents 为空")

    outcome = STORE.ingest(
        collection=req.collection,
        records=[d.model_dump() for d in req.documents],
    )

    log.info("ingest collection=%s accepted=%d rejected=%d chunks=%d",
             req.collection, outcome.accepted, outcome.rejected, outcome.chunks)

    return {
        "collection": req.collection,
        "accepted": outcome.accepted,
        "rejected": outcome.rejected,
        "chunks": outcome.chunks,
        "details": outcome.details,
    }


@app.post("/preview", dependencies=[Depends(require_auth)])
def preview(req: PreviewRequest) -> dict[str, Any]:
    """只跑清洗器，不写库。让操作员先看清会抹掉什么。"""
    policy = SanitizePolicy(
        redact_emails=CONFIG.redact_emails,
        redact_public_ips=CONFIG.redact_public_ips,
        strip_payload_blocks=CONFIG.strip_payload_blocks,
        max_chars=CONFIG.max_document_chars,
    )
    payload = f"{req.title}\n\n{req.text}" if req.title else req.text
    result = sanitize(payload, policy)
    return {
        "ok": result.ok,
        "rejects": result.rejects,
        "redaction_counts": result.counts,
        "text": result.text,
    }


@app.post("/query", dependencies=[Depends(require_auth)])
def query(req: QueryRequest) -> dict[str, Any]:
    if not req.text.strip():
        raise HTTPException(status_code=400, detail="查询文本为空")

    if len([c for c in req.collections if c.strip()]) > 1:
        # 跨 collection 检索是显式动作，留一条日志便于事后核对
        log.warning("跨 collection 检索: %s", req.collections)

    hits = STORE.query(
        text=req.text,
        collections=req.collections,
        top_k=max(1, min(req.top_k, 50)),
    )
    return {"query": req.text, "count": len(hits), "hits": hits}


@app.delete("/collection/{name}", dependencies=[Depends(require_auth)])
def drop_collection(name: str) -> dict[str, Any]:
    STORE.drop_collection(name)
    log.info("删除 collection=%s", name)
    return {"dropped": name}


def main() -> None:
    import uvicorn

    if CONFIG.host not in _LOCAL_HOSTS:
        log.warning(
            "监听地址为 %s，服务将可被网络访问。知识库里是历次评估的发现摘要，"
            "请确认这是有意的，并且已配置访问令牌。", CONFIG.host)

    if not CONFIG.token and CONFIG.host not in _LOCAL_HOSTS:
        raise SystemExit(
            "拒绝启动：监听地址不是本机，却没有配置 PTS_RAG_TOKEN。")

    log.info("数据目录: %s", CONFIG.data_dir)
    log.info("检索后端: %s",
             CONFIG.embedding.base_url if CONFIG.embedding.enabled else "BM25（离线）")

    uvicorn.run(app, host=CONFIG.host, port=CONFIG.port, log_level="info")


if __name__ == "__main__":
    main()
