"""Indexes Markdown runbooks into Qdrant (section-level chunks) and serves semantic search."""

from __future__ import annotations

import asyncio
import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from qdrant_client import AsyncQdrantClient
from qdrant_client.models import Distance, PointStruct, VectorParams

from responder.config import Settings
from responder.context.embedder import HashingEmbedder
from responder.observability import get_logger

log = get_logger("context.runbooks")

_NAMESPACE = uuid.UUID("6f1c2a52-8d9b-4c3e-9a57-1b2c3d4e5f60")
_FRONTMATTER_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.S)
_CATEGORY_BOOST = 0.15


@dataclass(frozen=True)
class RunbookChunk:
    runbook_id: str
    title: str
    category: str
    section: str
    text: str
    score: float = 0.0

    def render(self) -> str:
        return f"[{self.runbook_id} · {self.section}]\n{self.text.strip()}"


def parse_runbook(path: Path) -> list[RunbookChunk]:
    raw = path.read_text(encoding="utf-8")
    meta: dict[str, str] = {}
    match = _FRONTMATTER_RE.match(raw)
    if match:
        for line in match.group(1).splitlines():
            key, _, value = line.partition(":")
            if key.strip():
                meta[key.strip()] = value.strip()
        raw = raw[match.end():]
    runbook_id = meta.get("id", path.stem)
    title = meta.get("title", path.stem)
    category = meta.get("category", "GENERAL")
    keywords = meta.get("keywords", "")

    chunks: list[RunbookChunk] = []
    for block in re.split(r"(?m)^(?=## )", raw):
        block = block.strip()
        if not block.startswith("## "):
            continue
        heading, _, body = block.partition("\n")
        section = heading.lstrip("# ").strip()
        # Prefix title + keywords so every chunk carries its runbook's topical signal.
        text = f"{title}. {section}.\n{body.strip()}"
        chunks.append(RunbookChunk(runbook_id, title, category, section, text + f"\nKeywords: {keywords}"))
    return chunks


class RunbookIndex:
    def __init__(self, settings: Settings) -> None:
        self._s = settings
        self._embedder = HashingEmbedder(settings.embedding_dim)
        self._client: AsyncQdrantClient | None = None
        self.indexed_chunks = 0

    async def _connect(self) -> AsyncQdrantClient:
        url = self._s.qdrant_url
        if url == ":memory:":
            return AsyncQdrantClient(location=":memory:")
        client = AsyncQdrantClient(url=url, timeout=10)
        for attempt in range(30):
            try:
                await client.get_collections()
                return client
            except Exception as exc:  # noqa: BLE001
                if attempt == 29:
                    raise
                log.info("qdrant_waiting", attempt=attempt + 1, error=repr(exc)[:200])
                await asyncio.sleep(1)
        raise RuntimeError("unreachable")

    async def start(self) -> None:
        self._client = await self._connect()
        await self.reindex()

    async def stop(self) -> None:
        if self._client is not None:
            await self._client.close()

    async def reindex(self) -> int:
        assert self._client is not None
        coll, dim = self._s.qdrant_collection, self._s.embedding_dim
        if await self._client.collection_exists(coll):
            info = await self._client.get_collection(coll)
            params = info.config.params.vectors
            if getattr(params, "size", dim) != dim:
                await self._client.delete_collection(coll)
        if not await self._client.collection_exists(coll):
            await self._client.create_collection(
                coll, vectors_config=VectorParams(size=dim, distance=Distance.COSINE)
            )
        chunks = await asyncio.to_thread(
            lambda: [c for p in sorted(Path(self._s.runbook_dir).glob("*.md")) for c in parse_runbook(p)]
        )
        points = [
            PointStruct(
                id=str(uuid.uuid5(_NAMESPACE, f"{c.runbook_id}:{c.section}")),
                vector=self._embedder.embed(c.text),
                payload={"runbook_id": c.runbook_id, "title": c.title, "category": c.category,
                         "section": c.section, "text": c.text},
            )
            for c in chunks
        ]
        if points:
            await self._client.upsert(coll, points=points, wait=True)
        self.indexed_chunks = len(points)
        log.info("runbooks_indexed", chunks=len(points), runbooks=len({c.runbook_id for c in chunks}))
        return len(points)

    async def search(self, query: str, category: str | None = None, top_k: int | None = None) -> list[RunbookChunk]:
        assert self._client is not None
        top_k = top_k or self._s.runbook_top_k
        response = await self._client.query_points(
            self._s.qdrant_collection,
            query=self._embedder.embed(query),
            limit=top_k * 4,
            with_payload=True,
        )
        scored: list[RunbookChunk] = []
        for point in response.points:
            p: dict[str, Any] = point.payload or {}
            boost = _CATEGORY_BOOST if category and p.get("category") == category else 0.0
            scored.append(RunbookChunk(p["runbook_id"], p["title"], p["category"], p["section"],
                                       p["text"], round(point.score + boost, 4)))
        scored.sort(key=lambda c: c.score, reverse=True)
        return scored[:top_k]
