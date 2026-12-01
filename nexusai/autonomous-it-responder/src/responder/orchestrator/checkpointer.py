"""Async LangGraph checkpoint saver on plain Redis (no RedisJSON / RediSearch modules needed).

Layout (per thread ``t`` and namespace ``ns``):
  lg:{t}:{ns}:idx          ZSET  checkpoint ids (score 0, lexicographic order = time order, uuid6)
  lg:{t}:{ns}:cp:{id}      HASH  type, data, mtype, mdata, parent
  lg:{t}:{ns}:w:{id}       HASH  "{task_id}|{idx}" -> serialized pending write
  lg:{t}:keys              SET   every key of the thread (for adelete_thread)
All keys share the ticket TTL so abandoned threads expire.
"""

from __future__ import annotations

import base64
import json
import time
from collections.abc import AsyncIterator, Sequence
from typing import Any

from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.base import (
    WRITES_IDX_MAP,
    BaseCheckpointSaver,
    ChannelVersions,
    Checkpoint,
    CheckpointMetadata,
    CheckpointTuple,
    get_checkpoint_id,
    get_checkpoint_metadata,
)
from redis.asyncio import Redis


def _s(value: bytes | str | None) -> str | None:
    return value.decode() if isinstance(value, bytes) else value


class AsyncRedisCheckpointSaver(BaseCheckpointSaver[str]):
    def __init__(self, redis: Redis, ttl_seconds: int = 7 * 24 * 3600) -> None:
        super().__init__()
        self._r = redis
        self._ttl = ttl_seconds

    # -- keys -----------------------------------------------------------------
    @staticmethod
    def _base(thread_id: str, ns: str) -> str:
        return f"lg:{thread_id}:{ns or '_'}"

    def _keys(self, thread_id: str, ns: str, checkpoint_id: str) -> tuple[str, str, str, str]:
        base = self._base(thread_id, ns)
        return f"{base}:idx", f"{base}:cp:{checkpoint_id}", f"{base}:w:{checkpoint_id}", f"lg:{thread_id}:keys"

    # -- versions ---------------------------------------------------------------
    def get_next_version(self, current: str | None, channel: None) -> str:  # noqa: ARG002
        if current is None:
            current_v = 0
        elif isinstance(current, int):
            current_v = current
        else:
            current_v = int(str(current).split(".")[0])
        return f"{current_v + 1:032}.{time.time_ns() % 10**16:016}"

    # -- write path -------------------------------------------------------------
    async def aput(
        self,
        config: RunnableConfig,
        checkpoint: Checkpoint,
        metadata: CheckpointMetadata,
        new_versions: ChannelVersions,  # noqa: ARG002 - full channel_values are stored inline
    ) -> RunnableConfig:
        conf = config["configurable"]
        thread_id, ns = conf["thread_id"], conf.get("checkpoint_ns", "")
        cp_type, cp_data = self.serde.dumps_typed(checkpoint)
        md_type, md_data = self.serde.dumps_typed(get_checkpoint_metadata(config, metadata))
        idx, cp_key, w_key, keys = self._keys(thread_id, ns, checkpoint["id"])
        async with self._r.pipeline(transaction=True) as pipe:
            pipe.hset(cp_key, mapping={"type": cp_type, "data": cp_data, "mtype": md_type, "mdata": md_data,
                                       "parent": conf.get("checkpoint_id") or ""})
            pipe.zadd(idx, {checkpoint["id"]: 0})
            pipe.sadd(keys, cp_key, idx, w_key)
            for key in (cp_key, idx, keys):
                pipe.expire(key, self._ttl)
            await pipe.execute()
        return {"configurable": {"thread_id": thread_id, "checkpoint_ns": ns, "checkpoint_id": checkpoint["id"]}}

    async def aput_writes(
        self,
        config: RunnableConfig,
        writes: Sequence[tuple[str, Any]],
        task_id: str,
        task_path: str = "",
    ) -> None:
        conf = config["configurable"]
        thread_id, ns, checkpoint_id = conf["thread_id"], conf.get("checkpoint_ns", ""), conf["checkpoint_id"]
        _, _, w_key, keys = self._keys(thread_id, ns, checkpoint_id)
        seq = time.time_ns()
        async with self._r.pipeline(transaction=True) as pipe:
            for i, (channel, value) in enumerate(writes):
                widx = WRITES_IDX_MAP.get(channel, i)
                vtype, vdata = self.serde.dumps_typed(value)
                record = json.dumps({"task_id": task_id, "channel": channel, "type": vtype,
                                     "data": base64.b64encode(vdata).decode(), "path": task_path,
                                     "seq": seq + i})
                field = f"{task_id}|{widx}"
                # Regular writes are idempotent (first wins); special writes (errors, interrupts) overwrite.
                (pipe.hsetnx if widx >= 0 else pipe.hset)(w_key, field, record)
            pipe.sadd(keys, w_key)
            pipe.expire(w_key, self._ttl)
            await pipe.execute()

    async def adelete_thread(self, thread_id: str) -> None:
        keys_key = f"lg:{thread_id}:keys"
        members = await self._r.smembers(keys_key)
        if members:
            await self._r.delete(*members)
        await self._r.delete(keys_key)

    # -- read path ----------------------------------------------------------------
    async def _load(
        self, thread_id: str, ns: str, checkpoint_id: str, config: RunnableConfig
    ) -> CheckpointTuple | None:
        _, cp_key, w_key, _ = self._keys(thread_id, ns, checkpoint_id)
        raw = await self._r.hgetall(cp_key)
        if not raw:
            return None
        data = {_s(k): v for k, v in raw.items()}
        checkpoint = self.serde.loads_typed((_s(data["type"]), data["data"]))
        metadata = self.serde.loads_typed((_s(data["mtype"]), data["mdata"]))
        parent = _s(data.get("parent")) or None
        writes_raw = await self._r.hgetall(w_key)
        writes = sorted((json.loads(_s(v)) for v in writes_raw.values()), key=lambda w: w["seq"])
        pending = [
            (w["task_id"], w["channel"], self.serde.loads_typed((w["type"], base64.b64decode(w["data"]))))
            for w in writes
        ]
        return CheckpointTuple(
            config={"configurable": {"thread_id": thread_id, "checkpoint_ns": ns, "checkpoint_id": checkpoint_id}},
            checkpoint=checkpoint,
            metadata=metadata,
            parent_config=(
                {"configurable": {"thread_id": thread_id, "checkpoint_ns": ns, "checkpoint_id": parent}}
                if parent else None
            ),
            pending_writes=pending,
        )

    async def aget_tuple(self, config: RunnableConfig) -> CheckpointTuple | None:
        conf = config["configurable"]
        thread_id, ns = conf["thread_id"], conf.get("checkpoint_ns", "")
        checkpoint_id = get_checkpoint_id(config)
        if not checkpoint_id:
            latest = await self._r.zrevrange(f"{self._base(thread_id, ns)}:idx", 0, 0)
            if not latest:
                return None
            checkpoint_id = _s(latest[0])
        return await self._load(thread_id, ns, checkpoint_id, config)

    async def alist(
        self,
        config: RunnableConfig | None,
        *,
        filter: dict[str, Any] | None = None,  # noqa: A002 - signature defined by BaseCheckpointSaver
        before: RunnableConfig | None = None,
        limit: int | None = None,
    ) -> AsyncIterator[CheckpointTuple]:
        if config is None:
            idx_keys = [_s(k) async for k in self._r.scan_iter(match="lg:*:idx")]
        else:
            conf = config["configurable"]
            idx_keys = [f"{self._base(conf['thread_id'], conf.get('checkpoint_ns', ''))}:idx"]
        before_id = get_checkpoint_id(before) if before else None
        emitted = 0
        for idx_key in idx_keys:
            _, thread_id, ns_raw, _ = idx_key.split(":", 3)
            ns = "" if ns_raw == "_" else ns_raw
            for raw_id in await self._r.zrevrange(idx_key, 0, -1):
                checkpoint_id = _s(raw_id)
                if before_id and checkpoint_id >= before_id:
                    continue
                tup = await self._load(thread_id, ns, checkpoint_id, config or {})
                if tup is None:
                    continue
                if filter and any(tup.metadata.get(k) != v for k, v in filter.items()):
                    continue
                yield tup
                emitted += 1
                if limit is not None and emitted >= limit:
                    return
