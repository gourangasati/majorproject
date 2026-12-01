"""Redis-backed ticket state store (the externally visible TicketView) + Redis client factory."""

from __future__ import annotations

from collections.abc import Callable

from redis.asyncio import Redis
from redis.exceptions import WatchError

from responder.schemas import StatusTransition, TicketStatus, TicketView, utcnow


def create_redis(url: str) -> Redis:
    """``memory://`` yields an in-process fakeredis (Docker-less local development)."""
    if url.startswith("memory://"):
        import fakeredis  # dev extra

        return fakeredis.aioredis.FakeRedis()
    return Redis.from_url(url, health_check_interval=30, socket_keepalive=True)


class TicketStore:
    def __init__(self, redis: Redis, ttl_seconds: int) -> None:
        self._r = redis
        self._ttl = ttl_seconds

    @staticmethod
    def _key(correlation_id: str) -> str:
        return f"ticket:{correlation_id}"

    async def create(self, view: TicketView) -> bool:
        """Create the ticket if absent. Returns False when it already exists (idempotent ingest)."""
        view.history = view.history or [StatusTransition(status=view.status, note="alert accepted")]
        return bool(await self._r.set(self._key(view.correlation_id), view.model_dump_json(), nx=True, ex=self._ttl))

    async def get(self, correlation_id: str) -> TicketView | None:
        raw = await self._r.get(self._key(correlation_id))
        return TicketView.model_validate_json(raw) if raw else None

    async def update(self, correlation_id: str, mutate: Callable[[TicketView], None]) -> TicketView:
        """Optimistic read-modify-write (WATCH/MULTI) so concurrent writers never lose updates."""
        key = self._key(correlation_id)
        while True:
            async with self._r.pipeline(transaction=True) as pipe:
                try:
                    await pipe.watch(key)
                    raw = await pipe.get(key)
                    view = (TicketView.model_validate_json(raw) if raw
                            else TicketView(correlation_id=correlation_id, status=TicketStatus.INGESTED))
                    mutate(view)
                    view.updated_at = utcnow()
                    pipe.multi()
                    pipe.set(key, view.model_dump_json(), ex=self._ttl)
                    await pipe.execute()
                    return view
                except WatchError:
                    continue

    async def transition(self, correlation_id: str, status: TicketStatus, note: str = "",
                         mutate: Callable[[TicketView], None] | None = None) -> TicketView:
        def _apply(view: TicketView) -> None:
            if not view.history or view.history[-1].status != status:
                view.history.append(StatusTransition(status=status, note=note))
            view.status = status
            if mutate:
                mutate(view)

        return await self.update(correlation_id, _apply)
