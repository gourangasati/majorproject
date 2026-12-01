"""Consumer worker: validates raw messages, runs the orchestrator, dead-letters failures."""

from __future__ import annotations

import asyncio
import json

from pydantic import ValidationError

from responder.ingestion.bus import MessageBus
from responder.observability import get_logger
from responder.orchestrator import Orchestrator, TicketStore
from responder.schemas import AlertEnvelope, DeadLetter, TicketStatus

log = get_logger("ingestion.worker")


class AlertWorker:
    def __init__(self, bus: MessageBus, orchestrator: Orchestrator, store: TicketStore, max_bytes: int) -> None:
        self._bus = bus
        self._orch = orchestrator
        self._store = store
        self._max_bytes = max_bytes
        self._task: asyncio.Task[None] | None = None

    def start(self) -> None:
        self._task = asyncio.create_task(self._bus.run_consumer(self.handle), name="alert-consumer")
        self._task.add_done_callback(self._on_exit)

    @staticmethod
    def _on_exit(task: asyncio.Task[None]) -> None:
        if not task.cancelled() and task.exception():
            log.error("consumer_crashed", error=repr(task.exception()))

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass

    @property
    def healthy(self) -> bool:
        return self._task is not None and not self._task.done()

    async def handle(self, value: bytes) -> None:
        raw = value[:2000].decode("utf-8", errors="replace")
        if len(value) > self._max_bytes * 2:
            await self._bus.publish_dlq(DeadLetter(stage="consumer", reason="message too large",
                                                   error=f"{len(value)} bytes", raw=raw))
            return
        try:
            envelope = AlertEnvelope.model_validate_json(value)
        except (ValidationError, json.JSONDecodeError) as exc:
            cid = None
            try:
                cid = json.loads(value).get("correlation_id")
            except Exception:  # noqa: BLE001
                pass
            await self._bus.publish_dlq(DeadLetter(correlation_id=cid, stage="consumer",
                                                   reason="schema validation failed", error=str(exc)[:2000], raw=raw))
            return
        try:
            status = await self._orch.process(envelope)
            log.info("ticket_processed", correlation_id=envelope.correlation_id, status=status.value)
        except Exception as exc:  # noqa: BLE001 - one poisoned ticket must not stop the consumer
            log.exception("ticket_processing_failed", correlation_id=envelope.correlation_id)
            error = repr(exc)[:2000]
            await self._store.transition(
                envelope.correlation_id, TicketStatus.FAILED, f"orchestrator error: {error}"[:500],
                lambda v: setattr(v, "error", error))
            await self._bus.publish_dlq(DeadLetter(correlation_id=envelope.correlation_id, stage="orchestrator",
                                                   reason="processing failed", error=error, raw=raw))
