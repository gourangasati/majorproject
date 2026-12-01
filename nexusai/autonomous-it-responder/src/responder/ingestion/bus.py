"""Message bus: Kafka/Redpanda (production) and an in-process queue (Docker-less local dev).

Both implement the same contract:
* ``publish_alert`` -> ``it.alerts.raw`` (keyed by correlation_id for per-ticket ordering)
* ``publish_dlq``   -> ``it.alerts.dlq``
* ``run_consumer(handler)`` -> at-least-once delivery, bounded concurrency (asyncio.Semaphore),
  backpressure by not fetching more than ``CONSUMER_CONCURRENCY`` in-flight messages.
"""

from __future__ import annotations

import asyncio
import contextlib
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable

from aiokafka import AIOKafkaConsumer, AIOKafkaProducer, TopicPartition
from aiokafka.admin import AIOKafkaAdminClient, NewTopic
from aiokafka.errors import KafkaConnectionError, TopicAlreadyExistsError

from responder.config import Settings
from responder.observability import get_logger
from responder.schemas import AlertEnvelope, DeadLetter

log = get_logger("ingestion.bus")
Handler = Callable[[bytes], Awaitable[None]]


class MessageBus(ABC):
    def __init__(self, settings: Settings) -> None:
        self.s = settings
        self.in_flight = 0
        self.processed = 0

    @abstractmethod
    async def start(self) -> None: ...

    @abstractmethod
    async def stop(self) -> None: ...

    @abstractmethod
    async def publish_alert(self, envelope: AlertEnvelope) -> None: ...

    @abstractmethod
    async def publish_dlq(self, letter: DeadLetter) -> None: ...

    @abstractmethod
    async def run_consumer(self, handler: Handler) -> None: ...

    async def _guarded(self, sem: asyncio.Semaphore, handler: Handler, value: bytes) -> None:
        self.in_flight += 1
        try:
            await handler(value)
        finally:
            self.in_flight -= 1
            self.processed += 1
            sem.release()


# =============================================================================
# Kafka / Redpanda
# =============================================================================
class _OffsetTracker:
    """Out-of-order completion -> safe commit point (lowest offset still in flight)."""

    def __init__(self) -> None:
        self.pending: dict[TopicPartition, set[int]] = {}
        self.high: dict[TopicPartition, int] = {}

    def start(self, tp: TopicPartition, offset: int) -> None:
        self.pending.setdefault(tp, set()).add(offset)
        self.high[tp] = max(self.high.get(tp, -1), offset)

    def done(self, tp: TopicPartition, offset: int) -> None:
        self.pending.get(tp, set()).discard(offset)

    def commit_points(self) -> dict[TopicPartition, int]:
        return {tp: (min(self.pending[tp]) if self.pending.get(tp) else high + 1) for tp, high in self.high.items()}

    def forget(self, partitions: set[TopicPartition]) -> None:
        for tp in partitions:
            self.pending.pop(tp, None)
            self.high.pop(tp, None)


class KafkaBus(MessageBus):
    def __init__(self, settings: Settings) -> None:
        super().__init__(settings)
        self._producer: AIOKafkaProducer | None = None
        self._consumer: AIOKafkaConsumer | None = None

    async def _ensure_topics(self) -> None:
        admin = AIOKafkaAdminClient(bootstrap_servers=self.s.kafka_bootstrap_servers)
        await admin.start()
        try:
            existing = set(await admin.list_topics())
            wanted = [
                NewTopic(t, num_partitions=self.s.kafka_topic_partitions, replication_factor=1)
                for t in (self.s.kafka_topic_raw, self.s.kafka_topic_dlq) if t not in existing
            ]
            if wanted:
                with contextlib.suppress(TopicAlreadyExistsError):
                    await admin.create_topics(wanted)
                log.info("kafka_topics_created", topics=[t.name for t in wanted])
        finally:
            await admin.close()

    async def start(self) -> None:
        for attempt in range(30):
            try:
                await self._ensure_topics()
                break
            except (KafkaConnectionError, OSError) as exc:
                if attempt == 29:
                    raise
                log.info("kafka_waiting", attempt=attempt + 1, error=repr(exc)[:200])
                await asyncio.sleep(2)
        self._producer = AIOKafkaProducer(
            bootstrap_servers=self.s.kafka_bootstrap_servers,
            acks="all",
            enable_idempotence=True,
            linger_ms=5,
            compression_type="gzip",
            max_request_size=max(self.s.max_alert_bytes * 2, 1_048_576),
        )
        await self._producer.start()

    async def stop(self) -> None:
        if self._consumer is not None:
            await self._consumer.stop()
        if self._producer is not None:
            await self._producer.stop()

    async def publish_alert(self, envelope: AlertEnvelope) -> None:
        assert self._producer is not None
        await self._producer.send_and_wait(
            self.s.kafka_topic_raw, value=envelope.model_dump_json().encode(),
            key=envelope.correlation_id.encode())

    async def publish_dlq(self, letter: DeadLetter) -> None:
        assert self._producer is not None
        await self._producer.send_and_wait(
            self.s.kafka_topic_dlq, value=letter.model_dump_json().encode(),
            key=(letter.correlation_id or "unknown").encode())
        log.warning("dead_lettered", stage=letter.stage, reason=letter.reason, correlation_id=letter.correlation_id)

    async def run_consumer(self, handler: Handler) -> None:
        self._consumer = AIOKafkaConsumer(
            self.s.kafka_topic_raw,
            bootstrap_servers=self.s.kafka_bootstrap_servers,
            group_id=self.s.kafka_consumer_group,
            enable_auto_commit=False,
            auto_offset_reset="earliest",
            max_poll_records=self.s.consumer_concurrency,
            fetch_max_bytes=max(self.s.max_alert_bytes * 4, 52_428_800),
            max_partition_fetch_bytes=max(self.s.max_alert_bytes * 2, 1_048_576),
        )
        await self._consumer.start()
        sem = asyncio.Semaphore(self.s.consumer_concurrency)
        tracker = _OffsetTracker()
        tasks: set[asyncio.Task[None]] = set()

        async def _commit_loop() -> None:
            while True:
                await asyncio.sleep(1.0)
                await self._commit(tracker)

        committer = asyncio.create_task(_commit_loop())
        log.info("kafka_consumer_started", topic=self.s.kafka_topic_raw, concurrency=self.s.consumer_concurrency)
        try:
            while True:
                await sem.acquire()  # backpressure: never hold more than N messages in flight
                try:
                    msg = await self._consumer.getone()
                except BaseException:
                    sem.release()
                    raise
                tp = TopicPartition(msg.topic, msg.partition)
                tracker.start(tp, msg.offset)

                async def _run(value: bytes = msg.value, tp: TopicPartition = tp, offset: int = msg.offset) -> None:
                    try:
                        await self._guarded(sem, handler, value)
                    finally:
                        tracker.done(tp, offset)

                task = asyncio.create_task(_run())
                tasks.add(task)
                task.add_done_callback(tasks.discard)
        finally:
            committer.cancel()
            if tasks:
                await asyncio.wait(tasks, timeout=30)
            await self._commit(tracker)

    async def _commit(self, tracker: _OffsetTracker) -> None:
        if self._consumer is None:
            return
        assigned = self._consumer.assignment()
        tracker.forget(set(tracker.high) - assigned)
        points = {tp: off for tp, off in tracker.commit_points().items() if tp in assigned}
        if points:
            try:
                await self._consumer.commit(points)
            except Exception as exc:  # noqa: BLE001 - rebalance in progress etc.; retried next tick
                log.warning("kafka_commit_failed", error=repr(exc)[:200])


# =============================================================================
# In-memory (single process, Docker-less development)
# =============================================================================
class MemoryBus(MessageBus):
    def __init__(self, settings: Settings) -> None:
        super().__init__(settings)
        self._queue: asyncio.Queue[bytes] = asyncio.Queue()
        self.dead_letters: list[DeadLetter] = []

    async def start(self) -> None:
        log.warning("memory_bus_in_use", note="QUEUE_BACKEND=memory is for local development only")

    async def stop(self) -> None:
        return None

    async def publish_alert(self, envelope: AlertEnvelope) -> None:
        await self._queue.put(envelope.model_dump_json().encode())

    async def publish_dlq(self, letter: DeadLetter) -> None:
        self.dead_letters.append(letter)
        log.warning("dead_lettered", stage=letter.stage, reason=letter.reason, correlation_id=letter.correlation_id)

    async def run_consumer(self, handler: Handler) -> None:
        sem = asyncio.Semaphore(self.s.consumer_concurrency)
        tasks: set[asyncio.Task[None]] = set()
        try:
            while True:
                await sem.acquire()
                value = await self._queue.get()
                task = asyncio.create_task(self._guarded(sem, handler, value))
                tasks.add(task)
                task.add_done_callback(tasks.discard)
        finally:
            if tasks:
                await asyncio.wait(tasks, timeout=30)


def create_bus(settings: Settings) -> MessageBus:
    return MemoryBus(settings) if settings.queue_backend == "memory" else KafkaBus(settings)
