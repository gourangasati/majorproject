"""Application entry point: FastAPI app + background Kafka consumer lifecycle.

Run:  python -m responder.main      (or the `responder` console script)
"""

from __future__ import annotations

import time
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from redis.asyncio import Redis

from responder import __version__
from responder.agents import AgentDeps, LLMClient, TriageAgent, build_workers
from responder.config import Settings, get_settings
from responder.context import ContextBuilder, RunbookIndex
from responder.guardrails import GuardrailPipeline
from responder.harness import AuditLogger, CircuitBreakerRegistry, ToolHarness
from responder.ingestion import AlertWorker, MessageBus, create_bus, router
from responder.mcp_tools import MCPClientManager
from responder.observability import configure_logging, get_logger
from responder.optimization import LogCompressor, get_token_counter
from responder.orchestrator import AsyncRedisCheckpointSaver, Orchestrator, OrchestratorDeps, TicketStore, create_redis

log = get_logger("main")


@dataclass
class Services:
    settings: Settings
    redis: Redis
    store: TicketStore
    audit: AuditLogger
    mcp: MCPClientManager
    index: RunbookIndex
    bus: MessageBus
    orchestrator: Orchestrator
    worker: AlertWorker
    started_at: float = field(default_factory=time.time)


async def build_services(settings: Settings, stack: AsyncExitStack) -> Services:
    settings.ensure_dirs()

    redis = create_redis(settings.redis_url)
    await redis.ping()
    stack.push_async_callback(redis.aclose)

    audit = AuditLogger(settings.audit_db_path)
    await audit.start()
    stack.push_async_callback(audit.stop)

    mcp = MCPClientManager(settings)
    await mcp.start()
    stack.push_async_callback(mcp.stop)

    index = RunbookIndex(settings)
    await index.start()
    stack.push_async_callback(index.stop)

    guardrails = GuardrailPipeline(settings)
    compressor = LogCompressor(get_token_counter(settings.tokenizer_encoding), settings.log_token_budget)
    harness = ToolHarness(
        settings, mcp,
        CircuitBreakerRegistry(redis, settings.circuit_failure_threshold, settings.circuit_reset_seconds),
        audit,
    )
    llm = LLMClient(settings)
    store = TicketStore(redis, settings.ticket_ttl_seconds)
    orchestrator = Orchestrator(OrchestratorDeps(
        settings=settings, store=store, harness=harness, guardrails=guardrails, compressor=compressor,
        context=ContextBuilder(settings, index, mcp), triage=TriageAgent(llm),
        workers=build_workers(AgentDeps(settings, llm, harness, compressor, guardrails, redis)),
        checkpointer=AsyncRedisCheckpointSaver(redis, settings.ticket_ttl_seconds),
    ))

    bus = create_bus(settings)
    await bus.start()
    stack.push_async_callback(bus.stop)

    worker = AlertWorker(bus, orchestrator, store, settings.max_alert_bytes)
    worker.start()
    stack.push_async_callback(worker.stop)

    log.info("responder_started", version=__version__, env=settings.app_env, queue=settings.queue_backend,
             mock_llm=settings.mock_llm, model=None if settings.mock_llm else settings.llm_model,
             tools=sorted(mcp.tool_names), runbook_chunks=index.indexed_chunks)
    return Services(settings, redis, store, audit, mcp, index, bus, orchestrator, worker)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    configure_logging(settings.log_level)
    async with AsyncExitStack() as stack:
        app.state.services = await build_services(settings, stack)
        yield
        log.info("responder_stopping")


def create_app() -> FastAPI:
    app = FastAPI(
        title="Autonomous IT Responder",
        version=__version__,
        description="Event-driven multi-agent triage, investigation and resolution of IT & security tickets.",
        lifespan=lifespan,
    )
    app.include_router(router)

    @app.get("/", include_in_schema=False)
    async def ui() -> FileResponse:
        return FileResponse(Path(__file__).parent / "ui" / "index.html", media_type="text/html")

    @app.get("/healthz", tags=["ops"])
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz", tags=["ops"])
    async def readyz(request: Request) -> JSONResponse:
        svc: Services = request.app.state.services
        checks: dict[str, bool] = {"consumer": svc.worker.healthy, "mcp_tools": bool(svc.mcp.tool_names),
                                   "runbooks_indexed": svc.index.indexed_chunks > 0}
        try:
            checks["redis"] = bool(await svc.redis.ping())
        except Exception:  # noqa: BLE001
            checks["redis"] = False
        ok = all(checks.values())
        return JSONResponse(
            {"ready": ok, "checks": checks, "in_flight": svc.bus.in_flight, "processed": svc.bus.processed,
             "uptime_s": round(time.time() - svc.started_at, 1)},
            status_code=200 if ok else 503,
        )

    return app


app = create_app()


def run() -> None:
    settings = get_settings()
    uvicorn.run("responder.main:app", host=settings.api_host, port=settings.api_port,
                log_config=None, proxy_headers=True, workers=1)


if __name__ == "__main__":
    run()
