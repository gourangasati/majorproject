"""HTTP ingestion & inspection API."""

from __future__ import annotations

import json
import re

from fastapi import APIRouter, Header, HTTPException, Request, status
from pydantic import ValidationError

from responder.observability import bind_correlation_id, get_logger
from responder.schemas import (
    AlertAccepted,
    AlertEnvelope,
    AlertIn,
    DeadLetter,
    TicketStatus,
    TicketView,
    new_correlation_id,
)

log = get_logger("ingestion.api")
router = APIRouter(prefix="/api/v1")
_CID_RE = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")


@router.post("/alerts", status_code=status.HTTP_202_ACCEPTED, response_model=AlertAccepted)
async def ingest_alert(
    request: Request,
    x_correlation_id: str | None = Header(default=None),
) -> AlertAccepted:
    services = request.app.state.services
    settings = services.settings
    body = await request.body()
    if len(body) > settings.max_alert_bytes:
        await services.bus.publish_dlq(DeadLetter(stage="api", reason="payload too large",
                                                  error=f"{len(body)} bytes", raw=body[:2000].decode(errors="replace")))
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "alert payload exceeds MAX_ALERT_BYTES")

    cid = x_correlation_id if x_correlation_id and _CID_RE.match(x_correlation_id) else new_correlation_id()
    bind_correlation_id(cid)
    try:
        alert = AlertIn.model_validate_json(body)
    except (ValidationError, json.JSONDecodeError) as exc:
        await services.bus.publish_dlq(DeadLetter(correlation_id=cid, stage="api", reason="schema validation failed",
                                                  error=str(exc)[:2000], raw=body[:2000].decode(errors="replace")))
        detail = exc.errors(include_url=False) if isinstance(exc, ValidationError) else str(exc)
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, detail) from exc

    if not await services.store.create(TicketView(correlation_id=cid, status=TicketStatus.INGESTED)):
        log.info("duplicate_alert_ignored")
        return AlertAccepted(correlation_id=cid, ticket_url=f"/api/v1/tickets/{cid}")
    try:
        await services.bus.publish_alert(AlertEnvelope(correlation_id=cid, alert=alert))
    except Exception as exc:
        error = repr(exc)[:500]
        await services.store.transition(cid, TicketStatus.FAILED, "queue publish failed",
                                        lambda v: setattr(v, "error", error))
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "message queue unavailable") from exc
    log.info("alert_accepted", source=alert.source, title=alert.title[:120])
    return AlertAccepted(correlation_id=cid, ticket_url=f"/api/v1/tickets/{cid}")


@router.get("/tickets/{correlation_id}", response_model=TicketView)
async def get_ticket(correlation_id: str, request: Request) -> TicketView:
    services = request.app.state.services
    view = await services.store.get(correlation_id)
    if view is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown correlation_id")
    view.audit_trail = await services.audit.for_correlation(correlation_id)
    return view


@router.get("/dlq")
async def dead_letters(request: Request) -> dict[str, object]:
    """Dead letters retained in-process (memory backend). With Kafka, consume `it.alerts.dlq`."""
    bus = request.app.state.services.bus
    letters = getattr(bus, "dead_letters", None)
    if letters is None:
        return {"backend": "kafka", "topic": request.app.state.services.settings.kafka_topic_dlq}
    return {"backend": "memory", "count": len(letters), "items": [d.model_dump(mode="json") for d in letters[-50:]]}
