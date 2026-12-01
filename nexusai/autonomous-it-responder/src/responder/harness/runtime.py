"""Resilient execution runtime for guardrail-approved MCP tool calls.

Every call goes: verdict gate -> circuit breaker -> per-attempt timeout -> MCP invocation,
wrapped in exponential backoff with jitter, and produces exactly one immutable audit row.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

from responder.config import Settings
from responder.errors import CircuitOpenError, PermanentToolError, TransientToolError
from responder.guardrails.redactor import sanitize_args
from responder.harness.audit import AuditLogger
from responder.harness.circuit_breaker import CircuitBreakerRegistry
from responder.harness.retry import RetryExhaustedError, retry_async
from responder.mcp_tools.client import MCPClientManager
from responder.observability import get_logger
from responder.schemas import GuardrailDecision, ToolExecutionRecord, Verdict

log = get_logger("harness")


class ToolHarness:
    def __init__(
        self,
        settings: Settings,
        mcp: MCPClientManager,
        breakers: CircuitBreakerRegistry,
        audit: AuditLogger,
    ) -> None:
        self._s = settings
        self._mcp = mcp
        self._breakers = breakers
        self.audit = audit

    async def execute(
        self,
        *,
        correlation_id: str,
        agent: str,
        tool: str,
        arguments: dict[str, Any],
        decision: GuardrailDecision,
        audit_arguments: dict[str, Any] | None = None,
    ) -> ToolExecutionRecord:
        """Execute ``tool`` if ``decision`` allows it. Never raises for tool failures.

        ``arguments`` are the real (restored) values sent to the tool; ``audit_arguments``
        (defaults to ``arguments``) are what gets secret-masked into the audit log.
        """
        sanitized = sanitize_args(audit_arguments if audit_arguments is not None else arguments)

        if decision.verdict is not Verdict.ALLOW:
            outcome = "escalated" if decision.verdict is Verdict.ESCALATE else "blocked"
            await self.audit.record(
                correlation_id=correlation_id, agent=agent, event="tool_call_intercepted",
                tool_name=tool, arguments=sanitized, guardrail_verdict=decision.verdict.value,
                outcome=outcome, detail=f"{decision.rule_id}: {decision.reason}",
            )
            log.info("tool_intercepted", tool=tool, verdict=decision.verdict.value, rule=decision.rule_id)
            return ToolExecutionRecord(
                agent=agent, tool=tool, sanitized_args=sanitized, guardrail_verdict=decision.verdict,
                outcome=outcome, error=decision.reason,
            )

        breaker = self._breakers.get(tool)
        started = time.perf_counter()
        retries = 0
        result: Any = None
        error: str | None = None
        outcome = "success"

        async def _attempt() -> Any:
            await breaker.before_call()
            try:
                value = await asyncio.wait_for(
                    self._mcp.call_tool(tool, arguments, timeout=self._s.harness_tool_timeout_seconds),
                    timeout=self._s.harness_tool_timeout_seconds,
                )
            except (TransientToolError, TimeoutError):
                await breaker.record_failure()
                raise
            except PermanentToolError:
                # Deterministic errors are caller faults, not dependency health problems.
                raise
            await breaker.record_success()
            return value

        async def _on_retry(attempt: int, exc: BaseException, delay: float) -> None:
            log.warning("tool_retry", tool=tool, attempt=attempt, delay_s=round(delay, 3), error=str(exc)[:300])

        try:
            out = await retry_async(
                _attempt,
                max_retries=self._s.harness_max_retries,
                base_delay=self._s.harness_base_delay_seconds,
                max_delay=self._s.harness_max_delay_seconds,
                on_retry=_on_retry,
            )
            result, retries = out.value, out.retries
        except RetryExhaustedError as exc:
            retries = exc.retries
            outcome = "timeout" if isinstance(exc.last_error, TimeoutError) else "failed"
            error = str(exc.last_error) or type(exc.last_error).__name__
        except CircuitOpenError as exc:
            outcome, error = "circuit_open", str(exc)
        except PermanentToolError as exc:
            outcome, error = "failed", str(exc)

        latency_ms = (time.perf_counter() - started) * 1000
        await self.audit.record(
            correlation_id=correlation_id, agent=agent, event="tool_call",
            tool_name=tool, arguments=sanitized, guardrail_verdict=decision.verdict.value,
            retries=retries, latency_ms=latency_ms, outcome=outcome, detail=error,
        )
        log.info("tool_executed", tool=tool, outcome=outcome, retries=retries, latency_ms=round(latency_ms, 1))
        return ToolExecutionRecord(
            agent=agent, tool=tool, sanitized_args=sanitized, guardrail_verdict=decision.verdict,
            outcome=outcome, retries=retries, latency_ms=round(latency_ms, 2), result=result, error=error,
        )
