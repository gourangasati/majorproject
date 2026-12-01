"""Shared exception hierarchy."""

from __future__ import annotations


class ResponderError(Exception):
    """Base class for all domain errors."""


class TransientToolError(ResponderError):
    """A tool call failed for a reason that may succeed on retry (network, 5xx, lock contention)."""


class PermanentToolError(ResponderError):
    """A tool call failed deterministically; retrying will not help."""


class CircuitOpenError(ResponderError):
    """The circuit breaker for a tool is open; the call was not attempted."""


class ToolNotFoundError(PermanentToolError):
    """No connected MCP server exposes the requested tool."""


class A2AVerificationError(ResponderError):
    """A signed agent-to-agent envelope failed signature, freshness, target or scope checks."""


class LLMResponseError(ResponderError):
    """The LLM returned output that could not be parsed into the expected schema."""
