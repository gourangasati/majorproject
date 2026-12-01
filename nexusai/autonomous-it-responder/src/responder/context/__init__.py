"""Just-in-time context engineering: runbook vector index + per-ticket context assembly."""

from responder.context.builder import ContextBuilder, ContextBundle
from responder.context.embedder import HashingEmbedder
from responder.context.runbook_index import RunbookChunk, RunbookIndex, parse_runbook

__all__ = ["ContextBuilder", "ContextBundle", "HashingEmbedder", "RunbookChunk", "RunbookIndex", "parse_runbook"]
