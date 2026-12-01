"""tiktoken-backed token counting and budget enforcement."""

from __future__ import annotations

from functools import lru_cache

import tiktoken

from responder.observability import get_logger

log = get_logger("optimization.tokens")


class TokenCounter:
    """Counts and truncates by tokens. Falls back to a ~4 chars/token heuristic if the
    encoding cannot be loaded (e.g. offline without a pre-warmed TIKTOKEN_CACHE_DIR)."""

    def __init__(self, encoding_name: str = "cl100k_base") -> None:
        self.encoding_name = encoding_name
        self._enc = _load_encoding(encoding_name)

    def count(self, text: str) -> int:
        if not text:
            return 0
        if self._enc is None:
            return max(1, (len(text) + 3) // 4)
        return len(self._enc.encode(text, disallowed_special=()))

    def truncate(self, text: str, budget: int, marker: str = " …[truncated]") -> str:
        """Truncate ``text`` to at most ``budget`` tokens (marker included)."""
        if budget <= 0:
            return ""
        if self.count(text) <= budget:
            return text
        marker_tokens = self.count(marker)
        keep = max(0, budget - marker_tokens)
        if self._enc is None:
            return text[: keep * 4] + marker
        tokens = self._enc.encode(text, disallowed_special=())
        return self._enc.decode(tokens[:keep]) + marker


@lru_cache(maxsize=4)
def _load_encoding(name: str) -> tiktoken.Encoding | None:
    try:
        return tiktoken.get_encoding(name)
    except Exception as exc:  # noqa: BLE001 - network/cache failures must not break the pipeline
        log.warning("tiktoken_unavailable_fallback_heuristic", encoding=name, error=repr(exc))
        return None


@lru_cache(maxsize=4)
def get_token_counter(encoding_name: str = "cl100k_base") -> TokenCounter:
    return TokenCounter(encoding_name)
