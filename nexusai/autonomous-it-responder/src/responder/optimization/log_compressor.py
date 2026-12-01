"""Log-compression middleware applied before any log text reaches an LLM.

Pipeline:
1. Group physical lines into logical entries (stack-trace frames attach to their parent).
2. Strip timestamps, hex dumps, UUIDs, PIDs and other high-entropy noise.
3. Drop TRACE/DEBUG always and INFO whenever WARN+ evidence exists.
4. Collapse duplicate entries (including whole stack traces) into ``[xN occurrences]``.
5. Enforce a strict tiktoken budget by extractive selection (severity, then frequency),
   re-emitted in original order, with long stack traces trimmed to their top frames.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from responder.optimization.token_budget import TokenCounter
from responder.schemas import TokenStats

_LEVEL_RANK = {
    "TRACE": 0, "DEBUG": 0, "INFO": 1, "NOTICE": 1, "WARN": 2, "WARNING": 2,
    "ERROR": 3, "ERR": 3, "SEVERE": 3, "CRITICAL": 4, "CRIT": 4, "FATAL": 4, "ALERT": 4, "EMERG": 4,
}
_LEVEL_NAME = {0: "DEBUG", 1: "INFO", 2: "WARN", 3: "ERROR", 4: "CRITICAL"}
_LEVEL_RE = re.compile(r"\b(" + "|".join(_LEVEL_RANK) + r")\b")

_NOISE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # ISO-8601 / RFC3339 timestamps
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"), ""),
    # syslog timestamps: "Dec  1 22:05:01"
    (re.compile(r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b"), ""),
    # bare clock times and epoch millis
    (re.compile(r"\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b"), ""),
    (re.compile(r"\b1[6-9]\d{8}(?:\d{3})?\b"), ""),
    # hex dumps: runs of >= 8 space-separated byte pairs, or long hex literals
    (re.compile(r"(?:\b[0-9a-fA-F]{2}\b[ :]){7,}\b[0-9a-fA-F]{2}\b"), "<hexdump>"),
    (re.compile(r"\b0x[0-9a-fA-F]{6,}\b"), "<hex>"),
    (re.compile(r"\b[0-9a-fA-F]{24,}\b"), "<hex>"),
    # UUIDs, request / trace ids, pids, thread ids, durations
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "<uuid>"),
    (re.compile(r"\b(req(?:uest)?_?id|trace_?id|span_?id|nonce|seq)=\S+", re.I), r"\1=<id>"),
    (re.compile(r"\[([A-Za-z0-9_.-]+):\d+\]"), r"[\1]"),
    (re.compile(r"\b(pid|tid|thread)[=:]\s*\d+", re.I), r"\1=<n>"),
    (re.compile(r"\b\d+(?:\.\d+)?\s?(ms|µs|us|ns)\b"), r"<n>\1"),
    (re.compile(r"(src=\d{1,3}(?:\.\d{1,3}){3}):\d+"), r"\1"),  # ephemeral source ports
]
_CONTINUATION_RE = re.compile(
    r"^(\s+|at\s|Caused by:|Traceback|File \"|\.\.\.\s*\d+\s+more|During handling|[A-Za-z_][\w.]*(?:Error|Exception):)"
)
_WS_RE = re.compile(r"[ \t]+")
_STACK_KEEP_FRAMES = 3


@dataclass
class _Entry:
    head: str
    frames: list[str] = field(default_factory=list)
    level: int = 1
    count: int = 1
    order: int = 0

    @property
    def signature(self) -> str:
        return "\n".join([self.head, *self.frames])

    def render(self, max_frames: int | None = None) -> str:
        frames = self.frames
        if max_frames is not None and len(frames) > max_frames:
            frames = [*frames[:max_frames], f"  ... ({len(self.frames) - max_frames} more frames)"]
        suffix = f" [x{self.count} occurrences]" if self.count > 1 else ""
        return "\n".join([self.head + suffix, *("  " + f.strip() for f in frames)])


@dataclass(frozen=True)
class CompressionResult:
    text: str
    stats: TokenStats


class LogCompressor:
    def __init__(self, counter: TokenCounter, token_budget: int = 600) -> None:
        self._counter = counter
        self._budget = token_budget

    @staticmethod
    def _normalise(line: str) -> str:
        for pattern, repl in _NOISE_PATTERNS:
            line = pattern.sub(repl, line)
        return _WS_RE.sub(" ", line).strip(" -|")

    def _parse(self, lines: list[str]) -> list[_Entry]:
        entries: list[_Entry] = []
        for raw in lines:
            if not raw.strip():
                continue
            if entries and _CONTINUATION_RE.match(raw) and not _LEVEL_RE.search(raw[:40]):
                entries[-1].frames.append(self._normalise(raw))
                continue
            match = _LEVEL_RE.search(raw)
            level = _LEVEL_RANK[match.group(1)] if match else 1
            head = self._normalise(raw)
            if match:  # canonicalise level spelling (WARNING -> WARN, ...)
                head = _LEVEL_RE.sub(_LEVEL_NAME[level], head, count=1)
            entries.append(_Entry(head=head, level=level, order=len(entries)))
        return entries

    def compress(self, raw: str | list[str], token_budget: int | None = None) -> CompressionResult:
        budget = token_budget or self._budget
        lines = raw.splitlines() if isinstance(raw, str) else [ln for chunk in raw for ln in chunk.splitlines()]
        original_text = "\n".join(lines)
        tokens_before = self._counter.count(original_text)
        if not original_text.strip():
            return CompressionResult("", TokenStats())

        entries = self._parse(lines)
        max_level = max((e.level for e in entries), default=1)
        floor = 2 if max_level >= 2 else 1  # keep INFO only when nothing more severe exists
        kept = [e for e in entries if e.level >= floor]
        noise_dropped = sum(1 + len(e.frames) for e in entries if e.level < floor)

        # Collapse duplicates (first occurrence wins the ordering slot)
        unique: dict[str, _Entry] = {}
        for entry in kept:
            existing = unique.get(entry.signature)
            if existing:
                existing.count += 1
            else:
                unique[entry.signature] = entry
        deduped = sorted(unique.values(), key=lambda e: e.order)
        duplicates = len(kept) - len(deduped)

        text = "\n".join(e.render(_STACK_KEEP_FRAMES) for e in deduped)
        truncated = False
        if self._counter.count(text) > budget:
            text, truncated = self._extract(deduped, budget)

        tokens_after = self._counter.count(text)
        stats = TokenStats(
            tokens_before=tokens_before,
            tokens_after=tokens_after,
            compression_ratio=round(1 - tokens_after / tokens_before, 4) if tokens_before else 0.0,
            lines_before=len(lines),
            lines_after=len(text.splitlines()) if text else 0,
            duplicates_collapsed=duplicates,
            noise_lines_dropped=noise_dropped,
            truncated=truncated,
        )
        return CompressionResult(text, stats)

    def _extract(self, entries: list[_Entry], budget: int) -> tuple[str, bool]:
        """Greedy extractive selection by (severity desc, frequency desc) within the budget."""
        reserve = 24  # room for the omission footer
        ranked = sorted(entries, key=lambda e: (-e.level, -e.count, e.order))
        chosen: list[tuple[_Entry, str]] = []
        used = 0
        for entry in ranked:
            rendered = entry.render(1)
            cost = self._counter.count(rendered) + 1
            remaining = budget - reserve - used
            if cost <= remaining:
                chosen.append((entry, rendered))
                used += cost
            elif not chosen and remaining > 16:
                # The single most important entry is itself too large: truncate it.
                chosen.append((entry, self._counter.truncate(rendered, remaining)))
                used = budget - reserve
                break
        omitted = len(entries) - len(chosen)
        chosen.sort(key=lambda pair: pair[0].order)
        body = "\n".join(text for _, text in chosen)
        if omitted:
            body += f"\n[... {omitted} lower-priority log entries omitted to fit {budget}-token budget]"
        return self._counter.truncate(body, budget), True
