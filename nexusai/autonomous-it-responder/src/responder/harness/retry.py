"""Exponential backoff with full jitter for transient failures."""

from __future__ import annotations

import asyncio
import random
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Generic, TypeVar

from responder.errors import TransientToolError

T = TypeVar("T")

RETRYABLE: tuple[type[BaseException], ...] = (TransientToolError, TimeoutError, ConnectionError)


@dataclass
class RetryOutcome(Generic[T]):
    value: T
    retries: int


class RetryExhaustedError(Exception):
    def __init__(self, last_error: BaseException, retries: int) -> None:
        super().__init__(f"retries exhausted after {retries} retries: {last_error}")
        self.last_error = last_error
        self.retries = retries


def backoff_delay(attempt: int, base: float, cap: float, rng: random.Random | None = None) -> float:
    """Full-jitter delay for retry ``attempt`` (0-based): U(0, min(cap, base * 2**attempt))."""
    return (rng or random).uniform(0, min(cap, base * (2**attempt)))


async def retry_async(
    fn: Callable[[], Awaitable[T]],
    *,
    max_retries: int,
    base_delay: float,
    max_delay: float,
    retry_on: tuple[type[BaseException], ...] = RETRYABLE,
    on_retry: Callable[[int, BaseException, float], Awaitable[None] | None] | None = None,
) -> RetryOutcome[T]:
    """Run ``fn`` with up to ``max_retries`` retries on retryable errors.

    Non-retryable errors propagate immediately. Raises :class:`RetryExhaustedError` when the
    final attempt also fails with a retryable error.
    """
    attempt = 0
    while True:
        try:
            return RetryOutcome(value=await fn(), retries=attempt)
        except retry_on as exc:
            if attempt >= max_retries:
                raise RetryExhaustedError(exc, attempt) from exc
            delay = backoff_delay(attempt, base_delay, max_delay)
            if on_retry is not None:
                maybe = on_retry(attempt + 1, exc, delay)
                if asyncio.iscoroutine(maybe):
                    await maybe
            await asyncio.sleep(delay)
            attempt += 1
