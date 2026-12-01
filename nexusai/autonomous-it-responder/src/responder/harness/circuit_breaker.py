"""Redis-backed circuit breaker shared by every worker process.

State lives in hash ``cb:{name}`` (``failures``, ``state``, ``opened_at``). Transitions are
performed with Lua scripts so concurrent workers cannot race:

CLOSED --(failures >= threshold)--> OPEN --(reset timeout)--> HALF_OPEN (one probe) --> CLOSED | OPEN
"""

from __future__ import annotations

import time

from redis.asyncio import Redis

from responder.errors import CircuitOpenError

# KEYS[1]=hash KEYS[2]=probe ARGV[1]=now ARGV[2]=reset_seconds
_ACQUIRE = """
local state = redis.call('HGET', KEYS[1], 'state')
if not state or state == 'closed' then return 'closed' end
local opened = tonumber(redis.call('HGET', KEYS[1], 'opened_at') or '0')
if tonumber(ARGV[1]) - opened < tonumber(ARGV[2]) then return 'open' end
if redis.call('SET', KEYS[2], '1', 'NX', 'EX', tonumber(ARGV[2])) then
  redis.call('HSET', KEYS[1], 'state', 'half_open')
  return 'probe'
end
return 'open'
"""

# KEYS[1]=hash KEYS[2]=probe ARGV[1]=now ARGV[2]=threshold
_FAILURE = """
local failures = redis.call('HINCRBY', KEYS[1], 'failures', 1)
local state = redis.call('HGET', KEYS[1], 'state') or 'closed'
if state == 'half_open' or failures >= tonumber(ARGV[2]) then
  redis.call('HSET', KEYS[1], 'state', 'open', 'opened_at', ARGV[1])
  redis.call('DEL', KEYS[2])
  return 'open'
end
redis.call('HSET', KEYS[1], 'state', 'closed')
return 'closed'
"""


class RedisCircuitBreaker:
    def __init__(self, redis: Redis, name: str, failure_threshold: int, reset_seconds: int) -> None:
        self._redis = redis
        self.name = name
        self._key = f"cb:{name}"
        self._probe = f"cb:{name}:probe"
        self._threshold = failure_threshold
        self._reset = reset_seconds
        self._acquire = redis.register_script(_ACQUIRE)
        self._failure = redis.register_script(_FAILURE)

    async def before_call(self) -> str:
        """Return 'closed' or 'probe'; raise CircuitOpenError when calls must be short-circuited."""
        state = await self._acquire(keys=[self._key, self._probe], args=[time.time(), self._reset])
        state = state.decode() if isinstance(state, bytes) else state
        if state == "open":
            raise CircuitOpenError(f"circuit '{self.name}' is open")
        return state

    async def record_success(self) -> None:
        await self._redis.delete(self._key, self._probe)

    async def record_failure(self) -> str:
        state = await self._failure(keys=[self._key, self._probe], args=[time.time(), self._threshold])
        return state.decode() if isinstance(state, bytes) else state

    async def snapshot(self) -> dict[str, str]:
        raw = await self._redis.hgetall(self._key)
        return {
            (k.decode() if isinstance(k, bytes) else k): (v.decode() if isinstance(v, bytes) else v)
            for k, v in raw.items()
        } or {"state": "closed", "failures": "0"}


class CircuitBreakerRegistry:
    def __init__(self, redis: Redis, failure_threshold: int, reset_seconds: int) -> None:
        self._redis = redis
        self._threshold = failure_threshold
        self._reset = reset_seconds
        self._breakers: dict[str, RedisCircuitBreaker] = {}

    def get(self, name: str) -> RedisCircuitBreaker:
        if name not in self._breakers:
            self._breakers[name] = RedisCircuitBreaker(self._redis, name, self._threshold, self._reset)
        return self._breakers[name]
