"""Centralised, typed configuration. Every field maps 1:1 to a key in `.env.example`."""

from __future__ import annotations

import ipaddress
from functools import cached_property, lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _csv(value: str) -> tuple[str, ...]:
    return tuple(item.strip().lower() for item in value.split(",") if item.strip())


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # --- Runtime -------------------------------------------------------------
    app_env: str = "local"
    log_level: str = "INFO"
    api_host: str = "0.0.0.0"
    api_port: int = 8000

    # --- Kafka / Redpanda ----------------------------------------------------
    # "kafka" (default, Redpanda) or "memory" (in-process queue for Docker-less local dev)
    queue_backend: Literal["kafka", "memory"] = "kafka"
    kafka_bootstrap_servers: str = "localhost:19092"
    kafka_topic_raw: str = "it.alerts.raw"
    kafka_topic_dlq: str = "it.alerts.dlq"
    kafka_consumer_group: str = "responder-workers"
    kafka_topic_partitions: int = Field(default=6, ge=1)
    consumer_concurrency: int = Field(default=8, ge=1, le=256)
    max_alert_bytes: int = Field(default=1_048_576, ge=1024)

    # --- Redis ---------------------------------------------------------------
    # "memory://" uses an in-process fakeredis (requires the `dev` extra)
    redis_url: str = "redis://localhost:6379/0"
    ticket_ttl_seconds: int = 7 * 24 * 3600

    # --- Qdrant / context ------------------------------------------------------
    # ":memory:" uses qdrant-client's embedded local mode
    qdrant_url: str = "http://localhost:6333"
    qdrant_collection: str = "runbooks"
    embedding_dim: int = Field(default=512, ge=64, le=4096)
    runbook_dir: Path = Path("data/runbooks")
    runbook_top_k: int = Field(default=3, ge=1, le=10)
    history_limit: int = Field(default=5, ge=0, le=50)

    # --- SQLite --------------------------------------------------------------
    itsm_db_path: Path = Path("var/itsm.db")
    audit_db_path: Path = Path("var/audit.db")
    ops_db_path: Path = Path("var/ops.db")

    # --- LLM -----------------------------------------------------------------
    mock_llm: bool = True
    llm_model: str = "anthropic/claude-opus-5-5"
    llm_max_tokens: int = Field(default=2048, ge=128)
    llm_timeout_seconds: float = Field(default=60.0, gt=0)
    llm_temperature: float | None = None
    anthropic_api_key: SecretStr | None = None
    openai_api_key: SecretStr | None = None
    gemini_api_key: SecretStr | None = None

    # --- A2A -----------------------------------------------------------------
    a2a_hmac_secret: SecretStr = SecretStr("dev-only-change-me-3f9a7c1e5b2d4f8a9c0e1b2d3f4a5b6c")
    a2a_max_clock_skew_seconds: int = Field(default=60, ge=1)

    # --- Token optimisation --------------------------------------------------
    tokenizer_encoding: str = "cl100k_base"
    log_token_budget: int = Field(default=600, ge=64)

    # --- Guardrails ----------------------------------------------------------
    privileged_users: str = "admin,root,administrator,ceo.office,cfo.office"
    privileged_account_markers: str = "adm-,-admin,svc-,vip-"
    internal_cidrs: str = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8"
    critical_services: str = "core-db,payments-api,identity-provider"

    # --- Harness -------------------------------------------------------------
    harness_max_retries: int = Field(default=3, ge=0, le=10)
    harness_base_delay_seconds: float = Field(default=0.2, ge=0)
    harness_max_delay_seconds: float = Field(default=2.0, ge=0)
    harness_tool_timeout_seconds: float = Field(default=10.0, gt=0)
    circuit_failure_threshold: int = Field(default=5, ge=1)
    circuit_reset_seconds: int = Field(default=30, ge=1)

    # --- MCP -----------------------------------------------------------------
    mcp_pool_size: int = Field(default=2, ge=1, le=16)
    mcp_startup_timeout_seconds: float = Field(default=30.0, gt=0)

    # --- Enterprise ops mock -------------------------------------------------
    ops_fault_injection: str = ""
    ops_simulated_latency_ms: int = Field(default=40, ge=0)

    @field_validator(
        "llm_temperature", "anthropic_api_key", "openai_api_key", "gemini_api_key", mode="before"
    )
    @classmethod
    def _blank_is_none(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    # --- Derived views -------------------------------------------------------
    @cached_property
    def privileged_user_set(self) -> frozenset[str]:
        return frozenset(_csv(self.privileged_users))

    @cached_property
    def privileged_marker_list(self) -> tuple[str, ...]:
        return _csv(self.privileged_account_markers)

    @cached_property
    def internal_networks(self) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        return tuple(ipaddress.ip_network(c, strict=False) for c in _csv(self.internal_cidrs))

    @cached_property
    def critical_service_set(self) -> frozenset[str]:
        return frozenset(_csv(self.critical_services))

    @cached_property
    def fault_injection_plan(self) -> dict[str, int]:
        plan: dict[str, int] = {}
        for item in _csv(self.ops_fault_injection):
            tool, _, count = item.partition(":")
            plan[tool.strip()] = int(count or "1")
        return plan

    def ensure_dirs(self) -> None:
        for path in (self.itsm_db_path, self.audit_db_path, self.ops_db_path):
            path.parent.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
