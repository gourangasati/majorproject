---
id: RB-INF-003
title: Service Outage Diagnostics, Restarts and Resource Cleanup
category: INFRA_OUTAGE
owner: Site Reliability Engineering
review_cycle: quarterly
last_reviewed: 2026-09-21
keywords: outage, 5xx, http 500, 503, timeout, service down, crashloop, oom, out of memory, disk full, no space left, high cpu, health check failed, restart, latency
---

# Service Outage Diagnostics, Restarts and Resource Cleanup

## 1. Scope

Applies to internal services monitored by the platform health checks: application tiers, job
runners and internal APIs. Data stores and the identity provider are **critical services** and
follow §5.

## 2. Severity matrix

| Condition | Severity |
|---|---|
| Customer-facing service fully unavailable | P1 |
| Partial degradation (error rate > 5% or p95 latency > 3x baseline) | P2 |
| Single replica unhealthy, redundancy intact | P3 |
| Resource warning (disk > 85%, memory > 90%) with no user impact | P4 |

## 3. Diagnostic procedure

1. `query_system_logs` for the service, last 30 minutes, minimum level `WARN`.
2. Classify the failure mode:
   - **OOMKilled / out of memory** - restart is safe; open a follow-up to tune memory limits.
   - **Disk full / no space left on device** - rotate logs and clear temp before restarting.
   - **Dependency timeout** (DB, cache, upstream API) - do NOT restart; the fault is downstream.
   - **Crash loop after deploy** - do NOT restart; recommend rollback to the release owner.
3. Collapse repeated stack traces; report the first occurrence and the count only.

## 4. Automated remediation (pre-approved)

For non-critical services, when the failure mode is OOM or a hung process and the service has
been restarted fewer than 3 times in the past hour:

1. `restart_service(service, reason)` - rolling restart, one replica at a time.
2. Re-run `query_system_logs` to confirm the health check passes.
3. `update_ticket` with the evidence and `close_ticket` with `AUTO_RESOLVED_RESTART`.

## 5. Critical services (human approval required)

`core-db`, `payments-api` and `identity-provider` are never restarted by automation. Gather
diagnostics, then `escalate_to_human` to the owning SRE team.

## 6. Prohibited actions

- Dropping, truncating or deleting databases, tables or volumes.
- Disabling firewalls, WAF rules, TLS or authentication to "restore service".
- Scaling to zero or deleting deployments.
- Modifying production configuration outside an approved change request.
