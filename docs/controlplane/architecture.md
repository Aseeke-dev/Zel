# System Architecture & Design Invariants

This document explains how requests flow through the Zel Control Plane, how internal packages depend on one another, and what invariants engineers and AI agents must preserve when extending the codebase.

---

## High-Level Component Architecture

```text
┌──────────────────────┐       ┌──────────────────────────────────────────────────────────────┐
│   Developer / CI     │       │                    Zel Control Plane (:8080)                  │
│   (`zel` CLI / SDK)  │──────►│                                                              │
└──────────────────────┘       │  ┌────────────────────────────────────────────────────────┐  │
                               │  │ Middleware: RequestID ─► TenantAuth ─► RateLimiter     │  │
┌──────────────────────┐       │  └───────────────────────────┬────────────────────────────┘  │
│      AI Agent        │──────►│                              │                               │
│  (Registry Consumer) │       │              ┌───────────────┴───────────────┐               │
└──────────────────────┘       │              ▼                               ▼               │
                               │  ┌───────────────────────┐       ┌────────────────────────┐  │
                               │  │ internal/controlplane │       │   internal/registry    │  │
                               │  │  • Apps & RBAC        │       │  • Read-only discovery │  │
                               │  │  • Governance & Caps  │       │  • Search & filtering  │  │
                               │  │  • Immutable Publish  │       │  • Zero secret fields  │  │
                               │  │  • Health Checks      │       └───────────┬────────────┘  │
                               │  └─────┬─────┬─────┬─────┘                   │               │
                               │        │     │     │                         │               │
                               │        │     │     ▼                         │               │
                               │        │     │  ┌─────────────────────┐      │               │
                               │        │     │  │   internal/vault    │      │               │
                               │        │     │  │  (AES-256-GCM +     │      │               │
                               │        │     │  │   internal/crypto)  │      │               │
                               │        │     │  └──────────┬──────────┘      │               │
                               │        │     ▼             │                 │               │
                               │        │  ┌────────────────┴──────────────┐  │               │
                               │        │  │ internal/importer/{openapi,mcp}│  │               │
                               │        │  │  • OpenAPI 3.x YAML/JSON      │  │               │
                               │        │  │  • MCP Streamable HTTP & SSE  │  │               │
                               │        │  │  • internal/capability norm   │  │               │
                               │        │  └──────────────┬────────────────┘  │               │
                               │        │                 ▼                   │               │
                               │        │  ┌───────────────────────────────┐  │               │
                               │        │  │       internal/netguard       │  │               │
                               │        │  │  (HTTPS, CIDR block, IP pin)  │  │               │
                               │        │  └──────────────┬────────────────┘  │               │
                               │        ▼                 │                   ▼               │
                               │  ┌───────────────────────┴────────────────────────────────┐  │
                               │  │             PostgreSQL (`internal/database`)           │  │
                               │  │  workspaces • applications • connections • credentials │  │
                               │  │  capabilities • application_versions • audit_events    │  │
                               │  └────────────────────────────────────────────────────────┘  │
                               └──────────────────────────┼───────────────────────────────────┘
                                                          │ Outbound HTTPS (TLS + IP-pinned)
                                           ┌──────────────┴──────────────┐
                                           ▼                             ▼
                                ┌─────────────────────┐       ┌─────────────────────┐
                                │ Upstream REST API   │       │ Upstream MCP Server │
                                │ (OpenAPI 3.0 / 3.1) │       │ (Streamable / SSE)  │
                                └─────────────────────┘       └─────────────────────┘
```

## HTTP request pipeline (`cmd/server/main.go`)

Every request enters Go's `http.ServeMux` through three middleware stages:

1. **`middleware.RequestID`:** Reads `X-Request-Id` or generates a `req_<hex>` correlation ID, adds it to the request context, and returns it in response headers and JSON error envelopes.
2. **`middleware.TenantAuth`:** Extracts `Authorization: Bearer zel_live_<secret>`, hashes the key with SHA-256, looks up the active `api_keys` record, and attaches a `TenantContext` (workspace, developer, and API key) to the context. Public routes such as `/healthz` and onboarding bypass tenant authentication.
3. **`middleware.TenantRateLimiter`:** Applies per-workspace token-bucket limits and returns `429 Too Many Requests` with `Retry-After` when exhausted.

## Package dependency boundaries

Dependencies flow downward to keep packages modular and testable:

- `internal/capability`, `internal/crypto`, and `internal/netguard` are leaf packages; they do not depend on control-plane, vault, registry, or HTTP-handler packages.
- `internal/vault` depends on `internal/crypto` and `pgxpool`.
- `internal/importer/openapi` and `internal/importer/mcp` depend on capability, netguard, and the read-only `vault.DecryptedCredential` type; they do not access the database.
- `internal/controlplane` orchestrates database transactions, RBAC, vault, netguard, and importers, and records audit events.
- `internal/registry` performs read-only, tenant-scoped queries across applications, connections, capabilities, and versions. It does not read the credentials table.

## State machines

### Application lifecycle (`applications.status`)

```text
POST /v1/applications
        |
        v
      draft -- connection configured or MCP import --> configured
                                                        |
                         publish (connection + enabled capability required)
                                                        v
                                                    published
                                                        |
                           unpublish (clear current version; keep history)
                                                        +--> configured
```

### Capability governance (`capabilities.status`, `enabled`)

```text
Imported OpenAPI/MCP operation -> status=draft, enabled=false
         |
         +-- PATCH enabled=true  -> status=approved, enabled=true
         |                         (included in the next publication)
         |
         +-- PATCH enabled=false -> status=disabled, enabled=false
                                   (excluded from future snapshots)
```

## Architectural invariants

- **Tenant scoping:** Every query on workspace-owned data must scope by `workspace_id` from `middleware.TenantFromContext(ctx)`. Never trust a resource ID alone.
- **Locking mutations:** Application updates, connection upserts, capability edits, and publication run in explicit PostgreSQL transactions, lock the parent application row with `SELECT ... FOR UPDATE`, and verify owner/maintainer permissions.
- **Immutable versions:** Once inserted, an `application_versions.snapshot` is never updated or deleted, including after unpublishing or later draft edits.
- **Secret-safe errors:** Outbound HTTP/MCP errors must be sanitized (for example, with `mcp.SanitizeError`) before persistence in `connections.last_error` or audit metadata, logging, or returning to clients.

---
