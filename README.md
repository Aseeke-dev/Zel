# Zel — Secure Interoperability & Execution Layer for AI Agents

> Zel is a governance-first, multi-tenant control plane **and** execution data plane that turns ordinary REST APIs and MCP servers into approved, secret-free, audit-ready capabilities that AI agents can safely discover and invoke.

Zel is a Go service with a companion CLI. Developers import OpenAPI 3.x specifications or discover MCP servers, review and approve the resulting capabilities, and publish immutable snapshots. Agents then discover only the tools they are authorized to see and call them through a gateway that enforces validation, permissions, rate limits, credential custody, network isolation, and optional human-in-the-loop confirmation.

---

## Table of contents

1. [Project overview](#1-project-overview)
2. [Project features](#2-project-features)
3. [Project architecture](#3-project-architecture)
4. [Setup guideline](#4-setup-guideline)
5. [Usage walkthrough](#5-usage-walkthrough)
6. [Configuration reference](#6-configuration-reference)
7. [API and CLI reference summary](#7-api-and-cli-reference-summary)
8. [Testing and verification](#8-testing-and-verification)
9. [Security model](#9-security-model)
10. [Repository layout](#10-repository-layout)
11. [Known boundaries and roadmap](#11-known-boundaries-and-roadmap)
12. [Documentation index](#12-documentation-index)
13. [Notes for new developers](#13-notes-for-new-developers)
14. [Portfolio notes](#14-portfolio-notes)

---

## 1. Project overview

### The problem

Giving an AI agent direct access to enterprise APIs is dangerous. Credentials leak into prompts and logs, agents see tools they should not, a published "tool list" silently changes when somebody edits a backend, and there is no record of what the agent actually did. Zel addresses these problems by placing a mediation layer between agents and upstream systems:

- **Control plane** — where developers register applications, store secrets, import integrations, review capabilities, and publish immutable versions.
- **Discovery registry** — a tenant-scoped, read-only catalog of approved, secret-free capabilities agents use to learn what they can do.
- **Execution data plane** — a gateway that resolves, validates, authorizes, rate-limits, authenticates, dispatches, and audits every invocation.
- **Agent-facing MCP server** — exposes published capabilities as MCP tools, with authorization-filtered discovery and the same execution controls as REST calls.
- **Agent identities & governance** — first-class agent credentials, allowlists, delegated scopes, fine-grained allow/deny policies, and human-in-the-loop (HITL) confirmation.

### Core mental model

1. **Governance first.** Imported OpenAPI operations and MCP tools always start as disabled drafts (`status = draft`, `enabled = false`). Importing never exposes a capability automatically.
2. **Protocol normalization.** REST operations and MCP tools are normalized into a single protocol-independent `CanonicalCapability` with JSON Schemas, risk tier, permissions, and an execution mapping.
3. **Zero secret exposure.** Upstream credentials are encrypted at rest with AES-256-GCM and referenced through opaque `vault://` URIs. Secrets are decrypted only in memory, at execution time, and are never returned by an API or included in a published snapshot.
4. **Immutable releases.** Agents discover capabilities from published `application_versions` snapshots. Editing a draft does not change an already published version; a new version must be explicitly published.
5. **Fail-closed enforcement.** Tenant scoping, revoked credentials/keys, disabled capabilities, disallowed applications, explicit deny policies, and invalid delegation grants all block execution rather than degrade to permissive behavior.

### Technology stack

| Layer | Choice |
| --- | --- |
| Language | Go 1.26 (module `zel`) |
| HTTP | Standard library `net/http` with Go 1.22-style method/path patterns on `http.ServeMux` |
| Database | PostgreSQL 17 with `pgx/v5` (`pgxpool`); SQL migrations embedded and run at startup |
| Crypto | AES-256-GCM authenticated encryption, SHA-256 key hashing, `crypto/rand` IDs/tokens |
| Protocols | OpenAPI 3.0/3.1 (JSON/YAML) and MCP (Streamable HTTP + legacy SSE), JSON-RPC 2.0 |
| Config | Environment variables for the server; `~/.zel/config.json` (or `ZEL_CONFIG_PATH`) for the CLI |
| Testing | Go `testing` with `-race`; PostgreSQL integration tests via `TEST_DATABASE_URL` |
| Local infra | `docker-compose.yml` provisioning PostgreSQL 17 |

Only two direct third-party dependencies are required: `github.com/jackc/pgx/v5` and `golang.org/x/time` (plus indirect YAML/text/sync helpers).

---

## 2. Project features

### Control plane and governance

- Multi-tenant onboarding: create a developer, workspace, and one-time `zel_live_...` API key; only a SHA-256 hash is stored.
- Application registry with lifecycle state (`draft → configured → published → configured` on unpublish), members with `owner` / `maintainer` / `viewer` roles, and per-application version history.
- Credential Vault: encrypt secrets with AES-256-GCM under a fresh nonce, expose masked hints and opaque `vault://` references, support rotation and revocation.
- Connection management: validated HTTPS base URLs, protocol (`rest` / `mcp`), transport, auth type, and live health checks (`HEAD` with `GET` fallback for REST; full handshake for MCP).
- Capability governance: review, edit, enable/disable, set risk level, required permissions, confirmation requirement, timeout (100–60000 ms), and per-capability RPM limits.
- Risk guardrails: `DELETE` operations, destructive MCP prefixes/hints, and high/critical risk capabilities default to disabled with confirmation required; enabling them or waiving confirmation requires a workspace owner.
- Immutable publication: publishing freezes application metadata, non-secret connection config, and approved capabilities into a JSONB snapshot; unpublishing preserves history.
- Fine-grained policies: workspace-, application-, capability-, and agent-scoped allow/deny rules with scope narrowing, forced confirmation, and rate-limit overrides. Explicit deny always wins; an applicable allowlist with no matching allow rule blocks execution.
- Audit events and metrics: append-only, secret-redacted governance and execution events (`aud_...`) plus a metrics summary.

### Integrations and discovery

- OpenAPI 3.0/3.1 ingestion from inline YAML/JSON or a remote `spec_url`, with local `$ref` resolution, cycle detection, parameter/body flattening into one JSON Schema object, and security scheme extraction.
- MCP discovery over **Streamable HTTP** (recommended, `MCP-Protocol-Version: 2025-03-26`, session-aware, handles JSON and SSE responses) and **legacy HTTP+SSE** (`2024-11-05`), with authenticated handshake and paginated `tools/list`.
- Automatic risk classification: read-only verbs/tools → low, writes → medium, deletes/destructive hints → high with confirmation.
- Tenant-scoped Discovery Registry: read-only search/filter over applications and capabilities with zero secret fields; `GET /v1/registry/capabilities` is what agents use to see available tools.

### Runtime / data plane

- `POST /v1/execute` by capability ID or by `application` + `capability` name, with JSON Schema input validation (objects, arrays, primitives, required fields, enums, nested properties, formats, numeric bounds).
- Live mode from the immutable published snapshot; test mode (`zel cap test`) against mutable drafts for owners/maintainers only.
- Policy evaluation, workspace-wide token-bucket rate limiting (default 120 RPM) plus optional per-capability limits, bounded timeouts, and durable `exec_...` execution records correlated with `req_...` request IDs.
- Credential custody: Vault resolution verifies workspace, application, connection binding, and revocation; decrypted values live in a short-lived (30 s) in-memory cache scoped by `(workspace, credential)`.
- Auth injection for `none`, `api_key` (header or query), `bearer`, `basic`, and `oauth2` (static token or client-credentials exchange, with a token cache).
- REST adapter: path placeholder substitution, query/header mapping, request body forwarding, hop-by-hop header rejection, correlation headers, 5 MiB response cap, sensitive response-header stripping, and secret redaction.
- MCP adapter: JSON-RPC `initialize` → `notifications/initialized` → `tools/call` over Streamable HTTP or SSE, session cleanup, and the same 5 MiB/redaction rules.
- Human-in-the-loop confirmation: high-risk capabilities return HTTP 202 with a one-time `conf_...` token (SHA-256 stored, 15-minute default TTL); atomic conditional DB update consumes it exactly once.
- Execution history and audit correlation: list/inspect executions, filter by status/mode/application/capability; audit events record decisions and outcomes with scrubbed metadata.

### Agent-facing surface

- MCP endpoints `POST/DELETE /v1/mcp` (workspace-wide) and `POST/DELETE /v1/apps/{slug}/mcp` (application-scoped), supporting sessions (`Mcp-Session-Id`, 30-minute TTL) and stateless `tools/list` / `tools/call`.
- Authorization-filtered tool catalog: only published, still-enabled capabilities whose `required_permissions` are satisfied by the caller's scopes; workspace-wide tool names are `<app_slug>__<capability_name>`.
- Tool descriptors expose only name, description, input schema, and safety annotations — never URLs, execution mappings, or vault references.
- Agent identities (`agt_...`) with revocable/expiring `zel_agt_...` credentials, application allowlists, ceiling scopes, and database-backed delegation grants: effective scopes = intersection(agent ceiling, persisted principal grant), optionally narrowed further by `X-Zel-Delegated-Scopes`.
- Agent credentials can call live execution, confirmation/history, and MCP routes, but are denied test mode; their history/confirmation access is restricted to their own executions.

### Developer experience

- A single `zel` CLI with `--json` on nearly every command, covering onboarding, apps, secrets, connections, imports, capability review, publishing, registry queries, execution, audit, policies, MCP inspection, and agent management.
- Request IDs, structured JSON access logs, health (`/healthz`) and readiness (`/readyz`) probes, graceful shutdown with a 10-second drain, and automatic migrations at startup.

---

## 3. Project architecture

### 3.1 High-level component view

```text
 Developer / CI              AI Agent / Runtime
 (zel CLI / SDK)             (registry consumer, MCP client)
        │                           │
        └───────────┬───────────────┘
                    ▼
      ┌───────────────────────────────────────────────────────────────┐
      │              Zel server (:8080, single Go binary)            │
      │                                                               │
      │  RequestID ─► TenantAuth ─► RateLimiter ─► mux handlers       │
      │                                                               │
      │  CONTROL PLANE            DATA PLANE             AGENT PLANE   │
      │  apps, RBAC, lifecycle    /v1/execute          /v1/mcp        │
      │  vault, imports, caps     policy + engine      /v1/apps/...   │
      │  publish, registry        REST/MCP adapters    MCP sessions   │
      │                                                               │
      │  importers/openapi ─┐   vault (AES-256-GCM)   netguard (SSRF)  │
      │  importers/mcp ─────┴──────────┬───────────────────────────────┤
      └───────────────────────────────┼───────────────────────────────┘
                                      ▼
                    PostgreSQL 17 (pgxpool, embedded migrations)
                                      │
                     Outbound HTTPS (TLS + IP-pinned dialer)
                        ┌─────────────┴─────────────┐
                        ▼                           ▼
                 Upstream REST API            Upstream MCP Server
```

The server mounts control-plane, registry, gateway, and MCP routes on the same `http.ServeMux`. Gateway and MCP routes additionally accept agent credentials through `AgentOrDeveloperAuth`; developer routes require a tenant API key.

### 3.2 HTTP request pipeline (`cmd/server/main.go`)

1. **`middleware.RequestID`** — accepts `X-Request-Id` or generates `req_<hex>`, adds it to the context, response headers, error envelopes, execution records, and audit events.
2. **`middleware.TenantAuth`** — extracts `Authorization: Bearer zel_live_<secret>`, SHA-256 hashes it, looks up an active `api_keys` row in constant time, and attaches a `TenantContext` (workspace, developer, key).
3. **`middleware.TenantRateLimiter`** — per-workspace token bucket; exhausted callers receive `429` with `Retry-After`.
4. **`middleware.AgentOrDeveloperAuth`** (gateway/MCP only) — accepts `zel_agt_...` agent credentials in addition to developer keys, applying narrower scope/allowlist rules.
5. **Structured access logging** — JSON logs to stdout, including method, path, status, latency, and request ID.

### 3.3 Execution lifecycle

```text
1. Authenticate + correlate       request ID, tenant context
2. Resolve target                 live: published snapshot + kill switches
                                  test: mutable capability/connection rows
3. Validate input                 JSON Schema subset, before any upstream work
4. Evaluate policy                published/enabled, permissions, roles,
                                  governance allow/deny rules, HITL token
5. Rate limit + persist attempt   durable exec_... ID before network I/O
6. Resolve credential             Vault check + 30 s in-memory cache
7. Inject auth + route            AuthInjector ─► REST adapter | MCP adapter
8. Complete + audit               status/latency, redacted errors, aud_... event
```

Statuses: `succeeded`, `failed`, `denied`, `timed_out`, `pending_confirmation`.

### 3.4 State machines

**Application lifecycle** (`applications.status`):

```text
POST /v1/applications → draft ──connection configured / MCP import──► configured
                                                                        │ publish
                                                                        ▼
                                                                    published
                                     unpublish (clear current version, keep history)
                                                                        │
                                                                        ▼
                                                                    configured
```

**Capability governance** (`capabilities.status`, `enabled`):

```text
imported operation → draft, disabled
        ├── PATCH enabled=true  → approved, enabled (in next publication)
        └── PATCH enabled=false → disabled (excluded from future snapshots)
```

**Confirmation** (HITL): `pending_confirmation` → one-time `conf_` token → atomic consume → dispatched. Invalid, expired, or reused tokens return `409`.

### 3.5 Package dependency boundaries

Dependencies flow downward so leaf packages stay reusable and testable:

| Package group | Depends on | Responsibility |
| --- | --- | --- |
| `internal/capability`, `internal/crypto`, `internal/netguard` | leaf packages | Canonical model, risk heuristics, AES-GCM, SSRF-safe HTTP clients |
| `internal/vault` | crypto, pgxpool | Envelope encryption, `vault://` resolution, masking, rotation, revocation, credential cache |
| `internal/importer/openapi`, `internal/importer/mcp` | capability, netguard, vault credential type | Discovery/normalization; no direct DB access |
| `internal/policy` | pgxpool, capability | Permission checks, authorizer, confirmation tokens, governance rule evaluation |
| `internal/controlplane` | DB, vault, netguard, importers, policy | CRUD, RBAC, lifecycle, publishing, audit |
| `internal/registry` | DB | Read-only, tenant-scoped discovery; never reads credentials |
| `internal/gateway`, `internal/adapter/*`, `internal/mcpserver` | engine, vault, policy, netguard, DB | Runtime execution, protocol adapters, agent-facing MCP |
| `internal/middleware` | controlplane/policy stores | Auth, tenant context, rate limiting, logging, request IDs |

Architectural invariants to preserve:

- Every query on workspace-owned data scopes by `workspace_id` from `TenantFromContext(ctx)`; a resource ID alone is never trusted.
- Mutating application/connection/capability/publication operations run in transactions that lock the parent application row (`SELECT ... FOR UPDATE`) and verify owner/maintainer permissions.
- `application_versions.snapshot` is immutable once inserted — including after unpublish and later draft edits.
- All upstream errors are sanitized before persistence, logging, or return to clients.
- Imported high-risk/destructive capabilities default to disabled + confirmation required.

### 3.6 Data model (migrations `000001`–`000009`)

```text
workspaces (ws_)
 ├── workspace_members ──► developers (dev_)
 ├── api_keys (key_)                     SHA-256 hash, prefix, scopes, revoked_at
 ├── policies (pol_)                     allow/deny governance rules
 ├── audit_events (aud_)                 append-only, redacted metadata
 └── applications (app_)
      ├── application_members ──► developers (owner | maintainer | viewer)
      ├── connections (conn_) [1:1]      protocol, transport, base_url, auth_type, health
      │    └── credential_id ──► credentials (cred_)
      ├── credentials (cred_) [1:N]      vault_ref, AES-GCM payload, key_hint, revoked_at
      ├── capabilities (cap_) [1:N]      schemas, execution_mapping, risk, permissions
      └── application_versions (ver_)    immutable JSONB snapshots

Agent plane:
agent_clients (agt_) ──► agent_credentials (agk_) ──► agent delegations
                                                   executions (exec_) + confirmation hash
```

The migration runner applies embedded `migrations/*.up.sql` files in lexicographic order once per database, recording filenames in `schema_migrations`. Identifiers are URL-safe, type-prefixed random hex generated with `crypto/rand`.

---

## 4. Setup guideline

### Prerequisites

- **Go 1.26** (see `go.mod`; the module is `zel`).
- **Docker** with Compose (for local PostgreSQL 17) or an existing PostgreSQL instance.
- `openssl` (to generate an encryption key) and `curl` (for smoke tests).

### 4.1 Start PostgreSQL

```bash
cd /home/homepc/zel
docker compose up -d
docker compose ps        # zel-postgres should be healthy on localhost:5434
```

Compose provisions `zel_dev` and `zel_test` databases (the latter via `scripts/init-db.sql`) with user `zel` / password `zel_dev_password`. The `zel_pgdata` volume persists data between restarts.

> The compiled server's built-in fallback DSN uses port **5433**, whereas Compose publishes **5434**. Always set `DATABASE_URL` explicitly (as below) so you target the intended database.

### 4.2 Generate the master encryption key

```bash
export ZEL_ENCRYPTION_KEY="$(openssl rand -hex 32)"   # 64 hex chars = 32 bytes
```

The server refuses to start if this is missing or does not decode to exactly 32 bytes. **Store this key safely**: losing it makes existing encrypted credentials unrecoverable.

### 4.3 Configure environment and run the server

```bash
export DATABASE_URL="postgres://zel:zel_dev_password@localhost:5434/zel_dev?sslmode=disable"
export PORT=8080                 # optional; defaults to 8080
export ZEL_ALLOW_INSECURE_HTTP=false    # keep false
export ZEL_ALLOW_PRIVATE_NETWORKS=false # keep false

go run ./cmd/server
```

On startup the server connects to PostgreSQL, applies all pending migrations, initializes the vault cipher and network guard, wires the gateway/policy/MCP components, and logs `zel control plane listening addr=:8080`.

Verify:

```bash
curl -s localhost:8080/healthz   # {"status":"ok"}
curl -s localhost:8080/readyz    # {"status":"ready","database":true,"vault":true}
```

### 4.4 Install the CLI

```bash
go install ./cmd/zel            # installs to $(go env GOPATH)/bin/zel
# or simply use: go run ./cmd/zel <command>
zel version                     # zel 0.1.0-mvp
```

The CLI stores its profile in `~/.zel/config.json` with mode `0600`. Override it with `ZEL_CONFIG_PATH`; override the API URL/key with `ZEL_API_URL` / `ZEL_API_KEY` (useful for CI).

### 4.5 Run the tests

```bash
export TEST_DATABASE_URL="postgres://zel:zel_dev_password@localhost:5434/zel_test?sslmode=disable"
go test -v -race -count=1 ./...
```

Integration tests use `TEST_DATABASE_URL` and truncate test tables; never point it at `zel_dev`. Without it, DB-backed tests may skip — a green run does not prove migration or transactional behavior.

### 4.6 Build for production

```bash
go build -o bin/zel-server ./cmd/server
go build -o bin/zel ./cmd/zel
```

Run the server behind a TLS-terminating reverse proxy, with a dedicated encryption key, restricted network egress, and monitored PostgreSQL backups.

---

## 5. Usage walkthrough

### End-to-end lifecycle

```text
Developer / CI                                   Agent / Runtime
  1. zel init                                     A. GET /v1/registry/capabilities
  2. zel app create                               B. POST /v1/mcp → tools/list / tools/call
  3. zel secret set                                  (or) POST /v1/execute
  4. zel connection set / check
  5. zel import openapi | mcp
  6. zel cap inspect / update
  7. zel app publish
```

### Step-by-step example

```bash
# 1. Onboard: creates workspace, developer, and a one-time API key saved to ~/.zel/config.json
zel init --email dev@company.com --name "Jane Doe" --workspace acme-prod
zel auth whoami

# 2. Register the upstream application
zel app create --name "Billing API" --env production --description "Core invoicing service"
zel app list

# 3. Store an upstream secret; only a vault:// reference and masked hint are returned
zel secret set --app app_xxx --type api_key --key "sk_live_..." --header "X-API-Key"
zel secret list --app app_xxx

# 4. Configure and health-check the connection
zel connection set --app app_xxx --base-url "https://api.example.com/v1" \
  --auth api_key --credential cred_xxx
zel connection check --app app_xxx

# 5. Import operations/tools as disabled drafts
zel import openapi --app app_xxx --file ./openapi.yaml
zel import openapi --app app_xxx --url "https://api.example.com/openapi.json"
zel import mcp --app app_xxx --url "https://mcp.example.com/mcp" \
  --transport streamable-http --auth bearer --credential cred_xxx

# 6. Review and govern
zel cap list --app app_xxx
zel cap inspect cap_xxx
zel cap update cap_xxx --enable --risk low --permissions "billing:read"
zel cap test cap_xxx --input '{"invoice_id":"inv_1"}'   # owner/maintainer only

# 7. Publish an immutable snapshot, then discover
zel app publish app_xxx
zel app versions app_xxx
zel registry apps
zel registry list --protocol rest --risk low --q "invoice"

# 8. Execute, confirm (if required), and inspect
zel exec --app billing --cap get_invoice --input '{"invoice_id":"inv_123"}'
zel executions list --status succeeded
zel executions inspect exec_xxx
zel executions confirm exec_xxx --token conf_xxx       # for HITL capabilities

# 9. Agent identities and delegation
zel agents create --name "Travel Assistant" --apps app_hotels \
  --scopes hotels:read,hotels:book --expires-hours 720
zel agents token agt_xxx --label backup --expires-hours 168
zel agents grant agt_xxx --principal dev_xxx --scopes hotels:read
zel agents delegations agt_xxx

# 10. Fine-grained governance policies
zel policy create --name "deny refunds" --scope capability --effect deny --target cap_xxx
zel policy list

# 11. Agent-facing MCP
zel mcp endpoint --app billing
zel mcp inspect-tools --app billing --json

# 12. Audit trail
zel audit list
zel audit inspect aud_xxx
```

Everything supports `--json` for scripting. Add `Authorization: Bearer <zel_api_key>` (or a `zel_agt_...` token where allowed) for direct HTTP/JSON-RPC calls.

---

## 6. Configuration reference

### Server environment variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `DATABASE_URL` | Yes in practice | `postgres://zel:zel_dev_password@localhost:5433/zel_dev?sslmode=disable` | PostgreSQL DSN for the control plane/data plane. Set explicitly to match Compose (port 5434). |
| `ZEL_ENCRYPTION_KEY` | **Yes** | — | 64-char hex string (32 bytes) AES-256-GCM master key. Generate with `openssl rand -hex 32`. |
| `PORT` | No | `8080` | HTTP listen port. |
| `ZEL_ALLOW_INSECURE_HTTP` | No | `false` | When `true`, permits HTTP outbound URLs (testing only). |
| `ZEL_ALLOW_PRIVATE_NETWORKS` | No | `false` | When `true`, permits private/CIDR destinations (testing only). |

### CLI configuration

| Variable / file | Description |
| --- | --- |
| `~/.zel/config.json` | Active profile: `api_url`, `api_key`, `workspace_id`, `workspace_slug`, `developer_id`, `developer_email`; written with mode `0600`. |
| `ZEL_CONFIG_PATH` | Alternate config file path. |
| `ZEL_API_URL` | Overrides the profile API URL (default `http://localhost:8080`). |
| `ZEL_API_KEY` | Overrides the profile API key. |

### Important bounds

| Setting | Value |
| --- | --- |
| Capability timeout | 100–60000 ms; default 15000 ms (clamped by engine) |
| Execute/MCP request body | 1 MiB maximum |
| Upstream response body | 5 MiB maximum |
| Workspace gateway rate limit | 120 requests/minute by default (`DefaultWorkspaceExecutionRPM`) |
| MCP session TTL | 30 minutes (process-local) |
| Decrypted credential cache TTL | 30 seconds |
| Confirmation token TTL | 15 minutes default, single use |
| Inbound HTTP timeouts | 5 s header, 15 s read/write, 60 s idle; 10 s graceful shutdown |

---

## 7. API and CLI reference summary

Authenticated endpoints require `Authorization: Bearer zel_live_<key>`; errors use a consistent envelope:

```json
{ "error": { "code": "invalid_input", "message": "description", "request_id": "req_..." } }
```

### HTTP routes (as registered in code)

| Area | Routes |
| --- | --- |
| Health | `GET /healthz`, `GET /readyz` |
| Onboarding / identity | `POST /v1/developers` (public), `GET /v1/whoami`, `GET|DELETE /v1/workspaces/current` |
| Applications | `POST|GET /v1/applications`, `GET|PATCH|DELETE /v1/applications/{id}`, `GET|POST /v1/applications/{id}/lifecycle`, `GET|POST /v1/applications/{id}/members`, `DELETE /v1/applications/{id}/members/{developer_id}`, `GET|POST /v1/applications/{id}/versions`, `GET /v1/applications/{id}/versions/{version_id}` |
| Vault & connections | `POST|GET /v1/applications/{id}/credentials`, `POST /.../{cred_id}/rotate`, `DELETE /.../{cred_id}`, `PUT|GET /v1/applications/{id}/connection`, `POST /v1/applications/{id}/connection/check` |
| Imports & capabilities | `POST /v1/applications/{id}/import/openapi`, `POST /v1/applications/{id}/import/mcp`, `GET /v1/applications/{id}/capabilities`, `GET|PATCH /v1/capabilities/{cap_id}` |
| Publishing | `POST /v1/applications/{id}/publish`, `POST /v1/applications/{id}/unpublish` |
| Registry | `GET /v1/registry/applications`, `GET /v1/registry/capabilities`, `GET /v1/registry/capabilities/{cap_id}` |
| Execution | `POST /v1/execute`, `POST /v1/applications/{id}/capabilities/{cap_id}/test`, `POST /v1/executions/{exec_id}/confirm`, `GET /v1/executions`, `GET /v1/executions/{exec_id}` |
| Agent MCP | `POST|DELETE /v1/mcp`, `POST|DELETE /v1/apps/{slug}/mcp` |
| Agents | `POST|GET /v1/agents`, `GET|PATCH /v1/agents/{id}`, `POST /v1/agents/{id}/credentials`, `POST /v1/agents/{id}/revoke`, `DELETE /v1/agents/{id}/credentials/{cred_id}`, `GET|POST /v1/agents/{id}/delegations`, `DELETE /v1/agents/{id}/delegations/{principal_id}` |
| Policies | `POST|GET /v1/policies`, `PATCH|DELETE /v1/policies/{id}` |
| Observability | `GET /v1/audit-events`, `GET /v1/audit-events/{id}`, `GET /v1/metrics/summary` |

> Some detailed docs under `docs/` describe earlier route spellings (for example `/v1/onboarding` and `/v1/auth/whoami`); the route table above reflects the code in `cmd/` and `internal/`.

### CLI command map

| Command | Purpose |
| --- | --- |
| `init`, `auth whoami`, `version` | Onboarding, identity, version |
| `app` | create, list, get, publish, unpublish, versions |
| `secret` | set, list, rotate, revoke |
| `connection` | set, get, check |
| `import` | openapi, mcp |
| `cap` | list, inspect, update, test |
| `registry` | list (capabilities), apps |
| `exec`, `executions` | Invoke, confirm, list, inspect |
| `mcp` | endpoint, inspect-tools |
| `agents` | create, list, token, grant, ungrant, delegations, revoke |
| `policy` | create, list, delete |
| `audit` | list, inspect |

### HTTP status codes (gateway)

`200` success · `202` confirmation required · `400` invalid input · `401` unauthorized · `403` forbidden/publishing/enablement/revocation · `404` not found · `409` invalid confirmation · `413` payload too large · `422` connection missing · `429` rate limited · `502` upstream error · `503` connector unavailable · `504` upstream timeout.

---

## 8. Testing and verification

```bash
# Full suite with race detector and isolated DB
export TEST_DATABASE_URL="postgres://zel:zel_dev_password@localhost:5434/zel_test?sslmode=disable"
go test -v -race -count=1 ./...

# Fast local verification
go build ./cmd/server ./cmd/zel
go test ./internal/capability ./internal/crypto ./internal/policy ./internal/gateway
```

Coverage highlights:

- `internal/capability`, `internal/crypto`, `internal/redact`, `internal/netguard`, `internal/vault` — unit tests for normalization, encryption, redaction, SSRF rules, and credential lifecycle.
- `internal/controlplane`, `internal/registry`, `internal/database` — PostgreSQL integration tests for CRUD, RBAC, lifecycle, publishing, and registry isolation.
- `internal/gateway`, `internal/adapter/mcp`, `internal/mcpserver` — execution phases, auth injection, security isolation, MCP sessions, and an end-to-end agent flow.
- `cmd/zel/cli_test.go` — CLI command behavior.

Recommended manual verification for a release: use an isolated workspace and upstream, run `zel cap test`, publish, invoke with `zel exec`, exercise a confirmation-required capability, then inspect `executions` and `audit_events` and confirm no credentials appear in either table.

---

## 9. Security model

| Control | Implementation |
| --- | --- |
| Tenant isolation | Every workspace-owned query binds `workspace_id` from `TenantFromContext`; cross-tenant IDs are not disclosed. |
| API key auth | `zel_live_...` keys stored only as SHA-256 `key_hash` + display prefix; constant-time lookup; revocation and scopes enforced at execution. |
| Application RBAC | `owner`/`maintainer` can mutate and publish; `viewer` is read-only. |
| Secret encryption | AES-256-GCM with fresh 12-byte nonce per write; opaque `vault://` refs; masked `key_hint`; plaintext never returned by APIs or stored in snapshots. |
| SSRF / DNS rebinding | HTTPS-only scheme check, userinfo rejection, pre-dial DNS resolution with CIDR blocking (loopback, RFC1918, link-local/metadata, CGNAT, multicast, unspecified), IP-pinned `DialContext`, redirect/SSE endpoint revalidation. |
| Secret redaction | Known secrets replaced with `[REDACTED]` in errors, execution records, audit metadata, and normalized outputs. |
| Safe defaults | Imports disabled by default; destructive operations high-risk + confirmation required; high/critical changes require workspace owner. |
| HITL confirmation | One-time random token, hash-only storage, atomic consume, 15-minute TTL, arguments persisted for resumption (never put secrets in arguments). |
| Agent authorization | SHA-256 hashed revocable credentials, app allowlists, ceiling scopes, DB-backed delegation grants with intersection semantics; agents denied test mode. |
| Governance policies | Explicit deny wins; allowlists block unmatched callers; forced confirmation and most-restrictive rate-limit overrides. |
| Resource limits | 1 MiB request bodies, 5 MiB upstream responses, bounded timeouts, workspace and per-capability rate limits. |

**Deployment guidance:** keep `ZEL_ALLOW_INSECURE_HTTP` and `ZEL_ALLOW_PRIVATE_NETWORKS` false in production; terminate TLS at a proxy; back up PostgreSQL and manage the encryption key as a secret; monitor audit events; note that MCP sessions are process-local (use sticky routing or externalize session state for multi-instance deployments).

---

## 10. Repository layout

```text
zel/
├── cmd/
│   ├── server/main.go          # production wiring: DB, migrations, middleware, all handlers, graceful shutdown
│   └── zel/                    # CLI: init, apps, secrets, connections, imports, caps, registry,
│                               #      exec/executions, mcp, agents, audit, policy (+ tests)
├── internal/
│   ├── adapter/{rest,mcp}      # protocol dispatch adapters
│   ├── capability/             # CanonicalCapability model, schemas, risk heuristics
│   ├── controlplane/           # CRUD, RBAC, lifecycle, governance, publishing, vault/connection APIs, audit
│   ├── crypto/                 # AES-256-GCM cipher helpers
│   ├── database/               # pgxpool connection + embedded migration runner
│   ├── gateway/                # engine, resolver, router, limiter, handlers, credentials, audit
│   ├── importer/{openapi,mcp}  # discovery engines
│   ├── mcpserver/              # agent-facing MCP endpoints, sessions, tool catalog
│   ├── middleware/             # request ID, tenant auth, rate limiter, structured logs, agent auth
│   ├── netguard/               # outbound SSRF/DNS-rebinding protections
│   ├── policy/                 # permission engine, authorizer, confirmation, governance rules
│   ├── redact/                 # secret-aware scrubbing
│   ├── registry/               # tenant discovery registry
│   ├── testdb/                 # test database helpers
│   └── vault/                  # encrypted secret storage, caches, invalidation
├── migrations/                 # 000001–000009 up/down SQL + embed runner
├── scripts/init-db.sql         # creates zel_test during Compose initialization
├── docs/
│   ├── controlplane/           # architecture, database schema, security, integrations, API/CLI reference
│   └── dataplane/executiongateway/  # architecture, API/CLI, MCP endpoint, agent identity, security/ops
├── docker-compose.yml          # PostgreSQL 17 for local development
├── go.mod / go.sum             # module `zel`, Go 1.26, pgx/v5 + x/time
└── your-openapi.yaml           # sample OpenAPI spec used for local import experiments
```

---

## 11. Known boundaries and roadmap

These are honest limits of the current implementation (useful when evaluating the project):

- Per-key scope management has schema support (`api_keys.scopes`) but no dedicated CLI/API workflow; keys default to `["*"]`.
- Execution and audit writes are separate; audit recording is best effort (recorder errors do not fail an execution).
- MCP sessions are in-memory and process-local; multi-instance deployments need sticky routing or a shared store.
- The JSON Schema validator supports a practical subset, not full JSON Schema compliance.
- The gateway has no application-level retries; idempotency/read-only hints are classification helpers only.
- `GET /v1/audit-events`, `/v1/audit-events/{id}`, and `/v1/metrics/summary` are registered without the outer auth wrapper in `cmd/server/main.go`; their handlers check tenant context internally, so wiring the standard `protect` middleware is a small follow-up.
- Adapters are implemented against the REST/MCP protocols, but each deployment should validate against its real upstreams and network policy.
- Agent/tool discovery relies on published immutable snapshots; draft changes never silently alter what agents see.

---

## 12. Documentation index

Deep-dive documentation lives alongside the code:

**Control plane** (`docs/controlplane/`)

- [README.md](docs/controlplane/README.md) — overview, lifecycle, repo map, env vars
- [architecture.md](docs/controlplane/architecture.md) — component diagram, pipeline, state machines, invariants
- [database-schema.md](docs/controlplane/database-schema.md) — tables, identifiers, JSONB contracts
- [security-model.md](docs/controlplane/security-model.md) — trust boundaries, Vault, SSRF guard
- [integrations-and-discovery.md](docs/controlplane/integrations-and-discovery.md) — OpenAPI/MCP ingestion, risk heuristics
- [api-and-cli-reference.md](docs/controlplane/api-and-cli-reference.md) — endpoints and CLI examples

**Data plane** (`docs/dataplane/executiongateway/`)

- [README.md](docs/dataplane/executiongateway/README.md) — scope and execution invariants
- [architecture.md](docs/dataplane/executiongateway/architecture.md) — request lifecycle, adapters, persistence
- [api-and-cli-reference.md](docs/dataplane/executiongateway/api-and-cli-reference.md) — execution endpoints, errors, commands
- [agent-mcp.md](docs/dataplane/executiongateway/agent-mcp.md) — MCP endpoints, sessions, authorized discovery
- [agent-identity.md](docs/dataplane/executiongateway/agent-identity.md) — agent credentials and delegation
- [security-and-operations.md](docs/dataplane/executiongateway/security-and-operations.md) — policy, confirmation, operations

---

## 13. Notes for new developers

- **Start here:** run the setup steps, hit `/healthz`, then `zel init` and `zel app create`. Read `cmd/server/main.go` to see the whole system wired together in one file.
- **Follow the data:** trace one capability from `zel import openapi` → `capabilities` row → `zel cap update` → `application_versions.snapshot` → `zel exec` → `executions` + `audit_events`.
- **Respect the invariants:** tenant scoping, locked mutations, immutable snapshots, and secret-safe errors are enforced deliberately; do not bypass them for convenience.
- **Testing rules:** always use `TEST_DATABASE_URL` pointing at `zel_test`; run `go test -race ./...` before submitting changes. Tests that touch the DB truncate tables.
- **Adding a protocol:** implement the capability normalization in `internal/importer/*` and a dispatch adapter in `internal/adapter/*`, then register it on `gateway.NewRouter()` in `cmd/server/main.go`.
- **Adding a CLI command:** add a `run...` function in `cmd/zel/*.go` and register it in `run()` in `cmd/zel/main.go`; expose `--json` and write help to stderr on errors.
- **Style:** standard library-first, small focused packages, SQL over ORMs, explicit errors, JSON logs, no global mutable state except the scoped caches with documented invalidation.
- **Secrets:** never log tokens, credentials, confirmation tokens, or invocation arguments; add new secret fields to the redaction helpers.

---

## 14. Portfolio notes

This project is intended to demonstrate more than a CRUD API. When reviewing it, look for:

- **Systems design:** a clean control-plane/data-plane split, immutable publication snapshots, and a request pipeline that correlates IDs across HTTP, execution, and audit records.
- **Security engineering:** encryption at rest with envelope-style references, hash-only API/agent keys, SSRF and DNS-rebinding defenses with IP-pinned dialing, secret redaction, and fail-closed authorization.
- **Protocol depth:** real OpenAPI 3.x normalization with `$ref` resolution and dual-transport MCP clients (Streamable HTTP and legacy SSE), plus an agent-facing MCP server.
- **Concurrency and correctness:** race-tested Go code, transactional mutations with row locks, token-bucket rate limiting, in-memory caches with explicit invalidation, and atomic single-use confirmation tokens.
- **Policy and governance:** risk-tiered defaults, human-in-the-loop confirmation, delegated agent scopes with intersection semantics, and allow/deny policy evaluation.
- **Developer ergonomics:** a full CLI, comprehensive Go tests, embedded migrations, Docker-based local setup, structured logging, health/readiness probes, and layered documentation.

Suggested talking points: "How I prevented secret leakage into agent-visible tool catalogs," "Why published capability snapshots must be immutable," "Defeating DNS rebinding with a pre-resolved IP-pinned dialer," and "Intersecting agent ceiling scopes with database-backed delegation grants."

---

*Zel is an in-progress platform. See [Known boundaries and roadmap](#11-known-boundaries-and-roadmap) for the current implementation surface and [the docs tree](#12-documentation-index) for design-level detail.*
