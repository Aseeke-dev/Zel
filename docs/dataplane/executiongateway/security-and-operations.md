# Security, Policy, and Operations

## Authorization and permissions

Every gateway route is mounted behind tenant authentication and workspace
rate-limiting middleware. The handler obtains workspace and developer identity
from middleware context; clients cannot choose the workspace by supplying a
request-body field.

The agent-facing MCP endpoints accept developer API keys or agent credentials.
MCP sessions are bound to a workspace, actor, and endpoint and are stored in
process memory with a 30-minute expiry. Session IDs are not substitutes for
bearer authentication. In a multi-instance deployment, session requests must
reach the instance that created the session unless session storage is
externalized.

The policy engine then applies:

| Mode | Checks |
| --- | --- |
| Live | Application is published; capability is enabled; caller has all `required_permissions`. |
| Test | Caller role is `owner` or `maintainer`; caller has all `required_permissions`. |

Permission matching accepts an exact scope, `*`, or a prefix wildcard (for
example, `records:*` matches `records:read`). The configured PostgreSQL
authorizer requires active developer workspace membership, checks the API
key's `revoked_at`, and loads its current `scopes`. The authenticated scopes
are used by MCP discovery and are reloaded by policy during execution; a
caller-supplied scope list cannot expand the scopes stored for its API key.
When an API key is present, its scope list is authoritative, including an
explicitly empty list. The owner/maintainer wildcard fallback applies only to
internal policy calls without API-key identity.

The gateway handler supplies the authenticated workspace role for policy mode
checks. While the authorizer can look up application-specific roles, a
non-empty supplied workspace role takes precedence in the current request
path. API keys default to `["*"]` in the database schema; a dedicated CLI/API
workflow for changing per-key scopes is not part of this phase.

Agent credentials are SHA-256 hashed, revocable, and optionally expiring.
Agent clients have an application allowlist and ceiling scopes. For delegated
requests, Zel loads an active principal grant from PostgreSQL and intersects
that grant with the agent ceiling. `X-Zel-Principal-Id` selects a principal
with an existing grant; caller-supplied `X-Zel-Delegated-Scopes` can only
narrow the stored grant and is never treated as proof of authorization.
Agent credentials cannot access test mode. Agent execution history and
confirmation are restricted to that agent, and confirmation rechecks current
delegation policy.

## Confirmation and pending work

For `confirmation_required` capabilities, policy returns a `conf_` token with
15-minute default TTL. Zel stores only a SHA-256 hash and expiration on the
pending execution. Confirmation atomically claims the pending record using a
conditional database update to prevent concurrent reuse. A token is single-use.

The pending record includes invocation arguments so the request can be resumed.
These arguments are application data and may contain personal or confidential
information. Do not pass credentials or other secrets in `arguments`; restrict
execution-history access and set appropriate database retention controls.

## Credential custody and redaction

Credential payloads are encrypted at rest by Vault and decrypted only in the
execution path when the resolved connection's auth type requires them. The
Vault resolver checks workspace, application, connection, credential ID,
revocation state, and the application's disabled state. It also verifies that
the connection is bound to the credential being resolved.

The in-memory credential cache is scoped by `(workspace_id, credential_id)`,
has a 30-second TTL, and supports invalidation when a credential is rotated,
revoked, or its application's connection changes. OAuth access tokens have a
separate in-memory cache keyed by workspace and credential and are refreshed
before expiry.

Supported connection auth types are `none`, `api_key`, `bearer`, `basic`, and
`oauth2`. API keys can be injected into a header or query parameter; bearer and
OAuth tokens use the Authorization header; Basic uses HTTP Basic auth. OAuth
client-credentials token URLs pass through outbound URL validation.

The gateway and adapters redact known credential values from upstream errors,
execution error fields, normalized responses, and audit metadata. This is
defense in depth, not a reason to include secrets in user-controlled
arguments, capability descriptions, or upstream error text. Avoid logging
confirmation tokens, auth configuration, or invocation payloads.

## Network and resource controls

- REST destinations, MCP endpoints, and OAuth token URLs are validated with
  `internal/netguard` before outbound requests.
- The default network-guard configuration is used by the production gateway
  adapters. It is designed to reject unsafe destinations; do not enable
  insecure HTTP or private-network access in production without a specific,
  reviewed requirement.
- REST and MCP response reads are capped at 5 MiB. Inbound execute request
  bodies are capped at 1 MiB.
- Capability timeouts are bounded by the capability package; absent/nonpositive
  values use its default, and values are clamped to its supported min/max.
- Workspace executions are limited by the gateway token bucket (default:
  120 requests per minute). A capability may have an additional RPM limit.
  Server-level tenant API throttling is separate.
- The REST adapter has an idempotent-method classifier and MCP carries the
  discovered read-only hint. These helpers classify operations; they do not
  make non-idempotent operations safe to retry. The gateway does not implement
  application-level retries.

## Execution and audit data

Execution records are tenant-scoped and retain status, actor, request ID,
capability/application IDs, mode, timing, optional upstream status, and
sanitized error details. The API exposes list and inspect routes but no
cross-workspace access.

Audit events are written to `audit_events` by the configured PostgreSQL audit
recorder. Event IDs use `aud_`; metadata is passed through structured
redaction. The engine emits policy decisions, confirmation-required events,
test-run events, and success/failure outcomes.

Execution writes and audit writes are not in one transaction. Audit recording
is best effort and its errors are currently ignored by the execution engine.
If audit completeness is a compliance requirement, monitor/verify persistence
independently or make audit failure handling durable before relying on it as a
hard guarantee.

## Database and local validation

The server applies embedded SQL migrations at startup. The migration runner
records applied filenames in `schema_migrations` and runs each migration in a
transaction. Back up the database before manual migration or rollback work.

The repository's regular verification commands are:

```sh
go test -race ./...
go build ./cmd/server ./cmd/zel
```

The CLI can print MCP endpoint configuration or inspect the current authorized
tool list with `zel mcp endpoint [--app <slug>]` and
`zel mcp inspect-tools [--app <slug>] [--json]`.

Database-backed tests need an isolated PostgreSQL database configured by
`TEST_DATABASE_URL`. Without that variable, integration tests may skip; a
successful local unit-test run alone does not validate migration behavior,
transactional confirmation consumption, or live adapter interoperability.

For an operational walkthrough, use an isolated workspace and test upstream:

1. Configure the encryption key and PostgreSQL connection.
2. Start the server and verify `/healthz`.
3. Create/configure an application connection and import a REST or MCP
   capability.
4. Publish for live execution, or use `zel cap test` for a draft.
5. Invoke using `zel exec`; inspect execution state with `zel executions list`
   and `zel executions inspect`.
6. Exercise a confirmation-required capability and confirm it with its token.
7. Check `executions` and `audit_events` for correlated request, execution,
   and audit IDs, verifying that no credentials appear in either table.
