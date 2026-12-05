# Data Plane Execution Gateway

The Execution Gateway is Zel's tenant-authenticated runtime for invoking approved
REST operations and MCP tools. It resolves capabilities, enforces execution
controls, obtains credentials from Vault only when a call is about to be
dispatched, routes the invocation through a protocol adapter, and records
execution and audit data.

This documentation covers the implemented Week 5–10 gateway foundation. It
describes current behavior rather than treating every Month 2 exit criterion as
complete; see [Known boundaries](#known-boundaries) before relying on
unimplemented integration guarantees.

## Documentation map

- [Architecture and lifecycle](architecture.md) — request flow, resolution,
  adapters, and persistence.
- [HTTP API and CLI reference](api-and-cli-reference.md) — routes, payloads,
  responses, errors, and `zel` commands.
- [Agent-facing MCP endpoint](agent-mcp.md) — sessions, stateless access,
  authorization-filtered discovery, and tool calls.
- [Agent identities and delegation](agent-identity.md) — agent credentials,
  app allowlists, database-backed principal grants, and `zel agents`.
- [Security, policy, and operations](security-and-operations.md) — access
  decisions, credential handling, network protections, limits, and database
  operations.

## Scope and packages

| Area | Responsibility |
| --- | --- |
| `internal/gateway` | Target resolution, execution orchestration, HTTP handlers, rate limits, confirmation, history, and audit types. |
| `internal/policy` | Published/test mode decisions, permission checks, confirmation token creation, and actor authorization lookup. |
| `internal/vault` | Encrypted credential storage, scoped in-memory decrypted-credential cache, and invalidation. |
| `internal/adapter/rest` | REST request construction, network-guarded HTTP dispatch, and response normalization. |
| `internal/adapter/mcp` | MCP JSON-RPC execution over Streamable HTTP and legacy SSE. |
| `internal/mcpserver` | Authenticated agent-facing MCP endpoints, session management, and authorized tool discovery. |
| `internal/netguard` | Outbound destination validation and safe HTTP clients. |
| `internal/redact` | Secret-aware scrubbing of errors, output, and audit metadata. |
| `cmd/server` | Database migrations and production wiring for gateway, policy, Vault, audit, and protocol adapters. |
| `cmd/zel` | Developer commands for invocation, test mode, confirmation, and execution history. |

The server mounts the gateway routes on the same `http.ServeMux` as the Control
Plane and Registry. Gateway routes are wrapped in tenant authentication and
tenant request-rate middleware, and the complete mux is wrapped in request-ID
middleware.

The agent-facing MCP routes are mounted on that same protected mux and invoke
the gateway engine for live tool calls. Both developer API keys and agent
credentials are accepted there; agent permissions are narrowed by app
allowlists and, when delegated, persisted principal grants.

## Supported invocation modes

- **Live (`live`)** loads the capability from the application's current
  published, immutable snapshot. The resolver also checks current application
  publication, capability enablement, connection presence, and credential
  revocation state.
- **Test (`test`)** is available through the capability test endpoint. It reads
  mutable capability and connection rows for authorized developer requests.
  Agent credentials are explicitly denied test mode. Test runs are labeled
  with mode `test` and are auditable.

Both modes run JSON Schema input validation, policy evaluation, rate limiting,
timeout enforcement, credential custody, and protocol routing. A successful
execution returns its normalized output; failures are represented by a
workspace-scoped execution record when execution has reached the persistence
stage.

## Important execution invariants

1. Execution is always scoped to the authenticated workspace; request resource
   IDs do not replace tenant scoping.
2. Live capability behavior is based on a published snapshot. Current
   application, enablement, and credential revocation state remain kill
   switches.
3. Input validation happens before policy evaluation, rate limiting,
   credential decryption, and upstream dispatch.
4. Credentials are decrypted at execution time and passed in memory to the
   adapter. They are not part of capability snapshots or normal execution
   responses.
5. Outbound calls use the network guard. REST and MCP response bodies are
   limited to 5 MiB.
6. Execution and audit IDs are correlated with the inbound request ID.
   Execution IDs use the `exec_` prefix; audit IDs use `aud_`.

## Known boundaries

The following are relevant when evaluating the Month 2 exit checklist:

- The API-key scope and revocation fields are enforced on authenticated
  gateway/MCP requests. The schema defaults scopes to `["*"]`; this phase does
  not add a dedicated CLI/API workflow for managing per-key scopes.
- Execution and audit persistence are separate operations. The engine treats
  audit recording as best effort, so an audit database error does not roll back
  or fail the execution.
- The repository includes focused unit/race coverage for gateway, REST/MCP,
  policy, and persistence paths. PostgreSQL integration checks require
  `TEST_DATABASE_URL`; a passing test run without it does not prove a live
  database walkthrough.
- The adapters implement the REST and MCP protocol paths, but deployments
  should still validate against their actual upstream services and configured
  network policy.

See the linked reference pages for the exact route, policy, and storage
behavior.
