# Agent-Facing MCP Endpoint

Zel exposes authorized, published capabilities as MCP tools over authenticated
Streamable HTTP. MCP `tools/call` requests dispatch through the same
`gateway.Engine` as REST execution; they do not bypass capability validation,
policy, rate limits, credential custody, timeout enforcement, audit, or
execution history.

## Endpoints

Both endpoint families require the normal Zel bearer API key and tenant
authentication:

| Purpose | Endpoint |
| --- | --- |
| Workspace-wide tools | `POST /v1/mcp` |
| Workspace-wide session teardown | `DELETE /v1/mcp` |
| Application-scoped tools | `POST /v1/apps/{slug}/mcp` |
| Application-scoped session teardown | `DELETE /v1/apps/{slug}/mcp` |

The application-scoped path only discovers tools for a published application.
Requests are JSON-RPC 2.0 with `Content-Type: application/json`. Request bodies
are limited to 1 MiB. The server responds with JSON; it does not stream an SSE
response body.

## Session negotiation

For session-based clients, send `initialize` with a supported
`protocolVersion`. Zel supports the versions declared in
`internal/mcpserver/types.go` and defaults to `2025-03-26` if the requested
version is not in that set.

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "initialize",
  "params": {
    "protocolVersion": "2025-11-25"
  }
}
```

The response includes the negotiated `protocolVersion` and returns
`Mcp-Session-Id` and `MCP-Protocol-Version` headers. The client should send
`notifications/initialized` with the session ID before calling `tools/list` or
`tools/call`. Session IDs are random `mcpsess_...` values, held in memory, and
expire after 30 minutes. A session is bound to the workspace, developer, and
application endpoint where it was created.

Send `DELETE` to the matching endpoint with `Mcp-Session-Id` to end a session.
Deletion is idempotent and returns 204. A session ID from another tenant,
developer, or app endpoint cannot be used to list or call tools.

Sessions are process-local. A multi-instance deployment needs sticky routing
or a shared session store to support a session across instances. The handler
also exposes `InvalidateActorSessions(workspaceID, actorID)` for actor/session
revocation integrations; server wiring does not currently register a
developer-revocation callback.

## Stateless requests and routing headers

Clients may send `tools/list` and `tools/call` directly without initializing a
session. This supports stateless clients, including the 2026-07-28 protocol
workflow.

If supplied, `Mcp-Method` must match the JSON-RPC `method`, and `Mcp-Name` must
match `params.name` for `tools/call`. Mismatches return HTTP 400 with a
JSON-RPC invalid-request error. These headers are validated when present; they
are not required by the handler.

`tools/list` includes `ttlMs: 15000` and `cacheScope: "user"` and responds with
`Cache-Control: private, max-age=15`, because the visible tool set is
tenant/authorization-specific.

## Authorized discovery

The catalog reads capabilities from the application's current immutable
published snapshot and includes only capabilities that remain enabled in the
live capability table. Disabling a capability therefore removes it from
discovery immediately, while draft changes to an enabled capability do not
silently replace its published definition.

For each capability, `required_permissions` must be satisfied by the caller's
granted scopes. Matching accepts exact scopes, `*`, and a namespace wildcard
such as `orders:*`. The authenticated API key's scopes are used for discovery
and passed into gateway execution; execution policy reloads the scopes from
PostgreSQL and checks API-key revocation. Keys default to `["*"]` in the
database schema. There is not yet a dedicated CLI/API workflow in this phase
for changing per-key scopes.

Workspace-wide names are namespaced to avoid collisions:

```text
<application_slug>__<capability_name>
```

The application-scoped endpoint uses the unprefixed capability name.
`tools/list` returns only the public tool projection:

- `name`
- `description`
- `inputSchema`
- safety `annotations`

Upstream URLs, execution mappings, Vault references, and credentials are not
included in tool descriptors. Read-only annotations prefer the MCP
`ReadOnlyHint`; for REST capabilities without a hint, `GET`, `HEAD`, and
`OPTIONS` are treated as read-only. High-risk or `DELETE` capabilities are
annotated as destructive. The idempotency hint currently follows the
read-only hint, and the open-world hint is true.

## Calling tools

Workspace-wide example:

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "tools/call",
  "params": {
    "name": "orders__get_order",
    "arguments": {
      "order_id": "ord_123"
    }
  }
}
```

Application-scoped calls use `"name": "get_order"` at
`/v1/apps/orders/mcp`. Zel resolves the name to an application slug and
capability name, then invokes the gateway in live mode. Successful results
return a `CallToolResult` containing text and structured content. The response
includes `X-Zel-Execution-Id` when the gateway has created an execution record.
Sensitive output keys are redacted before encoding the MCP result.

Gateway failures are returned as JSON-RPC errors with safe, generic messages;
database, upstream, and credential internals are not included. Common error
codes include invalid params, forbidden, upstream timeout, and upstream
failure.

For a capability requiring HITL, `tools/call` returns a successful tool result
whose structured content has `status: "pending_confirmation"`, the execution
ID, one-time confirmation token, risk level, and expiry. The actual upstream
operation has not run yet. Confirm through the REST confirmation endpoint or
the CLI; the MCP endpoint does not itself expose a confirmation method.

## CLI

Print a workspace endpoint and sample client configuration:

```sh
zel mcp endpoint
```

Print an application-scoped configuration:

```sh
zel mcp endpoint --app orders
```

Preview the tools visible to the authenticated CLI profile:

```sh
zel mcp inspect-tools
zel mcp inspect-tools --app orders
zel mcp inspect-tools --app orders --json
```

The endpoint command prints a placeholder token, never the configured API key.
`inspect-tools` makes a stateless `tools/list` request using the profile's Zel
API key.
