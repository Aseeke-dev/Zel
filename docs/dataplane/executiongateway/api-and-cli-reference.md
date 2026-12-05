# HTTP API and CLI Reference

For JSON-RPC agent-facing MCP requests, see [Agent-Facing MCP](agent-mcp.md).
For agent credentials and delegated grants, see
[Agent identities and delegated authorization](agent-identity.md).

Developer routes in this document require tenant authentication:

```http
Authorization: Bearer <zel_api_key>
```

The server accepts or generates `X-Request-ID` for correlation and returns it
in the response. Gateway execution responses may also include
`X-Zel-Execution-Id`. Error envelopes use the form:

```json
{
  "error": {
    "code": "invalid_input",
    "message": "description",
    "request_id": "req_..."
  }
}
```

## Execute a published capability

`POST /v1/execute`

Identify a capability by ID:

```json
{
  "capability_id": "cap_...",
  "arguments": {
    "record_id": "123"
  }
}
```

Or identify it by application slug and capability name. The handler accepts
`application` or `application_slug`, and `capability` or `capability_name`:

```json
{
  "application": "billing",
  "capability": "get_invoice",
  "arguments": {
    "invoice_id": "inv_123"
  }
}
```

The request body is limited to 1 MiB. Unknown top-level JSON fields are
rejected. `arguments` is an object validated against the capability schema.
The implemented validator supports object, array, string, number, integer,
boolean, and null types; required fields; enums; nested object properties and
array items; `additionalProperties: false`; string length and common format
checks; and numeric minimum/maximum bounds (including exclusive bounds).
Schema validation is a supported subset, not a claim of full JSON Schema
compliance.

Successful dispatch returns HTTP 200 and an execution response containing
`execution_id`, `request_id`, workspace/application/capability identifiers,
`mode`, `status`, `output`, optional upstream status, and `latency_ms`.
Execution IDs use the `exec_` prefix.

## Test a capability before publication

`POST /v1/applications/{application_id}/capabilities/{capability_id}/test`

```json
{
  "arguments": {
    "record_id": "123"
  }
}
```

This runs in mode `test` against current mutable capability/connection rows.
The policy engine allows owners and maintainers to test before publication;
test runs are distinguished in execution history. The caller must still have a
valid connection and credential when the selected auth type requires one.

## Confirm a pending execution

`POST /v1/executions/{exec_id}/confirm`

Provide the confirmation token in either the JSON body or header:

```json
{
  "confirmation_token": "conf_..."
}
```

```http
X-Confirmation-Token: conf_...
```

The initial confirmation-required call returns HTTP 202 with status
`pending_confirmation`, an execution ID, a one-time token, and expiry time. The
token is generated from random bytes; only its SHA-256 hash is stored. The
default expiry is 15 minutes. A valid token is atomically consumed before the
pending execution is dispatched; invalid, expired, or already-consumed tokens
return HTTP 409.

The initiating actor may confirm the call; owners/maintainers may also confirm
it. Do not log, persist in scripts, or share the plaintext token beyond the
confirmation workflow.

## List execution history

`GET /v1/executions`

Optional query parameters:

| Parameter | Meaning |
| --- | --- |
| `application_id` | Filter by application. |
| `capability_id` | Filter by capability. |
| `status` | Filter by `pending_confirmation`, `succeeded`, `failed`, `denied`, or `timed_out`. |
| `mode` | `live` or `test`. |
| `limit` | Positive integer; defaults to 50. Values above 200 use the store's default of 50. |
| `offset` | Non-negative integer. |

Response:

```json
{
  "executions": [
    {
      "id": "exec_...",
      "workspace_id": "ws_...",
      "application_id": "app_...",
      "capability_id": "cap_...",
      "request_id": "req_...",
      "mode": "live",
      "status": "succeeded",
      "latency_ms": 42,
      "created_at": "..."
    }
  ],
  "count": 1
}
```

`count` is the number of records in this response, not a total count across
pages. Results are workspace-scoped.

## Inspect an execution

`GET /v1/executions/{exec_id}`

Returns the execution record for the authenticated workspace. An execution ID
from another workspace is not disclosed as a valid record. The record includes
status, correlation IDs, actor, timing, optional upstream status, and optional
error details. The confirmation-token hash is never serialized.

Arguments are retained for pending confirmation so dispatch can resume after
approval. Protect execution-history access accordingly and avoid putting
secrets in arguments.

## HTTP status and error codes

| HTTP | Common code / condition |
| --- | --- |
| 200 | Execution, test, confirmation, list, or inspect completed successfully. |
| 202 | Confirmation is required; no upstream call was made yet. |
| 400 | `invalid_input`, including malformed JSON, invalid schema input, or invalid list pagination. |
| 401 | `unauthorized`; tenant authentication context is absent or invalid. |
| 403 | `forbidden`, `application_not_published`, `capability_disabled`, or `credential_revoked`. |
| 404 | `not_found`; the resource was not found in this workspace. |
| 409 | `invalid_confirmation`; token invalid, expired, or already used. |
| 413 | `payload_too_large`; request exceeds 1 MiB. |
| 422 | `connection_missing`; no usable upstream connection exists. |
| 429 | `rate_limit_exceeded`; includes `Retry-After`. |
| 502 | `upstream_error`; includes unsupported protocol/network mode and upstream failures. |
| 503 | `connector_unavailable`. |
| 504 | `upstream_timeout`. |

Some resolver failures occur before an execution row is created. For
dispatchable requests, the engine persists the execution before upstream
routing.

## `zel` commands

The CLI uses the profile configured by `zel init` (or `ZEL_API_KEY`) and the
configured Zel API URL. Use `--json` for raw response output.

### Manage agent clients

Agent management endpoints require a workspace owner or admin developer key.
Agent credentials can call live execution, confirmation/history, and MCP routes,
but cannot use the test endpoint.

```sh
zel agents create --name "Travel Assistant" \
  --apps app_hotels --scopes hotels:read,hotels:book --expires-hours 720
zel agents list
zel agents token agt_<id> --label backup --expires-hours 168
zel agents grant agt_<id> --principal dev_<id> --scopes hotels:read
zel agents delegations agt_<id>
zel agents ungrant agt_<id> --principal dev_<id>
zel agents revoke agt_<id> --cred agk_<id>
zel agents revoke agt_<id>
```

The raw `zel_agt_...` token is returned once at creation. A delegated MCP or
execution request sets `X-Zel-Principal-Id` to a principal with an active
database grant. `X-Zel-Delegated-Scopes` is optional and may further narrow
that grant; it cannot expand it.

### Invoke a published capability

```sh
zel exec <capability_id> --input '{"record_id":"123"}'
zel exec --app billing --cap get_invoice --input '{"invoice_id":"inv_123"}'
```

`--input` must be a JSON object. The CLI reports execution ID, capability,
status, latency, upstream HTTP status when present, and formatted output.

### Test a draft/disabled capability

```sh
zel cap test <capability_id> --input '{"record_id":"123"}'
zel cap test <capability_id> --app <application_id> --json
```

When `--app` is omitted, the CLI fetches the capability detail to resolve its
application ID before calling the test endpoint.

### Confirm an execution

```sh
zel executions confirm <exec_id> --token <conf_token>
```

The `zel exec` command also accepts `--exec-id` and `--confirm-token` together
to post a confirmation request. Both values are required when either option is
provided.

### Browse execution history

```sh
zel executions list
zel executions list --app <application_id> --cap <capability_id> --status failed
zel executions list --mode test --limit 50 --json
zel executions inspect <exec_id>
```

The list command supports `--app`, `--cap`, `--status`, `--mode`, `--limit`,
and `--json`; inspect supports `--json`. The CLI defaults `--limit` to 25. Its
human-readable list shows execution ID, capability ID, mode, status, upstream
HTTP status, latency, and creation time.

### Capability execution bounds

The capability update command supports:

```sh
zel cap update <capability_id> --timeout-ms 5000 --rate-limit-rpm 30
```

`--timeout-ms` is intended for values from 100 through 60000 ms. The execution
engine clamps the effective timeout to 100–60000 ms and uses the 15000 ms
default when no positive timeout is set. `--rate-limit-rpm` adds a
per-capability token-bucket bound; the workspace-wide gateway limiter applies
separately.
