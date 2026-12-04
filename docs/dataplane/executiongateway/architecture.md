# Architecture and Execution Lifecycle

## Components

```text
Client / zel CLI
      |
      v
Request ID -> Tenant authentication -> tenant rate limiter
      |
      +---- /v1/execute ------------------------------+
      |                                               |
      +---- /v1/mcp -> authorized MCP tools/list/call -+
                                                      |
                                                      v
                                            Gateway HTTP handler / engine
                                                      |
                                                      v
                                            Execution Engine
  | resolve target (published snapshot for live; current rows for test)
  | validate input -> evaluate policy -> rate limit
  | persist execution -> resolve credential -> route
  | complete execution + record audit event
      |
      +---- REST adapter ---- HTTP request (netguard) ---- REST upstream
      |
      +---- MCP adapter ----- JSON-RPC over HTTP/SSE ------ MCP upstream
      |
      +---- Vault / AuthInjector: in-memory auth material and OAuth token cache
```

In production, `cmd/server/main.go` creates one shared `AuthInjector`, registers
the REST and MCP protocol adapters on the gateway router, and constructs the
engine with PostgreSQL-backed resolution, execution storage, Vault custody,
policy, and audit recording. The same engine is injected into the
agent-facing `internal/mcpserver` handler so MCP tool calls retain the gateway
execution controls.

The MCP tool catalog reads the current immutable published application snapshot
and applies the live capability `enabled` flag as a kill switch. It then
filters capabilities by the caller's available scopes and exposes only the
tool name, description, input schema, and safety annotations. Workspace-wide
tool names include the application slug; app-scoped names do not.

## Request lifecycle

### 1. Authenticate and establish correlation

The server's request-ID middleware accepts or generates a request ID and places
it in the request context and response header. The tenant authentication
middleware resolves the bearer API key and attaches the workspace and developer
identity. The gateway rejects requests without tenant context. The request ID
is used in execution records, audit events, JSON error envelopes, response
headers, and outbound REST/MCP correlation headers.

### 2. Resolve a target

The resolver accepts either a capability ID or an application slug plus
capability name. Every lookup is workspace-scoped.

For **live mode**, resolution joins the current published application version
and reads the immutable `application_versions.snapshot`. It checks that:

- the application is published and has a published version;
- the capability is enabled and appears in that version's snapshot;
- an upstream connection exists and has a base URL; and
- the currently linked credential is not revoked.

The live connection's current credential reference is synchronized into the
resolved snapshot target so credential rotation/reassignment can take effect
without changing the immutable published capability snapshot.

For **test mode**, the resolver reads the mutable capability and connection
rows. This permits testing draft or disabled capabilities without publishing.
The application/capability identity is checked again by policy before dispatch.

### 3. Validate input and evaluate policy

The engine treats omitted arguments as an empty JSON object and validates them
against the capability's `input_schema`. Validation failures contain structured
field issues and occur before upstream work.

Policy then checks the actor and target:

- Live execution requires a published application and enabled capability.
- Test execution requires the resolved role to be `owner` or `maintainer`.
- Each `required_permissions` entry must match a granted scope, `*`, or a
  prefix wildcard such as `records:*`.
- A capability with `confirmation_required` creates a pending execution and
  returns a one-time confirmation token instead of dispatching immediately.

When the configured PostgreSQL policy authorizer resolves a developer, it
checks workspace membership, API-key revocation, and the key's current scopes.
The gateway handler supplies the middleware's workspace role for mode checks.
Authenticated API-key scopes are propagated to discovery and execution, and
the policy authorizer reloads them for execution-time enforcement. See
[Security and policy](security-and-operations.md#authorization-and-permissions).

### 4. Apply rate limits and persist the attempt

The gateway applies workspace and optional per-capability token-bucket limits
before network I/O. A rate-limited call is stored as denied when execution
storage is available, and the HTTP response includes `Retry-After`.

For dispatchable calls, the engine creates the execution record before calling
an adapter. This gives outbound requests a durable `exec_...` correlation ID.
The timeout is clamped to the supported minimum and maximum; a missing or
non-positive configured value uses the default capability timeout.

### 5. Resolve credentials and inject authentication

After creating the execution record and before routing, the gateway resolves
the credential reference through Vault. The Vault lookup verifies workspace,
application, connection, credential binding, application state, and revocation
state. Decrypted credentials are cached in memory by workspace and credential
ID for up to 30 seconds; rotation, revocation, and connection changes evict
relevant entries.

`AuthInjector` supports:

| Connection auth type | Behavior |
| --- | --- |
| `none` | No credential lookup/injection is needed. |
| `api_key` | Injects a configured header or query parameter (default header: `X-API-Key`). |
| `bearer` | Adds `Authorization: Bearer ...`. |
| `basic` | Adds HTTP Basic authentication. |
| `oauth2` | Uses a configured access token or exchanges client credentials for a token; exchanged tokens are cached in memory. |

Secret values, including exchanged OAuth access tokens, are supplied to
redaction code for errors, normalized outputs, execution error messages, and
audit metadata.

### 6. Route to REST or MCP

The router chooses an adapter based on the resolved connection/capability
protocol. An unregistered protocol returns `ErrUnsupportedProtocol`; the
handler maps this to `502 Bad Gateway`.

#### REST

The REST adapter combines the connection base URL with the mapped path,
substitutes `{placeholder}` path arguments, maps declared query and header
parameters, and sends unconsumed arguments as the request body where the
mapping's method/content type permits. It adds `X-Request-Id` and
`X-Zel-Execution-Id`, applies upstream authentication, validates the final URL,
and issues the request.

The adapter rejects forbidden hop-by-hop/host headers and newline-bearing
header values. It reads at most 5 MiB of upstream response data, removes
selected sensitive response headers such as `Set-Cookie` and
`Authorization`, normalizes JSON/text/binary-like responses, and redacts
secrets in upstream error bodies.

#### MCP

The MCP executor supports:

- **Streamable HTTP:** sends `initialize`, `notifications/initialized`, and
  `tools/call` JSON-RPC messages, carries the MCP session ID, and attempts a
  bounded-time `DELETE` session cleanup.
- **Legacy SSE:** establishes the SSE channel and correlates the subsequent
  JSON-RPC response with its request.

Both modes use network validation, authentication injection, request and
execution correlation headers, redaction, and a 5 MiB response limit.
`ReadOnlyHint` is retained from MCP discovery metadata and exposed to the
adapter's idempotency classification helper; it is not itself a retry policy.

### 7. Complete the execution and audit record

The engine records a final status and latency after routing. Statuses are
`succeeded`, `failed`, `denied`, `timed_out`, and `pending_confirmation`.
Upstream HTTP status is stored when available. Error codes/messages are stored
for failed attempts, and secret-aware redaction is applied before persistence
and before returning adapter errors to clients.

When configured, the PostgreSQL audit recorder writes structured
`execution.allowed`, `execution.denied`,
`execution.confirmation_required`, `execution.test_run`,
`execution.succeeded`, and `execution.failed` events. Events carry workspace,
application, capability, execution, request, actor, decision, outcome, latency,
and optional upstream status and scrubbed metadata.

Audit writes are separate from execution writes and are currently best effort:
the engine does not propagate recorder errors. The gateway does not expose a
public audit-query endpoint in this phase.

## Data and migrations

The migration runner applies embedded `migrations/*.up.sql` files in
lexicographic order, once per database, recording each applied filename in
`schema_migrations`. The gateway schema includes execution records and
confirmation fields; the policy/HITL migration adds execution arguments and
expiry, API-key scope/revocation columns, and `audit_events`.

Pending confirmation records retain their input arguments to support the later
dispatch. Treat arguments to confirmation-required capabilities as persisted
data: do not use them to carry secrets.
