# Protocol Integrations & Discovery Engines

Zel abstracts protocol differences behind `internal/capability` so downstream registries and runtime executors treat REST endpoints and MCP tools uniformly.

---

## 1. Canonical Capability Model (`internal/capability`)

Every discovered operation is normalized into `capability.CanonicalCapability`:

* **Identity:** `id` (`cap_...`), `workspace_id`, `application_id`, `version_id`, `name` (sanitized snake_case identifier, max 64 chars, deduplicated with `_2`, `_3` suffixes if collisions occur).
* **Semantics:** `description` (extracted from OpenAPI `summary`/`description` or MCP tool `description`) and `source_protocol` (`rest` or `mcp`).
* **Schemas:**
  * `input_schema`: A unified JSON Schema (`type: "object"`) merging all inputs an agent must supply.
  * `output_schema`: Normalized response schema (for OpenAPI 2xx JSON responses).
* **Execution Mapping (`execution_mapping`):** Stores the protocol-specific instructions needed to invoke the upstream service without exposing internal secrets.
* **Governance Metadata:** `required_permissions`, `risk_level` (`low` | `medium` | `high`), `confirmation_required`, `enabled`, and `status` (`draft` | `approved` | `disabled`).

---

## 2. OpenAPI 3.0 / 3.1 Ingestion Engine (`internal/importer/openapi`)

### Supported Input Modes
* **Inline Payload:** Raw YAML or JSON passed directly in the body of `POST /v1/applications/{id}/import/openapi` (or `zel import openapi --file ./spec.yaml`).
* **Remote URL Fetch:** JSON payload `{"spec_url": "https://..."}` (or `zel import openapi --url https://...`), fetched via `netguard.NewSafeHTTPClient` with a 5 MiB size limit.

### Normalization Pipeline
1. **Validation & `$ref` Resolution:** Parses OpenAPI 3.0.x and 3.1.x documents and recursively resolves local JSON Pointer references (`#/components/schemas/...`, `#/components/parameters/...`, `#/components/requestBodies/...`) with cycle detection.
2. **Parameter & Body Merging:** Combines path-level and operation-level `path`, `query`, and `header` parameters alongside `application/json` request body properties into a single top-level `input_schema` object so an AI agent supplies one flat JSON argument dictionary.
3. **Security Scheme Extraction:** Inspects `components.securitySchemes` (`apiKey`, `http` bearer/basic, `oauth2`) and attaches operation-level security requirement names to `required_permissions` and `execution_mapping`.
4. **Risk Classification:**
   * `GET`, `HEAD`, `OPTIONS` → `risk_level = "low"`, `confirmation_required = false`
   * `POST`, `PUT`, `PATCH` → `risk_level = "medium"`, `confirmation_required = false`
   * `DELETE` → `risk_level = "high"`, `confirmation_required = true`

---

## 3. Dual-Transport MCP Discovery Client (`internal/importer/mcp`)

`internal/importer/mcp` connects to live upstream MCP servers, authenticates using the application's decrypted `vault://` credential in memory, discovers available tools, and normalizes them into disabled capability drafts.

### Supported Transports

| Transport | MCP Spec | Wire Mechanism |
| :--- | :--- | :--- |
| **`streamable_http`** (Recommended) | `2025-03-26` | Single endpoint (`POST /mcp`) sending JSON-RPC 2.0 requests with `Accept: application/json, text/event-stream` and `MCP-Protocol-Version: 2025-03-26`. Tracks `Mcp-Session-Id` across requests, handles both direct `application/json` and streaming `text/event-stream` responses, and sends a best-effort `DELETE` session teardown upon completion. |
| **`sse`** (Legacy HTTP+SSE) | `2024-11-05` | Opens a persistent `GET /sse` `text/event-stream` connection, captures the initial `event: endpoint` frame (validated against `netguard` and same-host rules), and correlates asynchronous `POST` JSON-RPC calls with `event: message` frames on the SSE stream. |

### Handshake & Tool Extraction Sequence

```text
  Zel Control Plane                                   Upstream MCP Server
         │                                                     │
         ├── 1. POST initialize (protocolVersion, clientInfo) ─►│
         │◄──── 200 OK (serverInfo + optional Mcp-Session-Id) ──┤
         │                                                     │
         ├── 2. POST notifications/initialized ────────────────►│
         │◄──── 202 Accepted ──────────────────────────────────┤
         │                                                     │
         ├── 3. POST tools/list (loop while nextCursor != "") ─►│
         │◄──── 200 OK / SSE message (tools[], nextCursor) ────┤
         │                                                     │
         └── 4. Normalize tools ─► Persist disabled `draft` capabilities
```

### MCP tool risk heuristics

- If `annotations.destructiveHint == true`, classify as high risk and require confirmation.
- Else if `annotations.readOnlyHint == true`, classify as low risk without confirmation.
- Otherwise, destructive prefixes (`delete_`, `remove_`, `destroy_`, `drop_`, `purge_`, `revoke_`, `cancel_`, `wipe_`, `terminate_`, `erase_`) imply high risk and confirmation.
- Read-oriented prefixes (`get_`, `list_`, `search_`, `find_`, `read_`, `fetch_`, `lookup_`, `describe_`, `inspect_`, `count_`, `check_`, `query_`, `view_`, `show_`) imply low risk without confirmation.
- All other tools are medium risk without confirmation.

## 4. Connection health diagnostics

`POST /v1/applications/{id}/connection/check` performs a live check and stores diagnostic status:

- **MCP:** Repeats the initialize, `notifications/initialized`, and `tools/list` handshake with in-memory credentials. Returns server info, protocol version, discovered tool count, latency, and a secret-redacted failure hint.
- **REST:** Sends an authenticated `HEAD` request, falling back to `GET` on `405 Method Not Allowed`, through `netguard.NewSafeHTTPClient`. It validates the upstream response and persists health diagnostics.

---
