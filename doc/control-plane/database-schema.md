# PostgreSQL Database Schema (`000001`–`000005`)

Zel uses PostgreSQL with `pgx/v5` (`pgxpool`) and sequential SQL migrations managed by `internal/database`.

---

## Identifier Conventions

All primary keys are URL-safe, type-prefixed random hex strings generated via `crypto/rand`:

| Prefix | Table | Example |
| :--- | :--- | :--- |
| `dev_` | `developers` | `dev_65350c600196fb4935b84bb3` |
| `ws_` | `workspaces` | `ws_fead48dd03f5d297c91e60d6` |
| `key_` | `api_keys` | `key_9a1b2c3d4e5f60718293a4b5` |
| `app_` | `applications` | `app_3b85adef17aa5b7b8a7543da` |
| `conn_` | `connections` | `conn_1dc86eb36de804595c6560d6` |
| `cred_` | `credentials` | `cred_23e70397b8ac94c10ffa7821` |
| `cap_` | `capabilities` | `cap_75dc467e6f0f8c51b6954389` |
| `ver_` | `application_versions` | `ver_eea0dddb8e528cbffdb365b0` |
| `aud_` | `audit_events` | `aud_4f8e2d1c9b7a6054321fedcb` |

---

## Entity-Relationship Overview

```text
  workspaces (ws_...)
   ├── workspace_members ──► developers (dev_...)
   ├── api_keys (key_...)
   ├── audit_events (aud_...)
   └── applications (app_...)
        ├── application_members ──► developers (role: owner | maintainer | viewer)
        ├── connections (conn_...) [1:1 per application]
        │    └── credential_id ──► credentials (cred_...)
        ├── credentials (cred_...) [1:N encrypted vault secrets]
        ├── capabilities (cap_...) [1:N canonical tools]
        └── application_versions (ver_...) [1:N immutable JSONB release snapshots]
```

## Foundation tables (migrations 000001–000003)

- **`developers`:** Developer accounts (`id`, unique email, name, creation time).
- **`workspaces`:** Tenant boundary (`id`, name, unique slug, creation time).
- **`workspace_members`:** Workspace/developer membership and role.
- **`api_keys`:** Tenant API-key metadata, including prefix, SHA-256 hash, revocation, and last-use timestamps. Plaintext `zel_live_...` keys are shown once and never stored.
- **`applications`:** Workspace-owned integrations, including name, slug, description, environment, status, published version, and timestamps. `(workspace_id, slug)` is unique.
- **`application_members`:** Per-application developer roles (`owner`, `maintainer`, or `viewer`).

## Interoperability and governance tables (migration 000004)

Migration `000005_connection_health_status_unhealthy` expands the supported connection health statuses.

### `connections`

One upstream endpoint configuration per application.

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT | Primary key (`conn_...`). |
| `workspace_id` | TEXT | Workspace foreign key; cascade on delete. |
| `application_id` | TEXT | Unique per application; application foreign key. |
| `protocol` | TEXT | `rest` or `mcp`. |
| `transport` | TEXT | `http` (REST), `streamable_http`, or `sse` (MCP). |
| `base_url` | TEXT | Validated outbound HTTPS URL. |
| `network_mode` | TEXT | Defaults to `public`. |
| `auth_type` | TEXT | `none`, `api_key`, `bearer`, `basic`, or `oauth2`. |
| `auth_config` | JSONB | Non-secret auth placement metadata. |
| `credential_id` | TEXT | Nullable reference to `credentials`. |
| `health_status` | TEXT | `unknown`, `healthy`, `degraded`, `unreachable`, or `unhealthy`. |
| `last_error` | TEXT | Secret-redacted diagnostic message. |
| `last_checked_at` | TIMESTAMPTZ | Most recent check or MCP import time. |
| `created_at`, `updated_at` | TIMESTAMPTZ | Audit timestamps. |

### `credentials`

Envelope-encrypted upstream secrets in the Credential Vault.

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT | Primary key (`cred_...`). |
| `workspace_id`, `application_id` | TEXT | Owning workspace and application. |
| `vault_ref` | TEXT | Unique opaque `vault://zel/{workspace_id}/{application_id}/{id}` URI. |
| `credential_type` | TEXT | `api_key`, `bearer`, `basic`, or `oauth2`. |
| `encrypted_payload` | BYTEA / TEXT | Base64 AES-256-GCM ciphertext and nonce. |
| `key_hint` | TEXT | Masked display preview, e.g. `sk_l...9911`. |
| `rotated_at`, `revoked_at` | TIMESTAMPTZ | Rotation and revocation timestamps. Revoked credentials cannot be used. |
| `created_at` | TIMESTAMPTZ | Creation timestamp. |

### `capabilities`

Protocol-independent operations discovered from OpenAPI or MCP.

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT | Primary key (`cap_...`). |
| `workspace_id`, `application_id` | TEXT | Owning workspace and application. |
| `version_id` | TEXT | Nullable reference to a published application version. |
| `name` | TEXT | Sanitized snake_case identifier (`^[a-z][a-z0-9_]{0,63}$`). |
| `description` | TEXT | Human- and LLM-readable operation description. |
| `source_protocol` | TEXT | `rest` or `mcp`. |
| `execution_mapping` | JSONB | Protocol-specific dispatch metadata. |
| `input_schema`, `output_schema` | JSONB | Normalized JSON Schemas. |
| `required_permissions` | JSONB | Required scopes/permissions. |
| `risk_level` | TEXT | `low`, `medium`, or `high`. |
| `confirmation_required`, `enabled` | BOOLEAN | Confirmation policy and explicit enablement (defaults false). |
| `timeout_ms` | INTEGER | Execution timeout in milliseconds; defaults to 15000 and is constrained to 100–60000. |
| `rate_limit_rpm` | INTEGER | Optional per-capability request limit per minute; when set, must be positive. |
| `status` | TEXT | `draft`, `approved`, `active`, or `disabled`. |
| `created_at`, `updated_at` | TIMESTAMPTZ | Audit timestamps. |

### `application_versions`

Immutable point-in-time snapshots created by publishing an application.

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT | Primary key (`ver_...`). |
| `workspace_id`, `application_id` | TEXT | Owning workspace and application. |
| `version_number` | INTEGER | Increases per application; unique with `application_id`. |
| `snapshot` | JSONB | Frozen application metadata, non-secret connection config, and approved capabilities. |
| `published_by` | TEXT | Developer ID (`dev_...`). |
| `created_at` | TIMESTAMPTZ | Publication time. |

### `audit_events`

Append-only security and governance audit log.

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT | Primary key (`aud_...`). |
| `workspace_id` | TEXT | Owning workspace. |
| `application_id`, `capability_id` | TEXT | Nullable resource references. |
| `actor_type`, `actor_id` | TEXT | Developer, agent, or system and its identifier. |
| `action` | TEXT | For example, `credential.stored`, `capability.updated`, or `application.published`. |
| `decision` | TEXT | `allow` or `deny`. |
| `outcome` | TEXT | `success` or `failure`. |
| `metadata` | JSONB | Structured, secret-free event context. |
| `created_at` | TIMESTAMPTZ | Event timestamp. |

## Key JSONB contract: `capabilities.execution_mapping`

REST example:

```json
// Source Protocol: "rest"
{
  "method": "GET",
  "path": "/hotels/search",
  "parameters": [
    { "name": "city", "in": "query", "required": true, "schema": { "type": "string" } }
  ],
  "request_body_content_type": "application/json",
  "security_requirements": ["ApiKeyAuth"]
}
```

MCP example:

```json
// Source Protocol: "mcp"
{
  "mcp_tool_name": "list_customers"
}
```

---
