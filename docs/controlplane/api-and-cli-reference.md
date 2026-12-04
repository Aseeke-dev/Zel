# Control Plane API & `zel` CLI Reference

All authenticated HTTP endpoints require `Authorization: Bearer zel_live_<api_key>` and return standard JSON error envelopes on failure:

```json
{
  "error": {
    "code": "invalid_input",
    "message": "cannot publish application without at least one enabled capability",
    "request_id": "req_8cb413402b497ee9effc698e"
  }
}
```

## HTTP REST endpoints

### Onboarding and workspace identity

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| GET | `/healthz` | Public | Liveness probe (`{"status":"ok"}`). |
| POST | `/v1/onboarding` | Public | Creates a workspace and owner developer; returns a one-time plaintext API key. |
| GET | `/v1/auth/whoami` | Tenant | Returns authenticated developer, workspace, and API-key metadata. |

### Applications and publication

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| POST | `/v1/applications` | Owner/Maintainer | Registers an application in `draft` status. |
| GET | `/v1/applications` | Any member | Lists workspace applications. |
| GET | `/v1/applications/{id}` | Any member | Retrieves application metadata and status. |
| POST | `/v1/applications/{id}/publish` | Owner/Maintainer | Requires a connection and at least one enabled capability; creates an immutable version snapshot. |
| POST | `/v1/applications/{id}/unpublish` | Owner/Maintainer | Returns a published application to configured status while preserving history. |
| GET | `/v1/applications/{id}/versions` | Any member | Lists immutable release snapshots, newest first. |

### Credential vault and connections

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| POST | `/v1/applications/{id}/credentials` | Owner/Maintainer | Encrypts a secret and returns its `vault://` reference and masked `key_hint`. |
| GET | `/v1/applications/{id}/credentials` | Any member | Lists credential summaries with masked hints only. |
| POST | `/v1/applications/{id}/credentials/{cred_id}/rotate` | Owner/Maintainer | Replaces encrypted secret material under the same vault reference. |
| POST | `/v1/applications/{id}/credentials/{cred_id}/revoke` | Owner/Maintainer | Revokes a credential. |
| PUT | `/v1/applications/{id}/connection` | Owner/Maintainer | Configures upstream protocol, validated `base_url`, auth type, and credential. |
| GET | `/v1/applications/{id}/connection` | Any member | Returns connection config and linked credential summary. |
| POST | `/v1/applications/{id}/connection/check` | Any member | Performs a live REST or MCP health check and updates health status. |

### Discovery and capability governance

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| POST | `/v1/applications/{id}/import/openapi` | Owner/Maintainer | Imports an OpenAPI 3.x body or `spec_url` into disabled drafts. |
| POST | `/v1/applications/{id}/import/mcp` | Owner/Maintainer | Runs MCP discovery over `streamable_http` or `sse` and persists disabled drafts. |
| GET | `/v1/applications/{id}/capabilities` | Any member | Lists application capabilities, including drafts and disabled items. |
| GET | `/v1/capabilities/{cap_id}` | Any member | Returns canonical metadata, execution mapping, and schemas. |
| PATCH | `/v1/capabilities/{cap_id}` | Owner/Maintainer | Updates name, description, schema, permissions, risk, confirmation, timeout, rate limit, or enablement. `timeout_ms` must be 100–60000; `rate_limit_rpm` must be positive. Set `clear_rate_limit: true` to remove the optional rate limit. |

### Tenant-scoped Discovery Registry

| Method | Path | Query parameters | Description |
| --- | --- | --- | --- |
| GET | `/v1/registry/applications` | `q`, `protocol`, `environment`, `status`, `limit`, `offset` | Returns secret-free workspace application metadata. `status` defaults to published. |
| GET | `/v1/registry/capabilities` | `q`, `application_id`, `protocol`, `risk_level`, `enabled`, `confirmation_required`, `include_unpublished`, `limit`, `offset` | Returns secret-free normalized capability definitions. `enabled` defaults to true. |
| GET | `/v1/registry/capabilities/{cap_id}` | — | Returns one normalized capability from the workspace registry. |

## `zel` CLI command reference

The `zel` CLI stores its active profile (`api_url`, `api_key`, `workspace_id`) in `~/.zel/config.json` (or `$ZEL_CONFIG_PATH`). Append `--json` to any command for machine-readable output.

```bash
# 1. Workspace Onboarding & Auth
zel init --email dev@company.com --name "Jane Doe" --workspace acme-prod
zel auth whoami

# 2. Application Management
zel app create --name "Billing API" --env production --description "Core invoicing service"
zel app list
zel app get <app_id>

# 3. Credential Vault
zel secret set --app <app_id> --type api_key --key "sk_live_..." --header "X-API-Key"
zel secret set --app <app_id> --type bearer --token "tok_live_..."
zel secret list --app <app_id>
zel secret rotate --app <app_id> --id <cred_id> --token "tok_live_new_..."
zel secret revoke --app <app_id> --id <cred_id>

# 4. Upstream Connection & Health Check
zel connection set --app <app_id> --base-url "https://api.example.com/v1" --auth api_key --credential <cred_id>
zel connection get --app <app_id>
zel connection check --app <app_id>

# 5. OpenAPI 3.x & MCP Discovery
zel import openapi --app <app_id> --file ./openapi.yaml
zel import openapi --app <app_id> --url "https://api.example.com/openapi.json"
zel import mcp --app <app_id> --url "https://mcp.example.com/mcp" --transport streamable-http --auth bearer --credential <cred_id>
zel import mcp --app <app_id> --url "https://legacy-mcp.example.com/sse" --transport sse

# 6. Capability Review & Governance
zel cap list --app <app_id>
zel cap inspect <cap_id>
zel cap update <cap_id> --enable --risk low --permissions "billing:read"
zel cap update <cap_id> --enable --risk high --confirm=true
zel cap update <cap_id> --disable

# 7. Immutable Version Publication & Tenant Registry Discovery
zel app publish <app_id>
zel app versions <app_id>
zel app unpublish <app_id>
zel registry apps
zel registry list
zel registry list --protocol mcp --risk low --q "customer"
```
