# Zel Control Plane & Discovery Registry (Month 1)

**Zel** is a multi-tenant, governance-first interoperability control plane and capability registry for AI agents. It connects OpenAPI 3.0/3.1 REST APIs and Model Context Protocol (MCP) servers, normalizes their operations into a Canonical Capability Model, and publishes approved, secret-free capability snapshots to a tenant-scoped Discovery Registry.

> **Scope:** Month 1 Control Plane, ingestion engines, governance lifecycle, and tenant Discovery Registry (`cmd/server`, `cmd/zel`, and `internal/*`).

## Documentation files

- [Architecture and Lifecycles](architecture.md)
- [Database Schema](database-schema.md)
- [Security Model](security-model.md)
- [Integrations and Discovery](integrations-and-discovery.md)
- [API and CLI Reference](api-and-cli-reference.md)

## Core mental model

1. **Governance first:** Imported OpenAPI operations and MCP tools start disabled with `status = draft`; importing never exposes them automatically.
2. **Protocol normalization:** REST and MCP operations become protocol-independent `capability.CanonicalCapability` records with standardized schemas, risk tiers, and execution mappings.
3. **Zero secret exposure:** Upstream credentials are encrypted at rest with AES-256-GCM and referenced by opaque `vault://` URIs. Secrets are decrypted only in memory for outbound discovery or health checks and are never returned by APIs.
4. **Immutable releases:** Agents discover capabilities from published `application_versions`. Draft changes do not alter an already published snapshot; a new version must be explicitly published.

## End-to-end lifecycle

```text
Developer / CI
  1. zel init                  -> Creates workspace, developer, and SHA-256 API key
  2. zel app create            -> Registers application (draft)
  3. zel secret set            -> Encrypts upstream secret in Vault (vault://...)
  4. zel connection set        -> Validates HTTPS/SSRF and links the vault reference
  5. zel import openapi | mcp  -> Discovers operations/tools as disabled drafts
  6. zel cap inspect / update  -> Reviews schemas, risk, permissions, and enablement
  7. zel app publish           -> Freezes an immutable published version

AI Agent / Runtime
  GET /v1/registry/capabilities -> Queries approved, secret-free tools for its workspace
```

## Repository map

| Path | Responsibility |
| --- | --- |
| `cmd/server` | HTTP server (:8080), middleware chain, PostgreSQL pool and migration runner, Vault cipher initialization, and route registration. |
| `cmd/zel` | Developer CLI and `~/.zel/config.json` profile management for auth, apps, secrets, connections, imports, capability governance, and registry queries. |
| `internal/database` | `pgxpool` setup and SQL migration runner. |
| `internal/middleware` | Correlation IDs, Bearer API-key authentication, `TenantContext`, and per-tenant token-bucket rate limiting. |
| `internal/capability` | Canonical capability model, risk classification, name slugification, and JSON Schema helpers. |
| `internal/crypto`, `internal/vault` | AES-256-GCM encryption, `vault://` resolution, key masking, credential rotation, and revocation. |
| `internal/netguard` | Outbound HTTPS/SSRF checks, private-address blocking, and IP pinning against DNS rebinding. |
| `internal/importer/openapi` | OpenAPI 3.0/3.1 JSON/YAML parsing, `$ref` resolution, safe spec fetching, and REST normalization. |
| `internal/importer/mcp` | Streamable HTTP and legacy SSE MCP client, credential injection, secret redaction, and MCP normalization. |
| `internal/controlplane` | Workspace/application CRUD, RBAC, connection checks, capability governance, publishing, and audit events. |
| `internal/registry` | Tenant-scoped, read-only discovery with search and filtering. |

## Local development and testing

### Environment variables

| Variable | Required | Description |
| --- | --- | --- |
| `DATABASE_URL` | Yes | PostgreSQL connection string for the Control Plane (for example, `postgres://zel:zel_dev_password@localhost:5434/zel_dev?sslmode=disable`). |
| `ZEL_ENCRYPTION_KEY` | Yes | 64-character hex string (32 bytes) used as the AES-256-GCM master key; generate with `openssl rand -hex 32`. |
| `TEST_DATABASE_URL` | Recommended | Isolated PostgreSQL database for tests to prevent test table truncation from affecting `zel_dev`. |
| `ZEL_CONFIG_PATH` | Optional | Overrides the default CLI profile path (`~/.zel/config.json`). |

### Run the server and test suite

```bash
# Start the Control Plane API server
export ZEL_ENCRYPTION_KEY="$(openssl rand -hex 32)"
export DATABASE_URL="postgres://zel:zel_dev_password@localhost:5434/zel_dev?sslmode=disable"
go run ./cmd/server

# Build and install the CLI
go install ./cmd/zel

# Run unit and integration tests with race detection
export TEST_DATABASE_URL="postgres://zel:zel_dev_password@localhost:5434/zel_test?sslmode=disable"
go test -v -race -count=1 ./...
```
