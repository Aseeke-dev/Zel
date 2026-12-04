# Security Architecture & Trust Boundaries

Zel is designed to mediate access between autonomous AI agents and sensitive enterprise systems. Its security model enforces strict tenant isolation, authenticated secret encryption, SSRF prevention, and human-in-the-loop capability governance.

---

## 1. Multi-Tenant Isolation & RBAC

* **API Key Authentication (`internal/middleware`):** Tenant API keys follow the format `zel_live_<random>`. Only the `key_prefix` (for display) and the hex-encoded **SHA-256 hash** (`key_hash`) are stored in `api_keys`. Incoming requests are authenticated in constant time against `key_hash`.
* **Workspace Boundary:** Every authenticated request resolves a `TenantContext` containing `Workspace.ID`. All Control Plane and Registry queries bind `workspace_id` from `TenantContext`, making cross-tenant ID enumeration or access impossible.
* **Application-Level RBAC (`internal/controlplane`):** Operations inside an application check `application_members.role`:
  * **`owner` & `maintainer`:** Can configure connections, store/rotate/revoke Vault credentials, import OpenAPI/MCP schemas, edit/enable capabilities, and publish/unpublish versions.
  * **`viewer`:** Read-only access to applications, connections, capability drafts, version history, and the Discovery Registry.

---

## 2. Credential Vault (`internal/vault` & `internal/crypto`)

Upstream secrets are never stored in plaintext, never embedded in `connections` or `capabilities`, and never returned over any API endpoint.

* **Master Key:** Loaded from `ZEL_ENCRYPTION_KEY` (must decode to exactly 32 bytes / 256 bits).
* **Authenticated Encryption:** `internal/crypto` encrypts serialized JSON `SecretPayload` structs using **AES-256-GCM** with a fresh 12-byte cryptographic random nonce (`crypto/rand`) per write or rotation.
* **Opaque References:** Storing a secret returns a `CredentialSummary` containing an opaque URI (`vault://zel/{workspace_id}/{application_id}/{credential_id}`) and a masked `key_hint` (e.g., `sk_l...9911`).
* **In-Memory Resolution Only:** `vault.Service.ResolveForExecution` decrypts `encrypted_payload` strictly inside server memory when performing an authenticated upstream MCP handshake or connection health check.
* **Lifecycle Controls:**
  * **Rotation (`POST /v1/applications/{id}/credentials/{cred_id}/rotate`):** Re-encrypts new secret material under a fresh nonce and updates `key_hint` and `rotated_at` while preserving the same `vault://` reference.
  * **Revocation (`POST /v1/applications/{id}/credentials/{cred_id}/revoke`):** Sets `revoked_at`. Any subsequent MCP discovery, connection health check, or application publish referencing a revoked credential fails closed (`ErrCredentialRevoked`).

---

## 3. Outbound SSRF & DNS-Rebinding Guard (`internal/netguard`)

Whenever Zel fetches a remote OpenAPI spec (`spec_url`), validates a connection `base_url`, runs `connection/check`, or connects to an upstream MCP server, `internal/netguard` enforces the following checks:

1. **Scheme Enforcement:** Rejects any URL whose scheme is not `https` (unless `AllowHTTP` is explicitly enabled in unit tests).
2. **Host & Credential Stripping:** Rejects URLs without a valid hostname or containing embedded `user:pass@` userinfo.
3. **Pre-Dial DNS Resolution & CIDR Filtering:** Resolves the hostname via `net.DefaultResolver.LookupIPAddr` and rejects any address falling within:
   * Loopback (`127.0.0.0/8`, `::1/128`)
   * RFC 1918 Private Networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
   * Link-Local & Cloud Metadata (`169.254.0.0/16`, including AWS/GCP/Azure `169.254.169.254`, `fe80::/10`)
   * Carrier-Grade NAT (`100.64.0.0/10`), multicast, and unspecified (`0.0.0.0/8`, `::/128`) ranges.
4. **IP-Pinned Custom Dialer:** `netguard.NewSafeHTTPClient` attaches a custom `DialContext` that connects directly to the already-validated IP address rather than re-resolving DNS during TCP dial, eliminating TOCTOU DNS-rebinding attacks.
5. **Redirect & Legacy SSE Endpoint Validation:** HTTP redirects and Legacy MCP `event: endpoint` callback URLs are re-validated through `netguard.ValidateOutboundURL` and restricted to the same host as the registered server.

---

## 4. Secret Sanitization & Safe Governance Defaults

* **Error Redaction (`mcp.SanitizeError`):** Before any upstream HTTP or MCP error is persisted to `connections.last_error`, recorded in `audit_events`, or returned to a client, all decrypted secret values (`api_key`, `token`, `password`, `client_secret`, `access_token`, `refresh_token`) are replaced with `[REDACTED]`.
* **Default-Deny Discovery:** All imported OpenAPI operations and MCP tools default to `enabled = false` and `status = draft`.
* **Destructive Action Guardrails:** `DELETE` endpoints and MCP tools with `destructiveHint: true` or destructive prefixes (`delete_`, `purge_`, `wipe_`, etc.) are automatically assigned `risk_level = "high"` and `confirmation_required = true`.
