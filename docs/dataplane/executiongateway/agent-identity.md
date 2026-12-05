# Agent identities and delegated authorization

Week 10 adds first-class AI agent clients. An agent has an `agt_` identifier,
an application allowlist, and a set of ceiling scopes. One or more revocable
`zel_agt_` credentials authenticate the agent. Credentials are stored as
SHA-256 hashes and the raw token is returned only when it is minted.

## Create and manage agents

Agent administration endpoints require a developer API key belonging to a
workspace owner or admin:

| Method and route | Purpose |
| --- | --- |
| `POST /v1/agents` | Create an agent; optionally mint its first credential. |
| `GET /v1/agents` | List workspace agents. |
| `GET /v1/agents/{id}` | Inspect an agent, its credential summaries, and active delegation grants. |
| `PATCH /v1/agents/{id}` | Update name, description, status, app allowlist, or ceiling scopes. |
| `POST /v1/agents/{id}/credentials` | Mint another credential. |
| `DELETE /v1/agents/{id}/credentials/{cred_id}` | Revoke one credential. |
| `POST /v1/agents/{id}/revoke` | Revoke the agent, credentials, and its delegation grants. |
| `GET /v1/agents/{id}/delegations` | List active principal grants. |
| `POST /v1/agents/{id}/delegations` | Grant this agent a principal-specific scope ceiling. |
| `DELETE /v1/agents/{id}/delegations/{principal_id}` | Revoke a principal grant. |

Example create request:

```json
{
  "name": "Travel Assistant",
  "allowed_application_ids": ["app_hotels"],
  "scopes": ["hotels:*"],
  "initial_credential": true,
  "credential_label": "production",
  "expires_in_hours": 720
}
```

An empty `allowed_application_ids` list allows any published application in
the authenticated workspace. An explicit list limits both discovery and
execution to those application IDs. Agent management endpoints return only
credential metadata except when creating a credential; safeguard that one-time
response like a password.

## Database-backed delegation grants

Delegation is opt-in and stored in PostgreSQL for an `(agent, principal)` pair.
Only active workspace members can be principals, and a grant can only be
created by a workspace owner or admin. Revoking the agent also revokes all its
credentials and grants. Revoking an agent credential or grant invalidates the
agent's active in-memory MCP sessions.

For autonomous calls, effective scopes are the normalized agent scopes. For a
delegated call, Zel resolves the principal's active grant from the database and
computes:

```text
effective scopes = intersection(agent ceiling, persisted principal grant)
```

The `X-Zel-Principal-Id` header selects a principal with an existing grant; it
does not create authorization. `X-Zel-Delegated-Scopes`, if supplied, is only
an additional request-level narrowing of that persisted grant. It cannot
expand the grant, even when it contains `*`. Supplying delegated scopes without
a principal is rejected. Missing or revoked grants fail closed.

Scope matching accepts exact permissions (`hotels:read`), namespace wildcards
(`hotels:*`), and global `*`. Intersections retain the narrower compatible
scope. An empty delegated grant therefore authorizes no capability requiring a
scope.

Agent calls are denied when the target application is outside the allowlist.
Agents cannot invoke the pre-publication test endpoint. Execution-history
list/inspect and confirmation are restricted to executions created by that
agent; confirmation also rechecks the current application, allowlist, and
delegated grant before consuming its one-time token.

## CLI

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

Use the minted `zel_agt_...` credential as the Bearer token on
`POST /v1/execute`, execution history/confirmation routes, and the MCP
endpoints. Developer API keys continue to work on those endpoints. Agent
management itself remains developer-only.
