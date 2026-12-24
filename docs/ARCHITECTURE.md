# AgentFence Architecture

This document describes how AgentFence is built and how a tool call moves through it. For setup and the API summary, see the [README](../README.md).

- [1. System context](#1-system-context)
- [2. Components](#2-components)
- [3. Request lifecycle](#3-request-lifecycle)
- [4. Authorization decision pipeline](#4-authorization-decision-pipeline)
- [5. Delegation model](#5-delegation-model)
- [6. Policy model](#6-policy-model)
- [7. Tool registry and definition pinning](#7-tool-registry-and-definition-pinning)
- [8. Audit ledger](#8-audit-ledger)
- [9. Data model](#9-data-model)
- [10. Frontend](#10-frontend)
- [11. Configuration](#11-configuration)
- [12. Threat model](#12-threat-model)
- [13. Known limitations](#13-known-limitations)

---

## 1. System context

```mermaid
flowchart LR
    Admin["Administrator<br/>(browser)"] --> UI["React dashboard"]
    UI -->|"REST + Bearer admin token"| API
    Agent["AI agent / MCP client"] -->|"POST /mcp/v1/call or JSON-RPC<br/>Bearer identity + X-Delegation-Token"| GW
    subgraph AgentFence ["AgentFence gateway (Starlette, one process)"]
        API["REST management API"]
        GW["MCP gateway<br/>(interceptor pipeline)"]
        PDP["Policy decision point"]
        DEL["Delegation engine"]
        AUD["Audit ledger"]
        API --> DB
        GW --> DEL --> DB
        GW --> PDP --> DB
        GW --> AUD --> DB
        GW --> UP["Upstream tools<br/>(mock MCP server, in-process)"]
    end
    DB[("SQLite via SQLAlchemy")]
```

AgentFence sits between agents and the tools they call. An agent never reaches a tool directly. The gateway authenticates the caller, checks the delegation that grants the call, evaluates policy, and only then runs the tool. Every decision, allow or deny, is recorded in a hash-chained ledger.

## 2. Components

| Path | Responsibility |
|---|---|
| `backend/app/main.py` | Builds the Starlette application: route table, CORS, startup seeding, OpenAPI document, and the static dashboard when `frontend/dist` exists. |
| `backend/app/api/routes.py` | REST handlers. Management endpoints call `require_tenant_admin`. Login is throttled. |
| `backend/app/mcp/server.py` | MCP JSON-RPC 2024-11-05 handler: `initialize`, `tools/list`, `tools/call`. Calls the gateway for every call. |
| `backend/app/gateway/interceptor.py` | The enforcement pipeline. Owns the tool-to-action map and the enumerating-tool set. See [section 4](#4-authorization-decision-pipeline). |
| `backend/app/core/security.py` | `SecurityEngine`: PBKDF2 secret hashing, identity and delegation token issuance and verification (HS256 JWT), audit-record HMAC. |
| `backend/app/core/ratelimit.py` | `LoginThrottle`: failed-sign-in counter per client and account. |
| `backend/app/core/config.py` | Settings from environment variables. Refuses to start with the public development keys outside debug mode. |
| `backend/app/delegation/engine.py` | Creates delegation grants with attenuation checks. Verifies delegation tokens. Consumes single-use grants atomically. |
| `backend/app/policies/engine.py` | Policy decision point: tenant isolation, confused-deputy check, ordered RBAC/ABAC policies, deny-by-default. |
| `backend/app/mcp/upstream_mock.py` | Five in-process demonstration tools. Stands in for real upstream MCP servers. |
| `backend/app/audit/service.py` | Appends hash-linked events, verifies the chain, computes metrics. |
| `backend/app/simulations/engine.py` | Ten attack scenarios run against the live engine. Results are stored with expected and actual outcomes. |
| `backend/app/models/entities.py` | SQLAlchemy tables. |
| `backend/app/database/` | Engine and session setup, and the seed data for two demonstration tenants. |
| `frontend/src/` | React and TypeScript dashboard: sign-in, overview, audit, delegations, policies, registry, attack lab, tenants. |
| `scripts/` | `run_simulations.py` runs the attack lab from the command line. `capture_readme_screenshots.py` regenerates the README screenshots. |
| `.github/workflows/ci.yml` | Backend tests and frontend build on every push. |

Dependency direction is one way: `api` and `mcp` call `gateway`; the gateway calls `delegation`, `policies`, `audit`, and `mcp/upstream_mock`; all of them use `core` and `models`. Nothing below `gateway` imports from `api`.

## 3. Request lifecycle

The MCP call path. The REST management path is simpler: `require_tenant_admin` checks the bearer token, then the handler scopes its query to the administrator's tenant.

```mermaid
sequenceDiagram
    participant A as Agent
    participant R as /mcp/v1/call (routes.py)
    participant I as Gateway interceptor
    participant D as Delegation engine
    participant P as Policy engine
    participant U as Upstream tool
    participant L as Audit ledger

    A->>R: POST tool_name + arguments<br/>Authorization: Bearer identity<br/>X-Delegation-Token: credential
    R->>I: process_tool_invocation()
    I->>I: 1. verify identity token (signature, issuer, audience, expiry)
    I->>I: 1b. tool registry gate (registered, enabled, approved fingerprint)
    I->>D: 2. verify delegation (binding, grant state, scope, parent chain)
    D-->>I: valid / denied with reason code
    I->>I: 2b. resource restriction check
    I->>P: 3. policy evaluation
    P-->>I: ALLOW / DENY
    alt any step denies
        I->>L: append DENY event
        I-->>A: 403 + reason code
    else all steps allow
        I->>D: consume single-use grant (atomic)
        I->>U: execute with allowed resources
        U-->>I: result
        I->>L: append ALLOW event with outcome
        I-->>A: 200 + result
    end
```

## 4. Authorization decision pipeline

The pipeline in `GatewayInterceptor.process_tool_invocation` runs in this order. The first failing step ends the request, and every outcome writes one audit event.

| Step | Check | Failure reason code |
|---|---|---|
| 0 | Requested action comes from `TOOL_ACTIONS`. The caller's arguments are not used. Unknown tools map to `execute`. | n/a |
| 1 | Identity token is present, correctly signed (HS256), with the expected issuer and audience, and not expired. | `AUTHN_MISSING_IDENTITY`, `AUTHN_INVALID_IDENTITY_TOKEN` |
| 1b | Tool is registered, enabled, and its current definition matches the approved fingerprint. | `TOOL_NOT_REGISTERED`, `TOOL_DISABLED`, `TOOL_DEFINITION_UNAPPROVED` |
| 2 | If a delegation token is presented: signature and audience; tenant matches the identity's tenant; receiving agent matches the identity's agent; grant exists and is not revoked; single-use grant not already consumed; depth within limit; tool, action, and resource within the grant; every ancestor exists and is not revoked. | `DELEGATION_*`, `AGENT_IDENTITY_MISMATCH`, `DELEGATION_TENANT_MISMATCH`, `REPLAY_ATTACK_DETECTED`, `UNAUTHORIZED_TOOL_EXECUTION`, `UNAUTHORIZED_ACTION`, `RESOURCE_ACCESS_RESTRICTED`, `EXCESSIVE_DELEGATION_DEPTH`, `BROKEN_DELEGATION_CHAIN` |
| 2b | If the grant restricts resources: enumerating tools (`search_knowledge_base`) receive the permitted list and filter their results; other tools must name a resource. | `RESOURCE_ACCESS_RESTRICTED` |
| 3 | Policy decision point: cross-tenant resource check, confused-deputy check on `admin_override`, ordered tenant policies with DENY precedence, default deny. | `AUTHZ_CROSS_TENANT_VIOLATION`, `AUTHZ_CONFUSED_DEPUTY_DETECTED`, `AUTHZ_EXPLICIT_DENY_POLICY`, `AUTHZ_NO_MATCHING_ALLOW_POLICY` |
| 3b | Agent principals must present a delegation, even when a policy allows them directly. | `AUTHZ_DELEGATION_REQUIRED` |
| 3c | Single-use grant is consumed in one conditional `UPDATE`. A concurrent second use updates zero rows and is refused. | `REPLAY_ATTACK_DETECTED` |
| 4 | Upstream tool executes with the tenant and any allowed-resource list. | (result `isError` is logged as outcome `error`) |

Design notes:

- The order matters. Consumption (3c) happens after every check, so a rejected request never burns a single-use credential.
- Authorization never trusts caller-supplied action labels. The action comes from `TOOL_ACTIONS`, so a caller cannot claim an action its delegation permits.
- Resource restrictions are applied to the data returned, not only to a named argument. This closes the enumeration leak that existed before the P0 round.

## 5. Delegation model

A delegation is a signed credential (HS256 JWT) plus a matching row in `delegation_grants`. The row is authoritative: revoking it takes effect immediately, even for a token that has not expired.

**Token claims.** `iss`, `sub` (receiving agent), `aud`, `iat`, `nbf`, `exp`, `jti`, `del_id`, `pdel_id` (parent), `orig_uid` (originating user), `del_aid` (delegating agent), `rcv_aid` (receiving agent), `tid` (tenant), `tools`, `actions`, `resources`, `max_depth`, `cur_depth`, `single_use`, `claims`.

**Attenuation.** A child delegation is created only if it is no broader than its parent:

1. Same tenant as the parent.
2. Tools are a subset of the parent's tools. A `*` in the parent allows any tool.
3. Actions are a subset of the parent's actions.
4. Resources are a subset of the parent's resources, unless the parent is unrestricted.
5. Expiry is clamped to the parent's expiry.
6. Depth does not exceed the parent's maximum (`AGENTFENCE_MAX_DEPTH`, default 3).

**Verification.** Every presentation re-checks the signature and the grant row, then walks the parent chain to the root. A revoked ancestor invalidates every descendant.

**Single use.** A single-use grant can be consumed once. The consumption is a conditional `UPDATE` in the database, so it holds across processes and restarts.

**Known semantic choice.** An empty resource list means "no resource restriction", not "no resources". Tighten this for production (see [section 13](#13-known-limitations)).

## 6. Policy model

A policy row says: for principals matching `principal_type`/`principal_id`/`role`, calls matching `tool_pattern`, `action_pattern`, and `resource_pattern` get `effect` (ALLOW or DENY). Conditions in `conditions_json`:

- `requires_delegation`: the policy applies only when a delegation is presented.
- `tenant_mismatch`: the policy applies only when the target resource belongs to another tenant.

Evaluation for one request:

1. Missing principal or tenant → deny.
2. Target resource exists in another tenant → deny (`AUTHZ_CROSS_TENANT_VIOLATION`).
3. `admin_override` by a non-admin → deny (`AUTHZ_CONFUSED_DEPUTY_DETECTED`).
4. Active policies for the tenant, ordered by `priority` (lower first). Patterns use `fnmatchcase` (case-sensitive on every platform). A restricted `resource_pattern` requires the request to name a matching resource.
5. Any matching DENY wins, regardless of priority.
6. Otherwise, any matching ALLOW permits.
7. Otherwise, deny by default.

Policies are tenant-scoped. An administrator can toggle only policies in their own tenant.

## 7. Tool registry and definition pinning

`mcp_tools` stores each tool's name, description, parameter schema, required scopes, risk level, upstream endpoint, enabled flag, and an `approved_fingerprint`.

The fingerprint is a SHA-256 over the name, description, parameter schema, risk level, and endpoint, serialized canonically. An agent's decision to call a tool depends on that definition, so a silent change is a trust change. When the current fingerprint differs from the approved one:

- the tool is omitted from `tools/list`,
- the gateway refuses calls with `TOOL_DEFINITION_UNAPPROVED`,
- an administrator can re-approve it with `POST /api/v1/tools/{name}/approve`.

## 8. Audit ledger

Every decision appends one row to `audit_events`. Each row stores the previous row's hash and its own HMAC:

```
record_hash = HMAC-SHA256(AGENTFENCE_AUDIT_KEY,
                          canonical_json({prev, request_id, correlation_id, timestamp, tenant_id,
                                          user_id, agent_id, parent_delegation_id, delegation_id,
                                          tool_name, requested_action, resource_id, decision,
                                          denial_reason, attack_classification, execution_outcome}))
```

`verify_audit_chain_integrity` walks the table in sequence order and recomputes every hash. Editing any field, reordering rows, or inserting a row breaks the chain at that point. The key is outside the database, so someone who can write to the table cannot recompute a valid chain.

Limits: deleting the newest rows leaves a shorter valid chain. Detecting that requires publishing the chain head (returned by `GET /api/v1/audit/verify`) somewhere the database writer cannot reach.

The ledger is written inside the same process that makes the decision. Under concurrent writers, `AuditService` serializes appends with a process-local lock. Multi-process deployments need a database-level sequence.

## 9. Data model

| Table | Purpose | Key columns |
|---|---|---|
| `tenants` | Isolation boundary | `id`, `slug`, `status` |
| `users` | Human principals | `username`, `password_hash`, `role`, `is_admin`, `tenant_id` |
| `agents` | Non-human principals | `role`, `agent_type`, `is_active`, `secret_hash`, `tenant_id` |
| `mcp_tools` | Tool registry | `name`, `risk_level`, `is_enabled`, `approved_fingerprint` |
| `protected_resources` | Documents and datasets | `sensitivity_level`, `owner_id`, `content`, `tenant_id` |
| `policies` | RBAC/ABAC rules | `effect`, `principal_*`, `*_pattern`, `conditions_json`, `priority`, `is_active` |
| `delegation_grants` | Authoritative delegation state | `delegation_id`, `parent_delegation_id`, `permitted_*_json`, `is_single_use`, `is_consumed`, `is_revoked`, `current_depth`, `max_depth` |
| `audit_events` | Hash-chained decision ledger | `seq`, `previous_record_hash`, `record_hash`, `decision`, `attack_classification` |
| `attack_simulation_results` | Stored outcomes of the attack lab | `simulation_key`, `expected_result`, `actual_result`, `passed` |

## 10. Frontend

A single-page React and TypeScript app built with Vite.

- `App.tsx` gates the whole UI behind sign-in and renders the active tab.
- `services/api.ts` is the only module that calls the API. It attaches the bearer token to every request. The token is held in `sessionStorage`, so it is cleared when the tab closes.
- Pages: Overview (metrics and recent events), Live Audit Events (with chain verification), Delegation Explorer, Policy Management (with toggle and simulator), Agents and Tools (registry), Attack Simulation Lab, Tenant Management.

In development, Vite proxies `/api` and `/mcp` to the backend. In production, the backend serves the built `frontend/dist` from the same origin, so no CORS configuration is needed.

## 11. Configuration

All settings come from environment variables, read in `backend/app/core/config.py`.

| Variable | Default | Purpose |
|---|---|---|
| `AGENTFENCE_DEBUG` | `False` | Enables debug mode and permits the public development keys. Required for local development. |
| `AGENTFENCE_SECRET_KEY` | public dev key | HMAC key for identity and delegation JWTs. At least 32 characters outside debug mode. |
| `AGENTFENCE_AUDIT_KEY` | public dev key | HMAC key for the audit chain. At least 32 characters outside debug mode. |
| `AGENTFENCE_ALGORITHM` | `HS256` | JWT algorithm. |
| `AGENTFENCE_ISSUER` | `https://auth.agentfence.internal` | Expected `iss` claim. |
| `AGENTFENCE_AUDIENCE` | `agentfence-gateway-v1` | Default `aud` claim. |
| `AGENTFENCE_TOKEN_EXPIRY` | `60` | Identity token lifetime in minutes. |
| `AGENTFENCE_MAX_DEPTH` | `3` | Maximum delegation depth for root grants. |
| `AGENTFENCE_LOGIN_MAX_FAILURES` | `5` | Failed sign-ins allowed per client and account. |
| `AGENTFENCE_LOGIN_WINDOW_SECONDS` | `900` | Window for the failure count. |
| `AGENTFENCE_CORS_ORIGINS` | Vite dev origins | Comma-separated allowlist. |
| `AGENTFENCE_HOST`, `AGENTFENCE_PORT` | `127.0.0.1`, `8080` | Bind address for `python -m app.main`. |
| `DATABASE_URL` | SQLite file at `backend/data/agentfence.db` | SQLAlchemy URL. |

## 12. Threat model

Scope: a single gateway process protecting tool calls made by AI agents acting for users in multiple tenants. The mapping below uses the OWASP Top 10 for Agentic Applications (2026) risk names where they apply.

| Threat | Where it is addressed | Residual risk |
|---|---|---|
| **ASI02 Tool misuse**: an agent uses a permitted tool in an unsafe way | Action comes from the server's registry. Resource restrictions apply to returned data. Admin-only tools are blocked by the confused-deputy check. Unapproved or changed tools are refused. | Policies must still be written carefully. A broad ALLOW policy grants broad use. |
| **ASI03 Identity and privilege abuse**: an agent inherits or escalates credentials | Passwords and agent secrets are verified (PBKDF2). Delegations must be no broader than their parent. Agents need a delegation. Tenant binding is enforced on each hop. Single-use grants are consumed atomically. | Identity is a local HS256 issuer, not a federated provider. Keys are symmetric, so any service that verifies tokens can also mint them. |
| Credential guessing | Failed sign-ins are throttled per client and account. | Throttle state is per process. |
| Forged or tampered tokens | Signature, issuer, audience, and expiry checks. Grant rows are authoritative. | Depends on the signing key staying secret. |
| Cross-tenant access | Tenant on the identity, the delegation, the resource, and the policy must agree. Management APIs are scoped to the admin's tenant. | Simulations and audit verification are platform-wide for any admin. |
| Audit tampering | HMAC chain covering every field, with a key outside the database. | Truncation of the newest rows is not detected in the database. |
| Log and state exhaustion | Login throttle; audit `limit` is capped. | No general rate limiting on the gateway endpoints yet. |
| Information disclosure from misconfiguration | Debug off by default; the app refuses public keys outside debug; CORS is an allowlist without credentials. | Operators must still set keys and origins. |

## 13. Known limitations

- **Demonstration upstream.** The five tools run in-process and return canned data. A real deployment would connect to MCP servers over a transport, with the gateway forwarding authorized calls.
- **Local identity provider.** Tokens are issued by AgentFence itself. The MCP authorization specification expects an external authorization server (OAuth 2.1 with resource indicators). That integration is not built.
- **Symmetric keys.** HS256 means every verifier holds the signing key. Asymmetric signing with published keys would separate issuance from verification.
- **Single process.** Login throttling and audit append serialization are process-local.
- **Empty resource lists are unrestricted.** A grant created with `resource_restrictions: []` can access any resource the policy allows. This is intentional for the seed data but should be tightened for production.
- **No human approval.** High-risk tools execute as soon as policy allows them. A human-in-the-loop step is on the roadmap.
- **Platform-wide attack lab.** The simulations span both demonstration tenants, so any tenant administrator can run them.
- **Screenshots are stale.** The images in `docs/screenshots` predate sign-in. Regenerate them with `scripts/capture_readme_screenshots.py`.
