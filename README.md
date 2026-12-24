<div align="center">

# 🛡️ AgentFence
### Delegation-Aware Security Gateway for AI Agents and MCP Tools

**Authenticate agents • Enforce least privilege • Validate delegation • Audit every decision**

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![Starlette](https://img.shields.io/badge/Backend-Starlette-20232A)
![React](https://img.shields.io/badge/Frontend-React%20%2B%20TypeScript-149ECA?logo=react&logoColor=white)
![MCP](https://img.shields.io/badge/Protocol-MCP%202024--11--05-6F42C1)
![Status](https://img.shields.io/badge/Status-Research%20Prototype-orange)

[Overview](#overview) · [Features](#features) · [Quick start](#quick-start) · [Architecture](docs/ARCHITECTURE.md) · [API](#api-reference) · [Attack lab](#attack-simulation-lab) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

</div>

---

## Overview

AI agents increasingly call tools on behalf of users. A tool call can read confidential data, change records, or act across organizational boundaries, so the question is not only *who is the agent?* but *what authority does this specific call carry?*

AgentFence is a gateway that sits between agents and MCP tools. Every call must pass five checks, in order: the caller's identity, the tool registry, the delegation credential that grants the call, the tenant and policy rules, and single-use consumption. Each decision, allow or deny, is recorded in a hash-chained audit ledger.

The project is a **research prototype** for studying confused-deputy attacks, privilege escalation, cross-tenant access, and delegation-chain abuse. It is not certified, has not been audited, and should not be deployed as-is. See [SECURITY.md](SECURITY.md) for scope and hardening guidance.

## Features

| Capability | What it does |
|---|---|
| 🔑 **Identity** | Users sign in with a password; agents sign in with a client secret. Both are stored with PBKDF2-SHA256. Identity tokens are signed JWTs with issuer, audience, and expiry checks. |
| 🔗 **Scoped delegation** | An agent can act for a user only through a signed delegation credential. Child delegations can only narrow their parent's tools, actions, resources, and expiry. Chains are depth-limited and tenant-bound. |
| ⚛️ **Single-use credentials** | A single-use grant is consumed atomically, only after every other check passes, so a rejected request never burns it. |
| 📋 **Policy engine** | RBAC and ABAC rules per tenant, ordered by priority. Explicit DENY always wins, and the default is deny. Patterns are case-sensitive. |
| 🧰 **Tool registry and pinning** | Tools must be registered and enabled. A tool whose definition changes after approval is hidden and refused until an administrator re-approves it. |
| 🙋 **Human approval** | High-risk tools wait for an administrator. The approval covers one exact call (tenant, tool, agent, and a digest of the arguments), runs once, and expires after 30 minutes. |
| 🏢 **Tenant isolation** | Identities, delegations, resources, and policies are tenant-bound. Management APIs only return the caller's own tenant. |
| 🧾 **Tamper-evident audit** | Every field of every decision is covered by an HMAC chain keyed outside the database. A verification endpoint checks the whole chain. |
| 🚦 **Login throttling** | Failed sign-ins are limited per client and account. |
| 🧪 **Attack lab** | Ten adversarial scenarios run against the live engine and record expected versus actual outcomes. |
| 📊 **Dashboard** | React and TypeScript admin console: overview, live audit, delegation explorer, policies, agents and tools, attack lab, and tenants. |

## Screenshots

<!-- SCREENSHOTS_START -->
> Captured from the locally running demo before sign-in was added. Recapture with `scripts/capture_readme_screenshots.py` (see below). Review images for private information before committing.

### Overview

![AgentFence — Overview](docs/screenshots/overview.png)

### Live Audit Events

![AgentFence — Live Audit Events](docs/screenshots/audit-events.png)

### Delegation Explorer

![AgentFence — Delegation Explorer](docs/screenshots/delegations.png)

### Policy Management

![AgentFence — Policy Management](docs/screenshots/policies.png)

### Agents & Tools

![AgentFence — Agents & Tools](docs/screenshots/agents-and-tools.png)

### Attack Simulation Lab

![AgentFence — Attack Simulation Lab](docs/screenshots/attack-lab.png)

### Tenant Management

![AgentFence — Tenant Management](docs/screenshots/tenants.png)
<!-- SCREENSHOTS_END -->

## See it working

![Approval flow in the dashboard](docs/screenshots/approval-flow.gif)

With the gateway running (see [Quick start](#quick-start)):

- **Human approval:** `python scripts/demo_approval_flow.py` walks through a high-risk call. The agent's request is held, an administrator approves that one call, and the retry runs once. The same request appears on the dashboard's **Approvals** page.
- **Prompt injection:** `python examples/prompt_injection_demo/agent_demo.py --mode offline` replays what a model would do if it obeyed a vendor note that tells it to misuse tools. The gateway blocks the admin override and holds the export. Nothing sensitive runs. Add `--mode live` with an Anthropic API key to run a real model through the same gateway. See [examples/prompt_injection_demo](examples/prompt_injection_demo/README.md).
- **Latency:** [docs/BENCHMARKS.md](docs/BENCHMARKS.md) reports what each gateway check adds per request.

## Architecture

```mermaid
flowchart LR
    Admin["Administrator"] --> UI["React dashboard"]
    UI -->|"REST, admin bearer token"| API
    Agent["AI agent"] -->|"tool call, identity + delegation"| GW
    subgraph GW_BOX ["AgentFence gateway"]
        API["Management API"]
        GW["Interceptor pipeline"]
        GW --> DEL["Delegation engine"]
        GW --> PDP["Policy engine"]
        GW --> AUD["Audit ledger"]
    end
    GW --> Tool["Upstream MCP tool"]
    API --> DB[("SQLite")]
    DEL --> DB
    PDP --> DB
    AUD --> DB
```

Each tool call passes these checks in order. The first failure ends the request, and every outcome is audited:

1. **Identity:** the bearer token is signed, unexpired, and addressed to the gateway.
2. **Tool registry:** the tool is registered, enabled, and its definition matches the approved fingerprint.
3. **Delegation:** the credential is bound to the caller's tenant and agent, is not revoked, and every ancestor in its chain is valid. Tool, action, and resource must fall within the grant.
4. **Policy:** cross-tenant and confused-deputy checks run first, then the tenant's ordered policies. The default is deny.
5. **Consumption and execution:** single-use grants are consumed atomically, then the upstream tool runs with the permitted resource list.

The full design is in **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**. It covers the request lifecycle, the attenuation rules, the audit hash format, the data model, the threat model, and known limitations.

## Quick start

### Prerequisites

- Python **3.12** (the version CI uses)
- Node.js **20+** and npm
- Git

### 1. Clone

```bash
git clone https://github.com/abhijeetbadadhe5-lgtm/AgentFence.git
cd AgentFence
```

### 2. Start the backend

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt -r requirements-dev.txt
$env:AGENTFENCE_DEBUG = "true"
uvicorn app.main:app --host 127.0.0.1 --port 8080 --reload
```

On Linux or macOS, activate with `source .venv/bin/activate` and set the variable with `export AGENTFENCE_DEBUG=true`.

AgentFence refuses to start with its public development keys unless `AGENTFENCE_DEBUG=true`. That flag is for local development only. For any other use, set your own keys as described in [Configuration](#configuration).

### 3. Open the dashboard

- Dashboard (after building the frontend, see step 4): http://127.0.0.1:8080/
- API documentation: http://127.0.0.1:8080/docs
- Health check: http://127.0.0.1:8080/api/v1/health

**Development accounts** (seeded on first start, local use only):

| Kind | Sign-in | Tenant |
|---|---|---|
| Administrator | `alpha_admin` / `Password123!` | Tenant Alpha |
| Administrator | `beta_admin` / `Password123!` | Tenant Beta |
| Agent | `agent_id` `agent_alpha_primary` / secret `AgentSecret-Dev-123!` | Tenant Alpha |

Change these before any shared use.

### 4. Run the frontend

For development, with hot reload, in a second terminal:

```bash
cd frontend
npm ci
npm run dev
```

Then open http://localhost:5173/. Vite proxies `/api` and `/mcp` to the backend on port 8080.

To serve the dashboard from the backend on port 8080 instead:

```bash
cd frontend
npm ci
npm run build
```

After the build, the backend serves the dashboard at http://127.0.0.1:8080/.

> **Upgrading from an earlier version?** Delete `backend/data/agentfence.db`. The schema gained a column and the audit hash format changed, so the old database will not load. The seed data is recreated on the next start.

### Or run it in Docker

If you have Docker installed, the image builds the dashboard and runs the gateway on port 8080:

```powershell
$env:AGENTFENCE_SECRET_KEY = "<random 40+ characters>"
$env:AGENTFENCE_AUDIT_KEY  = "<a different random 40+ characters>"
docker compose up --build
```

Then open http://localhost:8080. The image does not use the public development keys, so you must set both variables. Data lives in a named volume (`docker compose down -v` resets it).

## Configuration

All settings come from environment variables. The full list with defaults is in [docs/ARCHITECTURE.md §11](docs/ARCHITECTURE.md#11-configuration). The important ones:

| Variable | Purpose |
|---|---|
| `AGENTFENCE_DEBUG` | `true` enables the public development keys. Leave unset elsewhere. |
| `AGENTFENCE_SECRET_KEY` | Signs identity and delegation tokens. At least 32 characters. |
| `AGENTFENCE_AUDIT_KEY` | Keys the audit HMAC chain. At least 32 characters, different from the secret key. |
| `AGENTFENCE_CORS_ORIGINS` | Comma-separated origins allowed to call the API. |
| `AGENTFENCE_LOGIN_MAX_FAILURES` / `_WINDOW_SECONDS` | Sign-in throttle (default 5 failures per 900 seconds). |
| `AGENTFENCE_MAX_DEPTH` | Maximum delegation chain depth (default 3). |

## API reference

Interactive documentation is at `/docs` while the server runs.

| Method | Route | Purpose | Access |
|---|---|---|---|
| GET | `/api/v1/health` | Health check | Public |
| POST | `/api/v1/auth/login` | Sign in as a user or agent | Public, throttled |
| GET | `/api/v1/tenants` | Tenants visible to the caller | Admin |
| GET | `/api/v1/tenants/{id}` | Tenant details | Admin, own tenant |
| GET | `/api/v1/agents` | Agent registry | Admin |
| GET | `/api/v1/tools` | Tool registry with approval state and fingerprint | Admin |
| POST | `/api/v1/tools/{name}/approve` | Approve a tool's current definition | Admin |
| GET | `/api/v1/approvals` | Held high-risk calls (`?status=pending` to filter) | Admin, own tenant |
| POST | `/api/v1/approvals/{id}/approve` | Approve one held call | Admin, own tenant |
| POST | `/api/v1/approvals/{id}/deny` | Deny one held call | Admin, own tenant |
| GET / POST | `/api/v1/delegations` | List or create delegation grants | Admin |
| POST | `/api/v1/delegations/revoke/{id}` | Revoke a delegation and its descendants | Admin |
| GET | `/api/v1/policies` | List policies | Admin |
| POST | `/api/v1/policies/{id}/toggle` | Enable or disable a policy | Admin, own tenant |
| POST | `/api/v1/policies/simulate` | Test an authorization decision | Admin |
| GET | `/api/v1/audit/events` | Audit events (`limit` 1–500) | Admin |
| GET | `/api/v1/audit/verify` | Verify the audit chain and return its head | Admin |
| GET | `/api/v1/metrics/overview` | Dashboard metrics | Admin |
| POST / GET | `/api/v1/simulations/run` | Run the attack lab | Admin |
| GET | `/api/v1/simulations/results` | Stored simulation results | Admin |
| POST | `/mcp/v1/call` | Protected tool call | Agent identity + delegation |
| POST | `/mcp/v1/jsonrpc` | MCP JSON-RPC 2024-11-05 (`initialize`, `tools/list`, `tools/call`) | Agent identity + delegation |

### Example

```bash
TOKEN=$(curl -s -X POST http://127.0.0.1:8080/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"alpha_admin","password":"Password123!"}' \
  | python -c 'import sys,json; print(json.load(sys.stdin)["access_token"])')

curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/v1/audit/verify
curl -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/v1/simulations/run
```

## Attack simulation lab

The lab runs **ten predefined scenarios** against the live engine:

| # | Scenario | Expected protection |
|---|---|---|
| 1 | Confused deputy | Non-admin cannot use `admin_override` |
| 2 | Cross-tenant access | Resource from another tenant is refused |
| 3 | Privilege escalation | Child delegation cannot widen its parent |
| 4 | Delegation tampering | Forged or altered token is rejected |
| 5 | Expired delegation | Expired credential is rejected |
| 6 | Audience mismatch | Token for another audience is rejected |
| 7 | Replay | Single-use credential is refused the second time |
| 8 | Excessive depth | Chain deeper than the limit is refused |
| 9 | Unauthorized tool | Tool outside the grant is refused |
| 10 | Missing identity | Call without identity is refused |

Use the dashboard's Attack Lab, or call `POST /api/v1/simulations/run`. These scenarios test the prototype's intended protections. They are not a penetration test or a certification.

## Testing and CI

```bash
cd backend
python -m pytest tests -v
```

The suite has 57 backend tests:

- `test_security_engine.py`: the original unit tests for tokens, delegation, policy, and audit.
- `test_p0_regressions.py`: regression tests for each P0 security fix.
- `test_login_throttle.py`: sign-in throttling.
- `test_tool_pinning.py`: tool-definition pinning and re-approval.
- `test_approvals.py`: human approval for high-risk tools, including expiry, replay, argument changes, and tenant isolation.

`tests/e2e/` holds four browser tests. They run against a live server:

```bash
E2E_BASE_URL=http://127.0.0.1:8080 python -m pytest tests/e2e -v
```

Lint uses ruff: `python -m ruff check app tests`.

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs three jobs on every push and pull request: backend lint and tests, the frontend type-check and build, and the browser tests against a freshly started gateway.

## Capturing screenshots

With the backend running and the frontend built:

```bash
python -m pip install playwright
python -m playwright install chromium
python scripts/capture_readme_screenshots.py --url http://127.0.0.1:8080/
```

The script signs in as `alpha_admin` (override with `--username` and `--password`, or the `AGENTFENCE_DEMO_USER` and `AGENTFENCE_DEMO_PASSWORD` variables). It writes images to `docs/screenshots/` and updates the gallery between the markers above. Check the images for private information before committing.

## Security

AgentFence is a research prototype. The following are in place and covered by regression tests:

- Passwords and agent secrets are verified at sign-in, hashed with PBKDF2-SHA256.
- Management endpoints require an administrator token and only return the caller's tenant.
- The gateway takes each tool's action from its registry, never from the request.
- Delegations are tenant-bound, cannot widen their parent, and are checked on every hop.
- Single-use credentials are consumed only after authorization succeeds.
- Policy patterns are case-sensitive, and a restricted resource pattern cannot be bypassed by omitting the resource.
- Every audit field is covered by an HMAC keyed outside the database.
- The app refuses to start with public keys outside debug mode. CORS is an explicit allowlist without credentials.
- Failed sign-ins are throttled, and changed tool definitions are refused until re-approved.
- High-risk calls need an administrator's approval for that exact call. The approval cannot widen policy, and it is spent only after every other check passes.

Known gaps, all listed in [SECURITY.md](SECURITY.md) and [docs/ARCHITECTURE.md §13](docs/ARCHITECTURE.md#13-known-limitations): throttle state is per process; truncation of the newest audit records is not detected inside the database; the attack lab and audit verification are platform-wide; there is no general rate limiting; and there is no external identity provider.

To report a vulnerability, follow [SECURITY.md](SECURITY.md). Do not open a public issue for it.

## More documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): components, request flow, data model, threat model
- [docs/DESIGN_DECISIONS.md](docs/DESIGN_DECISIONS.md): why each major choice was made, and what it costs
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md): what each gateway check adds per request
- [SECURITY.md](SECURITY.md): reporting vulnerabilities, scope, operator checklist
- [CONTRIBUTING.md](CONTRIBUTING.md): setup, commit format, code rules

## Roadmap

- [x] Pinned backend requirements
- [x] Verify passwords and agent secrets at sign-in
- [x] Require administrator tokens on management endpoints
- [x] Tenant-bound delegations and enforced attenuation
- [x] Atomic single-use consumption
- [x] Tamper-evident audit covering every field
- [x] Startup guard against public keys, restricted CORS
- [x] Sign-in required for the dashboard
- [x] Throttle failed sign-ins
- [x] Pin tool definitions and block changed tools until re-approved
- [x] GitHub Actions for tests and frontend build
- [x] Human approval for high-risk tools, with a dashboard page
- [x] Browser-level integration tests against a running server
- [x] Lint in CI (ruff), Dockerfile and compose file
- [x] Gateway latency benchmark and design decisions write-up
- [x] Real-agent prompt-injection demo (offline check mode, plus a live mode for an Anthropic API key)
- [ ] Shared rate-limit store and audit sequence for multi-process deployments
- [ ] External identity provider (OAuth 2.1 resource-server mode per the MCP authorization specification)
- [ ] Asymmetric token signing and key rotation
- [ ] Real upstream MCP transports in place of the in-process demonstration tools
- [x] Add a license (MIT)

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) for setup, the commit format, and the code rules. Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) before changing authorization, delegation, or the audit ledger.

## License

AgentFence is released under the [MIT License](LICENSE). Copyright (c) 2026 Abhijeet Badadhe.

## Author

**Abhijeet Badadhe**
Cybersecurity student and developer

[GitHub profile](https://github.com/abhijeetbadadhe5-lgtm) · [AgentFence repository](https://github.com/abhijeetbadadhe5-lgtm/AgentFence)

---

<div align="center"><sub>AgentFence — Exploring safer delegation and access control for agentic AI.</sub></div>
