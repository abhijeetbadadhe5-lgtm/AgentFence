<div align="center">

# 🛡️ AgentFence
### Delegation-Aware AI Agent Security Gateway

**Authenticate agents • Enforce least privilege • Validate delegation • Audit every decision**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Starlette](https://img.shields.io/badge/Backend-Starlette-20232A)
![React](https://img.shields.io/badge/Frontend-React%20%2B%20TypeScript-149ECA?logo=react&logoColor=white)
![MCP](https://img.shields.io/badge/Protocol-MCP-6F42C1)
![Status](https://img.shields.io/badge/Status-Research%20Prototype-orange)

[Overview](#overview) · [Features](#key-features) · [Screenshots](#screenshots) · [Architecture](#architecture) · [Setup](#getting-started) · [API](#api-reference) · [Attack Lab](#attack-simulation-lab)

</div>

## Overview

**AgentFence** is a cybersecurity research prototype that evaluates the authority behind AI-agent tool requests. Its MCP-oriented gateway checks identity, tenant boundaries, RBAC/ABAC policies, and scoped delegation credentials before processing protected tool invocations.

The project explores **confused-deputy attacks**, **privilege escalation**, **cross-tenant access**, abuse of delegation chains, and the need for transparent security decisions. It is intended for experimentation, learning, and portfolio demonstration—not production deployment without further hardening.

## Key Features

| Capability | What AgentFence provides |
|---|---|
| 🔑 JWT authentication | Development/demo identity verification |
| 🔐 RBAC + ABAC | Role- and attribute-based authorization decisions |
| 🔗 Delegation validation | Scoped credentials and delegation-chain restrictions |
| 🏢 Tenant isolation | Tenant-aware request enforcement |
| 🧱 MCP gateway | Protected REST and JSON-RPC tool entry points |
| 🚫 Revocation & replay checks | Delegation validity and reuse controls |
| 🧾 Audit trail | Hash-linked security events with an integrity-check endpoint |
| 🧪 Attack lab | Ten predefined adversarial simulation scenarios |
| 📊 React dashboard | Tenant, agent, policy, delegation, audit and simulation views |

## Screenshots

<!-- SCREENSHOTS_START -->
> Captured from the locally running AgentFence demo. Review images for private information before committing.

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

## Architecture

\`\`\`mermaid
flowchart TD
  Caller[User / AI Agent] --> Gateway[AgentFence Gateway]
  Gateway --> Identity[JWT Identity Check]
  Identity --> Delegation[Delegation Validation]
  Delegation --> Policy[RBAC + ABAC / Tenant Policy]
  Policy -->|Allow| Tool[MCP Tool / Upstream]
  Policy -->|Deny| Reject[Rejected Request]
  Gateway --> Audit[Hash-Linked Audit Trail]
  Identity --> Audit
  Delegation --> Audit
  Policy --> Audit
  Audit --> DB[(SQLite)]
  Dashboard[React + TypeScript Dashboard] --> API[REST API]
  API --> DB
\`\`\`

**Authorization flow:** caller identity → delegation constraints → policy and tenant boundary → allow/deny → audit record.

## Technology Stack

| Layer | Technology |
|---|---|
| Backend | Python, Starlette, Uvicorn |
| Frontend | React, TypeScript, Vite |
| Identity | JWT |
| Authorization | RBAC, ABAC, scoped delegation |
| Persistence | SQLite / SQLAlchemy |
| Protocol | MCP-oriented REST / JSON-RPC |
| Auditing | Hash-linked security event history |

## Repository Structure

\`\`\`text
AgentFence/
├── backend/
│   ├── app/
│   │   ├── api/             # API endpoints
│   │   ├── audit/           # Audit-chain integrity
│   │   ├── core/            # Configuration and authentication
│   │   ├── database/        # Session, seed data
│   │   ├── delegation/      # Delegation logic
│   │   ├── gateway/         # Tool request interceptor
│   │   ├── mcp/             # MCP integration
│   │   ├── models/          # Data entities
│   │   ├── policies/        # Policy evaluation
│   │   ├── simulations/     # Attack scenarios
│   │   └── main.py
│   └── tests/
├── frontend/
│   ├── src/components/
│   ├── src/pages/
│   ├── src/services/
│   └── vite.config.ts
├── scripts/
│   ├── run_simulations.py
│   └── capture_readme_screenshots.py
└── README.md
\`\`\`

## Getting Started

### Prerequisites

- Python **3.10+**
- Node.js **20+** with npm
- Git

### Clone

\`\`\`bash
git clone https://github.com/abhijeetbadadhe5-lgtm/AgentFence.git
cd AgentFence
\`\`\`

### Run backend

From the repository root:

\`\`\`bash
cd backend
python -m venv .venv
\`\`\`

Activate the environment:

**Windows PowerShell**
\`\`\`powershell
.\.venv\Scripts\Activate.ps1
\`\`\`

**Linux/macOS**
\`\`\`bash
source .venv/bin/activate
\`\`\`

Install the pinned dependencies (add the dev file to run the tests):

\`\`\`bash
python -m pip install -r requirements.txt -r requirements-dev.txt
\`\`\`

AgentFence refuses to start with its public development keys unless debug mode is on. For local development, enable debug mode and launch the server while in **backend/**:

**Windows PowerShell**
\`\`\`powershell
$env:AGENTFENCE_DEBUG = "true"
uvicorn app.main:app --host 127.0.0.1 --port 8080 --reload
\`\`\`

**Linux/macOS**
\`\`\`bash
AGENTFENCE_DEBUG=true uvicorn app.main:app --host 127.0.0.1 --port 8080 --reload
\`\`\`

For any other deployment, set your own keys instead (both at least 32 characters) and leave debug mode off:

\`\`\`bash
export AGENTFENCE_SECRET_KEY="<random 32+ chars>"
export AGENTFENCE_AUDIT_KEY="<different random 32+ chars>"
\`\`\`

> **Upgrading from an earlier version?** Delete \`backend/data/agentfence.db\`. The schema gained a column, and the audit hash format changed, so the old database will not load correctly. The seed data is recreated on the next start.

- **Backend/API:** http://127.0.0.1:8080/
- **Health:** http://127.0.0.1:8080/api/v1/health
- **API reference:** http://127.0.0.1:8080/docs

**Development sign-in (seeded, local only):** the dashboard and management API use administrator accounts. For example, `alpha_admin` / `Password123!` for Tenant Alpha, or `beta_admin` / `Password123!` for Tenant Beta. Agents sign in with `agent_id` and `agent_secret`, for example `agent_alpha_primary` / `AgentSecret-Dev-123!`. Change these before any shared use.

The backend root shows the React app **only if** a compiled \`frontend/dist/\` exists.

### Run frontend (development)

Open a second terminal from the repository root:

\`\`\`bash
cd frontend
npm install
npm run dev
\`\`\`

Visit **http://localhost:5173/**. The existing Vite configuration proxies \`/api\` and \`/mcp\` to the backend on **127.0.0.1:8080**.

### Build frontend for port 8080

\`\`\`bash
cd frontend
npm run build
\`\`\`

With \`frontend/dist/\` generated, Starlette serves the built web UI at **http://127.0.0.1:8080/**.

## API Reference

| Method | Route | Purpose |
|---|---|---|
| GET | \`/api/v1/health\` | Health check |
| POST | \`/api/v1/auth/login\` | Development authentication |
| GET | \`/api/v1/tenants\` | Tenant registry |
| GET | \`/api/v1/agents\` | Agent registry |
| GET | \`/api/v1/tools\` | Tool registry |
| GET / POST | \`/api/v1/delegations\` | List / create delegation grants |
| POST | \`/api/v1/delegations/revoke/{id}\` | Revoke delegation |
| GET | \`/api/v1/policies\` | View policies |
| POST | \`/api/v1/policies/simulate\` | Test authorization decisions |
| GET | \`/api/v1/audit/events\` | Audit events |
| GET | \`/api/v1/audit/verify\` | Verify hash chain |
| GET | \`/api/v1/metrics/overview\` | Dashboard metrics |
| POST | \`/api/v1/simulations/run\` | Run predefined attack scenarios |
| GET | \`/api/v1/simulations/results\` | View simulation results |
| POST | \`/mcp/v1/call\` | Protected tool call |
| POST | \`/mcp/v1/jsonrpc\` | MCP JSON-RPC handler |

Explore the API at [localhost:8080/docs](http://127.0.0.1:8080/docs) while the application is running.

Management endpoints (everything except health, login, and the MCP gateway) require an **administrator** bearer token. Results are limited to the administrator's own tenant. Login now requires credentials: `username` and `password` for users, or `agent_id` and `agent_secret` for agents.

Examples:

\`\`\`bash
curl http://127.0.0.1:8080/api/v1/health
TOKEN=$(curl -s -X POST http://127.0.0.1:8080/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"alpha_admin","password":"Password123!"}' | python -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/v1/audit/verify
curl -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/v1/simulations/run
\`\`\`

## Attack Simulation Lab

The lab includes **ten predefined scenarios** designed to exercise delegation, identity, and authorization controls. Use the dashboard's Attack Lab or call \`POST /api/v1/simulations/run\` and inspect the response. Simulations are tests of the prototype's intended protections, **not** evidence of production-level penetration testing or certification.

### Running tests

\`\`\`bash
cd backend
python -m pip install pytest
python -m pytest tests -v
\`\`\`

## Capture Real Screenshots

The repository includes a local Playwright capture utility:

\`\`\`bash
python -m pip install playwright
python -m playwright install chromium
python scripts/capture_readme_screenshots.py --url http://127.0.0.1:8080/
\`\`\`

Run the command from the **repository root** while the application is running. Images are written to \`docs/screenshots/\` and a Markdown gallery replaces the placeholder between the \`SCREENSHOTS_START\` / \`SCREENSHOTS_END\` markers. Review images for tokens, personal details, and internal information **before pushing**.

Then:

\`\`\`bash
git add README.md docs/screenshots
git commit -m "docs: add real AgentFence interface screenshots"
git push origin main
\`\`\`

## Security Notes

- The seeded accounts, database seeding, mock MCP integration, and demo scenarios are designed for **development/research**.
- The signing and audit keys in `config.py` are public. The app refuses to start with them unless `AGENTFENCE_DEBUG=true`.
- Never expose the demonstration service directly to the public internet or use real secrets/test customer data without additional hardening.
- Audit records are HMAC-chained with a key kept outside the database, so edits and mid-chain changes are detectable. Deleting the newest records is **not** detected inside the database. Periodically publish the chain head (`GET /api/v1/audit/verify` returns it) to external storage to catch truncation.
- This repository has **no committed LICENSE file** at present; do not assume an open-source license until one is added.
- Production work would still need a real identity provider, rate limiting on login, secret rotation, deployment controls, TLS, and an external security review.

### Security hardening (P0)

The following were found in a security review and are fixed on this branch with regression tests (`backend/tests/test_p0_regressions.py`):

- Login checks passwords and agent secrets. Passwords are hashed with PBKDF2-SHA256.
- Management endpoints require an administrator token and are limited to the caller's tenant.
- Authorization actions come from the server's tool registry, not from request arguments.
- Delegations are bound to the caller's tenant. Restricted delegations filter search results and require a named resource for single-resource tools. Agents must present a delegation.
- Single-use delegations are consumed atomically, only after authorization succeeds.
- Policy patterns are case-sensitive and cannot be bypassed by omitting a resource.
- Every audit field is covered by the HMAC chain.
- CORS uses an explicit origin allowlist without credentials.
- Failed sign-ins are throttled per client and account (`AGENTFENCE_LOGIN_MAX_FAILURES`, default 5 per 15 minutes, returns 429).
- Tool definitions are pinned. A tool whose description, schema, or risk changes after approval is hidden and refused until an administrator re-approves it with `POST /api/v1/tools/{name}/approve`. Unregistered tools are refused.

Regression tests: `backend/tests/test_p0_regressions.py`, `test_login_throttle.py`, and `test_tool_pinning.py`. CI runs them on every push (`.github/workflows/ci.yml`).

## Roadmap

- [x] Publish pinned backend requirements (`backend/requirements.txt`)
- [x] Add GitHub Actions to run the test suite and frontend build on every push
- [x] Throttle failed sign-ins
- [x] Pin tool definitions and block changed tools until re-approved
- [ ] Add automated integration tests (browser-level, against a running server)
- [ ] Add human approval for high-risk tools
- [ ] Support an external identity provider (OAuth 2.1 resource-server mode per the MCP authorization spec)
- [ ] Shared rate-limit store for multi-process deployments
- [ ] Integrate additional live MCP tool servers
- [ ] Strengthen identity, secrets management, and policy administration
- [ ] Publish demo screenshots and architecture documentation
- [ ] Add an explicit license

## Author

**Abhijeet Badadhe**  
Cybersecurity student and developer

[GitHub profile](https://github.com/abhijeetbadadhe5-lgtm) · [AgentFence repository](https://github.com/abhijeetbadadhe5-lgtm/AgentFence)

---

<div align="center"><sub>AgentFence — Exploring safer delegation and access control for agentic AI.</sub></div>
