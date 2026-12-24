# Contributing to AgentFence

Thanks for considering a contribution. AgentFence is a security research prototype, so changes to authorization, delegation, or the audit ledger need extra care. Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) before changing them.

## Development setup

Backend (Python 3.12, the version CI uses):

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt -r requirements-dev.txt
python -m pytest tests -v
```

Frontend (Node 20 or later):

```powershell
cd frontend
npm ci
npm run build      # type-check and production build
npm run dev        # development server on http://localhost:5173
```

To run the gateway locally, set `AGENTFENCE_DEBUG=true` first. Without it, the app refuses to start with its public development keys.

## Making a change

1. Branch from `main`. Use a descriptive name such as `fix/search-resource-scope` or `feat/approval-queue`.
2. Write the test first when fixing a bug. A security fix needs a regression test that fails before the change and passes after.
3. Keep commits focused. One logical change per commit, with a message that explains why.
4. Run the backend tests and the frontend build before pushing.
5. Open a pull request. Describe what changed, why, and how you tested it. For security-relevant changes, also say what an attacker could do before and after.

### Commit message format

```
type(scope): short summary in the imperative mood

Explain the problem and the fix. Wrap at about 72 characters.
```

Types in use: `fix`, `feat`, `test`, `docs`, `ci`, `chore`.

## Code guidelines

- **Authorization is deny-by-default.** A new code path must fail closed when a check cannot run.
- **Never trust caller-supplied labels** such as action names or tenant IDs. Derive them from the token, the registry, or the database.
- **Every decision is audited.** If you add a path that returns an allow or a deny, append an audit event through `audit_service.log_event`.
- **Keep the tenant boundary.** Queries on tenant data filter by the caller's tenant, and a request naming another tenant is refused.
- **No secrets in the repository.** Development keys are the only exception, and they must stay refused outside debug mode.
- **Frontend calls go through `services/api.ts`.** Do not call `fetch` from pages, so authentication is applied in one place.

## Areas that need help

- Shared rate limiting and login throttling for multi-process deployments
- Human approval for high-risk tools
- OAuth 2.1 resource-server mode that accepts tokens from an external identity provider
- Asymmetric signing and key rotation
- Integration tests that run the backend and frontend together in a browser
- Replacing the in-process demonstration tools with real MCP transports

## Licensing

The repository does not yet include a license. Please open an issue before adding substantial code, so the license question can be settled first.
