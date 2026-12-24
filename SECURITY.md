# Security Policy

AgentFence is a research prototype. It is built to study delegation-aware authorization for AI agents. It is not certified and has not been audited by a third party.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Report it privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. If that is not available, contact the maintainer through the GitHub profile linked from the README.

Include:

- the commit or branch you tested,
- the steps to reproduce, ideally as a request sequence or a failing test,
- what an attacker could do with it.

You can expect an acknowledgement within a few days. Fixes are made on a branch, covered by a regression test in `backend/tests/`, and then merged.

## Supported versions

Only the `main` branch receives security fixes.

## Scope

In scope:

- Authentication, token handling, and delegation verification in `backend/app/core`, `backend/app/delegation`, and `backend/app/api/routes.py`.
- Authorization decisions in `backend/app/gateway` and `backend/app/policies`.
- The audit ledger in `backend/app/audit`.
- Cross-tenant access, scope bypass, and replay.

Out of scope:

- The public development keys and seeded accounts in `backend/app/core/config.py` and `backend/app/database/seed.py`. They are documented, intentionally public, and refused outside debug mode.
- Findings that require running with `AGENTFENCE_DEBUG=true` in an internet-facing deployment. Debug mode is for local development only.
- Denial of service by very high request volume. The gateway has no general rate limiting yet, which is listed in the roadmap.

## Operator guidance

Before any deployment beyond a local machine:

1. Set `AGENTFENCE_SECRET_KEY` and `AGENTFENCE_AUDIT_KEY` to independent random values of at least 32 characters, and keep debug mode off.
2. Replace the seeded passwords and agent secrets, or do not seed production data.
3. Set `AGENTFENCE_CORS_ORIGINS` to the exact origin of your dashboard.
4. Serve the API over TLS behind a reverse proxy. The gateway does not terminate TLS itself.
5. Publish the audit chain head (`GET /api/v1/audit/verify`) to storage the database writer cannot modify, so truncation becomes detectable.
6. Run the gateway as a single process, or move login throttling and the audit sequence to shared storage first.
