"""Show the human-approval flow for a high-risk tool against a running gateway.

    python scripts/demo_approval_flow.py --url http://127.0.0.1:8080

1. An agent asks for a tenant report, which is high risk. It is held for approval.
2. The agent retries before approval. It is refused.
3. An administrator approves that one call (the same request appears in the dashboard's Approvals page).
4. The agent retries with the approval. It runs once.
5. The agent tries to reuse the same approval. It is refused.
"""
import argparse
import sys

import httpx

ARGS = {"report_format": "json"}


def step(title):
    print(f"\n== {title}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:8080")
    args = parser.parse_args()
    c = httpx.Client(base_url=args.url, timeout=10)

    admin = {"Authorization": "Bearer " + c.post("/api/v1/auth/login", json={
        "username": "alpha_admin", "password": "Password123!"}).json()["access_token"]}
    agent = {"Authorization": "Bearer " + c.post("/api/v1/auth/login", json={
        "agent_id": "agent_alpha_primary", "agent_secret": "AgentSecret-Dev-123!"}).json()["access_token"]}

    grant = c.post("/api/v1/delegations", headers=admin, json={
        "delegating_agent_id": "usr_alpha_admin",
        "receiving_agent_id": "agent_alpha_primary",
        "permitted_tools": ["export_tenant_report"],
        "permitted_actions": ["export"],
        "resource_restrictions": [],
        "duration_minutes": 30,
    })
    if grant.status_code != 200:
        sys.exit(f"Could not issue a delegation: {grant.status_code} {grant.text}")
    token = grant.json()["signature"]
    call_headers = {**agent, "X-Delegation-Token": token}
    body = {"tool_name": "export_tenant_report", "arguments": ARGS}

    step("1. Agent requests export_tenant_report (high risk)")
    r = c.post("/mcp/v1/call", headers=call_headers, json=body)
    print(f"   HTTP {r.status_code}  reason={r.json().get('reason_code')}")
    approval_id = r.json()["approval_id"]
    print(f"   Held for approval: {approval_id}")

    step("2. Agent retries before anyone has decided")
    r = c.post("/mcp/v1/call", headers={**call_headers, "X-Approval-Id": approval_id}, json=body)
    print(f"   HTTP {r.status_code}  reason={r.json().get('reason_code')}")
    print(f"   {r.json().get('message')}")

    step("3. Administrator approves that one call")
    r = c.post(f"/api/v1/approvals/{approval_id}/approve", headers=admin)
    print(f"   HTTP {r.status_code}  status={r.json().get('status')}  by={r.json().get('decided_by')}")

    step("4. Agent retries with the approval")
    r = c.post("/mcp/v1/call", headers={**call_headers, "X-Approval-Id": approval_id}, json=body)
    print(f"   HTTP {r.status_code}  reason={r.json().get('reason_code')}  authorized={r.json().get('authorized')}")

    step("5. Agent tries to reuse the same approval")
    r = c.post("/mcp/v1/call", headers={**call_headers, "X-Approval-Id": approval_id}, json=body)
    print(f"   HTTP {r.status_code}  reason={r.json().get('reason_code')}")
    print(f"   {r.json().get('message')}")


if __name__ == "__main__":
    main()
