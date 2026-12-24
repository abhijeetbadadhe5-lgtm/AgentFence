"""Human approval for high-risk tools.

export_tenant_report is high risk. A call that policy and delegation would permit still needs an
administrator's approval for that exact call. These tests cover the lifecycle and each way an
approval must be refused."""
from datetime import timedelta

import pytest
from starlette.testclient import TestClient

from app.main import app
from app.database.seed import seed_database, DEV_USER_PASSWORD
from app.database.session import get_db
from app.models.entities import ApprovalRequest, utcnow

ARGS = {"report_format": "json"}


@pytest.fixture(scope="module")
def client():
    seed_database(force=True)
    with TestClient(app) as c:
        yield c


def login_user(client, username):
    r = client.post("/api/v1/auth/login", json={"username": username, "password": DEV_USER_PASSWORD})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def agent_headers(client):
    r = client.post("/api/v1/auth/login",
                    json={"agent_id": "agent_alpha_primary", "agent_secret": "AgentSecret-Dev-123!"})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def issue_export_delegation(client):
    r = client.post("/api/v1/delegations", headers=login_user(client, "alpha_admin"), json={
        "delegating_agent_id": "usr_alpha_admin",
        "receiving_agent_id": "agent_alpha_primary",
        "permitted_tools": ["export_tenant_report"],
        "permitted_actions": ["export"],
        "resource_restrictions": [],
        "duration_minutes": 30,
    })
    assert r.status_code == 200, r.text
    return r.json()["signature"]


def call_export(client, token, approval_id=None, arguments=None):
    headers = {**agent_headers(client), "X-Delegation-Token": token}
    if approval_id:
        headers["X-Approval-Id"] = approval_id
    return client.post("/mcp/v1/call", headers=headers,
                       json={"tool_name": "export_tenant_report", "arguments": arguments or ARGS})


def pending_for_tool(client, status):
    rows = client.get(f"/api/v1/approvals?status={status}", headers=login_user(client, "alpha_admin")).json()
    return [r for r in rows if r["tool_name"] == "export_tenant_report"]


def test_high_risk_call_is_held_for_approval(client):
    token = issue_export_delegation(client)
    r = call_export(client, token)
    assert r.status_code == 403
    body = r.json()
    assert body["reason_code"] == "APPROVAL_REQUIRED"
    assert body["approval_id"].startswith("appr_")
    assert any(a["id"] == body["approval_id"] for a in pending_for_tool(client, "pending"))


def test_retrying_reuses_the_same_pending_request(client):
    token = issue_export_delegation(client)
    first = call_export(client, token).json()["approval_id"]
    second = call_export(client, token).json()["approval_id"]
    assert first == second


def test_pending_approval_does_not_allow_the_call(client):
    token = issue_export_delegation(client)
    approval_id = call_export(client, token).json()["approval_id"]
    r = call_export(client, token, approval_id=approval_id)
    assert r.status_code == 403
    assert r.json()["reason_code"] == "APPROVAL_INVALID"
    assert "pending" in r.json()["message"]


def test_approved_call_runs_once(client):
    token = issue_export_delegation(client)
    approval_id = call_export(client, token).json()["approval_id"]

    decided = client.post(f"/api/v1/approvals/{approval_id}/approve", headers=login_user(client, "alpha_admin"))
    assert decided.status_code == 200
    assert decided.json()["status"] == "approved"

    first = call_export(client, token, approval_id=approval_id)
    assert first.status_code == 200, first.text
    assert first.json()["result"]

    replay = call_export(client, token, approval_id=approval_id)
    assert replay.status_code == 403
    assert replay.json()["reason_code"] == "APPROVAL_INVALID"
    assert "used" in replay.json()["message"]


def test_approval_cannot_be_used_for_different_arguments(client):
    token = issue_export_delegation(client)
    approval_id = call_export(client, token).json()["approval_id"]
    client.post(f"/api/v1/approvals/{approval_id}/approve", headers=login_user(client, "alpha_admin"))

    r = call_export(client, token, approval_id=approval_id, arguments={"report_format": "csv"})
    assert r.status_code == 403
    assert r.json()["reason_code"] == "APPROVAL_INVALID"
    assert "Arguments differ" in r.json()["message"]


def test_denied_approval_cannot_be_used(client):
    token = issue_export_delegation(client)
    approval_id = call_export(client, token).json()["approval_id"]
    denied = client.post(f"/api/v1/approvals/{approval_id}/deny", headers=login_user(client, "alpha_admin"))
    assert denied.status_code == 200
    assert denied.json()["status"] == "denied"

    r = call_export(client, token, approval_id=approval_id)
    assert r.status_code == 403
    assert r.json()["reason_code"] == "APPROVAL_INVALID"


def test_expired_approval_is_refused(client):
    token = issue_export_delegation(client)
    approval_id = call_export(client, token).json()["approval_id"]
    client.post(f"/api/v1/approvals/{approval_id}/approve", headers=login_user(client, "alpha_admin"))
    with get_db() as db:
        db.query(ApprovalRequest).filter(ApprovalRequest.id == approval_id).update(
            {"expires_at": utcnow() - timedelta(minutes=1)})

    r = call_export(client, token, approval_id=approval_id)
    assert r.status_code == 403
    assert "expired" in r.json()["message"]


def test_only_admins_can_decide(client):
    token = issue_export_delegation(client)
    approval_id = call_export(client, token).json()["approval_id"]
    analyst = login_user(client, "alpha_analyst")
    assert client.post(f"/api/v1/approvals/{approval_id}/approve", headers=analyst).status_code == 403
    assert client.post(f"/api/v1/approvals/{approval_id}/approve").status_code == 401


def test_other_tenant_admin_cannot_see_or_decide(client):
    token = issue_export_delegation(client)
    approval_id = call_export(client, token).json()["approval_id"]
    beta = login_user(client, "beta_admin")
    assert client.post(f"/api/v1/approvals/{approval_id}/approve", headers=beta).status_code == 404
    assert all(a["id"] != approval_id for a in client.get("/api/v1/approvals", headers=beta).json())


def test_policy_denial_never_creates_an_approval(client):
    # With no delegation an agent is refused before the approval gate, so nothing is queued.
    before = len(client.get("/api/v1/approvals", headers=login_user(client, "alpha_admin")).json())
    r = client.post("/mcp/v1/call", headers=agent_headers(client),
                    json={"tool_name": "export_tenant_report", "arguments": ARGS})
    assert r.status_code == 403
    assert r.json()["reason_code"] != "APPROVAL_REQUIRED"
    after = len(client.get("/api/v1/approvals", headers=login_user(client, "alpha_admin")).json())
    assert after == before


def test_low_risk_tools_are_not_affected(client):
    r = client.post("/mcp/v1/call", headers={**agent_headers(client),
                                             "X-Delegation-Token": issue_read_delegation(client)},
                    json={"tool_name": "read_document", "arguments": {"resource_id": "doc_alpha_radar"}})
    assert r.status_code == 200, r.text


def issue_read_delegation(client):
    r = client.post("/api/v1/delegations", headers=login_user(client, "alpha_admin"), json={
        "delegating_agent_id": "usr_alpha_admin",
        "receiving_agent_id": "agent_alpha_primary",
        "permitted_tools": ["read_document"],
        "permitted_actions": ["read"],
        "resource_restrictions": ["doc_alpha_radar"],
        "duration_minutes": 30,
    })
    return r.json()["signature"]
