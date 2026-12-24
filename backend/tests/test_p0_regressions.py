"""Regression tests for the P0 security fixes.

Each test reproduces one flaw found in the security review and asserts the fixed behaviour.
"""
import jwt
import pytest
from datetime import datetime, timedelta, timezone
from starlette.testclient import TestClient

from app.main import app
from app.database.seed import seed_database, DEV_USER_PASSWORD, DEV_AGENT_SECRET
from app.database.session import get_db
from app.models.entities import Policy, AuditEvent
from app.core.security import security_engine
from app.core.config import settings
from app.delegation.engine import delegation_engine
from app.gateway.interceptor import gateway_interceptor
from app.audit.service import audit_service
from app.policies.engine import policy_engine


@pytest.fixture(scope="module")
def client():
    seed_database(force=True)
    with TestClient(app) as c:
        yield c


def login_user(client, username):
    r = client.post("/api/v1/auth/login", json={"username": username, "password": DEV_USER_PASSWORD})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def login_agent(client, agent_id):
    r = client.post("/api/v1/auth/login", json={"agent_id": agent_id, "agent_secret": DEV_AGENT_SECRET})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def add_policy(pol_id, **overrides):
    values = dict(
        id=pol_id, tenant_id="tenant_alpha", name=f"probe {pol_id}", effect="ALLOW",
        principal_type="*", principal_id="*", role="*", tool_pattern="*", action_pattern="*",
        resource_pattern="*", conditions_json="{}", priority=10, is_active=True,
    )
    values.update(overrides)
    with get_db() as db:
        db.add(Policy(**values))


def remove_policy(pol_id):
    with get_db() as db:
        db.query(Policy).filter(Policy.id == pol_id).delete()


def make_delegation(receiving, tools, actions, resources, tenant="tenant_alpha",
                    delegator="usr_alpha_admin", single_use=False):
    with get_db() as db:
        ok, grant, code, msg = delegation_engine.create_delegation(
            db=db, delegating_agent_id=delegator, receiving_agent_id=receiving,
            tenant_id=tenant, permitted_tools=tools, permitted_actions=actions,
            resource_restrictions=resources, duration_minutes=30, is_single_use=single_use)
        assert ok, (code, msg)
        return grant.signature


# --- Authentication -------------------------------------------------------

def test_login_requires_password(client):
    assert client.post("/api/v1/auth/login", json={"username": "alpha_admin"}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"username": "alpha_admin", "password": "wrong"}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"username": "alpha_admin", "password": DEV_USER_PASSWORD}).status_code == 200


def test_unknown_user_and_wrong_password_look_identical(client):
    bad_pw = client.post("/api/v1/auth/login", json={"username": "alpha_admin", "password": "nope"})
    no_user = client.post("/api/v1/auth/login", json={"username": "nobody_here", "password": "nope"})
    assert bad_pw.status_code == no_user.status_code == 401
    assert bad_pw.json() == no_user.json()


def test_agent_login_requires_secret(client):
    assert client.post("/api/v1/auth/login", json={"agent_id": "agent_alpha_primary"}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"agent_id": "agent_alpha_primary", "agent_secret": "x"}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"agent_id": "agent_alpha_primary", "agent_secret": DEV_AGENT_SECRET}).status_code == 200


def test_password_hash_is_salted_pbkdf2():
    h1, h2 = security_engine.hash_secret("same"), security_engine.hash_secret("same")
    assert h1 != h2  # per-value salt
    assert h1.startswith("pbkdf2_sha256$")
    assert security_engine.verify_secret("same", h1)
    assert not security_engine.verify_secret("different", h1)


def test_token_signed_with_other_key_is_rejected():
    forged = jwt.encode({
        "iss": settings.TOKEN_ISSUER, "sub": "usr_alpha_admin", "tid": "tenant_alpha", "role": "admin",
        "ptyp": "user", "aud": settings.DEFAULT_AUDIENCE,
        "exp": int((datetime.now(timezone.utc) + timedelta(minutes=5)).timestamp()),
    }, "attacker-controlled-key-0000000000000000", algorithm="HS256")
    ok, _, _ = security_engine.verify_identity_token(forged)
    assert ok is False


# --- Management plane -------------------------------------------------------

def test_management_endpoints_require_admin_token(client):
    assert client.get("/api/v1/tenants").status_code == 401
    assert client.get("/api/v1/audit/events").status_code == 401
    assert client.get("/api/v1/metrics/overview").status_code == 401
    assert client.post("/api/v1/policies/pol_alpha_tenant_boundary/toggle").status_code == 401
    assert client.post("/api/v1/delegations", json={}).status_code == 401


def test_non_admin_gets_403(client):
    analyst = login_user(client, "alpha_analyst")
    assert client.get("/api/v1/tenants", headers=bearer(analyst)).status_code == 403
    assert client.get("/api/v1/audit/events", headers=bearer(analyst)).status_code == 403


def test_admin_is_scoped_to_own_tenant(client):
    admin = login_user(client, "alpha_admin")
    tenants = client.get("/api/v1/tenants", headers=bearer(admin)).json()
    assert [t["id"] for t in tenants] == ["tenant_alpha"]
    assert client.get("/api/v1/tenants/tenant_beta", headers=bearer(admin)).status_code == 404
    assert client.get("/api/v1/agents?tenant_id=tenant_beta", headers=bearer(admin)).status_code == 403
    assert client.post("/api/v1/policies/pol_beta_tenant_boundary/toggle", headers=bearer(admin)).status_code == 404


def test_audit_limit_is_validated(client):
    admin = login_user(client, "alpha_admin")
    assert client.get("/api/v1/audit/events?limit=abc", headers=bearer(admin)).status_code == 400
    assert client.get("/api/v1/audit/events?limit=999999", headers=bearer(admin)).status_code == 200


def test_cors_does_not_reflect_arbitrary_origin(client):
    r = client.options("/api/v1/health", headers={"Origin": "https://evil.example",
                                                  "Access-Control-Request-Method": "GET"})
    assert r.headers.get("access-control-allow-origin") != "https://evil.example"


# --- Gateway: scope enforcement -----------------------------------------------

def test_search_never_lists_resources_outside_delegation(client):
    add_policy("pol_test_search", tenant_id="tenant_alpha", tool_pattern="search_knowledge_base")
    try:
        token = login_agent(client, "agent_alpha_research")
        dgt = make_delegation("agent_alpha_research", ["search_knowledge_base"], ["search"], ["doc_alpha_radar"])
        r = client.post("/mcp/v1/call", json={"tool_name": "search_knowledge_base", "arguments": {"query": ""}},
                        headers={**bearer(token), "X-Delegation-Token": dgt})
        text = r.json()["result"]["content"][0]["text"]
        assert "doc_alpha_radar" in text
        assert "doc_alpha_falcon" not in text
    finally:
        remove_policy("pol_test_search")


def test_action_is_not_taken_from_caller_arguments(client):
    add_policy("pol_test_search2", tenant_id="tenant_alpha", tool_pattern="search_knowledge_base")
    try:
        token = login_agent(client, "agent_alpha_research")
        # Delegation allows only "read"; search requires "search". Claiming action=read must not help.
        dgt = make_delegation("agent_alpha_research", ["search_knowledge_base"], ["read"], [])
        r = client.post("/mcp/v1/call", json={"tool_name": "search_knowledge_base",
                                              "arguments": {"query": "radar", "action": "read"}},
                        headers={**bearer(token), "X-Delegation-Token": dgt})
        assert r.status_code == 403
        assert r.json()["reason_code"] == "UNAUTHORIZED_ACTION"
    finally:
        remove_policy("pol_test_search2")


def test_restricted_delegation_requires_resource_for_single_resource_tools(client):
    token = login_agent(client, "agent_alpha_research")
    dgt = make_delegation("agent_alpha_research", ["read_document"], ["read"], ["doc_alpha_radar"])
    r = client.post("/mcp/v1/call", json={"tool_name": "read_document", "arguments": {}},
                    headers={**bearer(token), "X-Delegation-Token": dgt})
    assert r.status_code == 403
    assert r.json()["reason_code"] == "RESOURCE_ACCESS_RESTRICTED"


def test_agent_without_delegation_is_denied_even_if_policy_allows(client):
    add_policy("pol_test_nodelegation", tenant_id="tenant_alpha", principal_type="agent",
               principal_id="agent_alpha_primary", tool_pattern="read_document", conditions_json="{}")
    try:
        token = login_agent(client, "agent_alpha_primary")
        r = client.post("/mcp/v1/call", json={"tool_name": "read_document",
                                              "arguments": {"resource_id": "doc_alpha_falcon"}},
                        headers=bearer(token))
        assert r.status_code == 403
        assert r.json()["reason_code"] == "AUTHZ_DELEGATION_REQUIRED"
    finally:
        remove_policy("pol_test_nodelegation")


def test_policy_resource_pattern_applies_when_no_resource_is_named(client):
    add_policy("pol_test_pattern", tenant_id="tenant_beta", principal_type="agent",
               principal_id="agent_beta_analytics", tool_pattern="execute_analytics_query",
               resource_pattern="dataset_secret_*", conditions_json="{}")
    try:
        token = login_agent(client, "agent_beta_analytics")
        r = client.post("/mcp/v1/call", json={"tool_name": "execute_analytics_query", "arguments": {}},
                        headers=bearer(token))
        assert r.json()["reason_code"] == "AUTHZ_NO_MATCHING_ALLOW_POLICY"
        assert r.json()["authorized"] is False
    finally:
        remove_policy("pol_test_pattern")


def test_policy_tool_pattern_is_case_sensitive():
    add_policy("pol_test_case", tenant_id="tenant_alpha", principal_type="user",
               principal_id="usr_alpha_analyst", tool_pattern="READ_DOCUMENT")
    try:
        with get_db() as db:
            decision = policy_engine.evaluate(
                db=db, principal_id="usr_alpha_analyst", principal_type="user", principal_role="analyst",
                acting_agent_id=None, tenant_id="tenant_alpha", tool_name="read_document",
                requested_action="read", resource_id="doc_alpha_falcon")
        assert decision.decision == "DENY"
    finally:
        remove_policy("pol_test_case")


# --- Gateway: delegation binding and single-use ----------------------------------

def test_delegation_from_other_tenant_is_rejected():
    # Beta-issued delegation presented under an alpha identity that claims the same agent id.
    beta_token = make_delegation("agent_beta_primary", ["read_document"], ["read"], [],
                                 tenant="tenant_beta", delegator="usr_beta_admin")
    identity = security_engine.create_identity_token(
        subject="agent_beta_primary", tenant_id="tenant_alpha", role="coordinator",
        principal_type="agent", agent_id="agent_beta_primary")
    with get_db() as db:
        res = gateway_interceptor.process_tool_invocation(
            db=db, tool_name="read_document", arguments={"resource_id": "doc_beta_trial"},
            identity_token=identity, delegation_token=beta_token)
    assert res["authorized"] is False
    assert res["reason_code"] == "DELEGATION_TENANT_MISMATCH"


def test_single_use_token_is_not_burned_by_a_rejected_request(client):
    token = login_agent(client, "agent_alpha_primary")
    dgt = make_delegation("agent_alpha_primary", ["read_document"], ["read"], [], single_use=True)
    headers = {**bearer(token), "X-Delegation-Token": dgt}

    wrong = client.post("/mcp/v1/call", json={"tool_name": "search_knowledge_base", "arguments": {"query": "x"}},
                        headers=headers)
    assert wrong.json()["reason_code"] == "UNAUTHORIZED_TOOL_EXECUTION"

    right = client.post("/mcp/v1/call", json={"tool_name": "read_document",
                                              "arguments": {"resource_id": "doc_alpha_falcon"}}, headers=headers)
    assert right.status_code == 200, right.text
    assert right.json()["decision"] == "ALLOW"

    again = client.post("/mcp/v1/call", json={"tool_name": "read_document",
                                              "arguments": {"resource_id": "doc_alpha_falcon"}}, headers=headers)
    assert again.json()["reason_code"] == "REPLAY_ATTACK_DETECTED"


# --- Audit ledger coverage ----------------------------------------------------

def test_audit_hash_covers_unhashed_fields_previously(client):
    with get_db() as db:
        target = db.query(AuditEvent).order_by(AuditEvent.seq.desc()).first()
        original = (target.attack_classification, target.execution_outcome, target.correlation_id)
        assert audit_service.verify_audit_chain_integrity(db)[0] is True
        target.attack_classification = "tampered"
        db.commit()
        try:
            assert audit_service.verify_audit_chain_integrity(db)[0] is False
        finally:
            target.attack_classification, target.execution_outcome, target.correlation_id = original
            db.commit()
        assert audit_service.verify_audit_chain_integrity(db)[0] is True
