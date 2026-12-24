"""AgentFence Gateway Interceptor: Authorization Enforcement for MCP Tool Invocations
"""
from typing import Dict, Any, List, Optional, Tuple
from sqlalchemy.orm import Session
from app.core.security import security_engine
from app.delegation.engine import delegation_engine
from app.policies.engine import policy_engine
from app.audit.service import audit_service
from app.mcp.upstream_mock import upstream_mcp_server
from app.models.entities import MCPTool
from app.gateway.approvals import approval_service, HIGH_RISK_LEVELS

# The authorization action is decided by the gateway's tool registry, never by the caller's
# arguments. Unknown tools default to "execute", which deny-by-default grants will not cover.
TOOL_ACTIONS: Dict[str, str] = {
    "read_document": "read",
    "search_knowledge_base": "search",
    "execute_analytics_query": "execute",
    "export_tenant_report": "export",
    "admin_override": "admin",
}

# Tools that return a list of resources rather than acting on one named resource. For these,
# a delegation's resource restriction is applied to the results instead of to an argument.
ENUMERATING_TOOLS = {"search_knowledge_base"}

class GatewayInterceptor:
    @staticmethod
    def _check_tool_registry(db: Session, tool_name: str) -> Tuple[Optional[str], Optional[str]]:
        tool = db.query(MCPTool).filter(MCPTool.name == tool_name).first()
        if tool is None:
            return "TOOL_NOT_REGISTERED", f"Tool '{tool_name}' is not in the registry"
        if not tool.is_enabled:
            return "TOOL_DISABLED", f"Tool '{tool_name}' is disabled"
        if not tool.is_approved():
            return ("TOOL_DEFINITION_UNAPPROVED",
                    f"Tool '{tool_name}' has a definition that was never approved or has changed since approval; "
                    "an administrator must re-approve it")
        return None, None

    def __init__(self):
        self.security = security_engine
        self.delegation = delegation_engine
        self.policy = policy_engine
        self.audit = audit_service
        self.upstream = upstream_mcp_server
        self.approvals = approval_service

    def process_tool_invocation(
        self,
        db: Session,
        tool_name: str,
        arguments: Dict[str, Any],
        identity_token: Optional[str] = None,
        delegation_token: Optional[str] = None,
        client_audience: Optional[str] = None,
        correlation_id: Optional[str] = None,
        approval_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Intercepts, authenticates, authorizes, and forwards MCP tool execution."""
        request_id = self.security.generate_id("req")
        corr_id = correlation_id or self.security.generate_id("corr")

        # Authorization action comes from the tool registry, not from caller-supplied arguments.
        requested_action = TOOL_ACTIONS.get(tool_name, "execute")

        resource_id = arguments.get("resource_id") or arguments.get("dataset_id")

        # -------------------------------------------------------------
        # STEP 1: Authentication Resolution (Identity Verification)
        # -------------------------------------------------------------
        if not identity_token:
            # Denied: Missing identity
            denial_msg = "No authenticated identity token supplied in transport context"
            self.audit.log_event(
                db=db,
                request_id=request_id,
                correlation_id=corr_id,
                tenant_id="unauthenticated",
                user_id=None,
                agent_id=None,
                parent_delegation_id=None,
                delegation_id=None,
                mcp_tool_name=tool_name,
                requested_action=requested_action,
                resource_id=resource_id,
                decision="DENY",
                denial_reason=denial_msg,
                attack_classification="missing_identity",
                execution_outcome="blocked"
            )
            return {
                "authorized": False,
                "decision": "DENY",
                "reason_code": "AUTHN_MISSING_IDENTITY",
                "message": denial_msg,
                "correlation_id": corr_id,
                "content": [{"type": "text", "text": f"AgentFence Access Denied: {denial_msg}"}]
            }

        id_valid, id_payload, id_msg = self.security.verify_identity_token(
            identity_token,
            expected_audience=client_audience
        )
        if not id_valid or not id_payload:
            self.audit.log_event(
                db=db,
                request_id=request_id,
                correlation_id=corr_id,
                tenant_id="invalid_token",
                user_id=None,
                agent_id=None,
                parent_delegation_id=None,
                delegation_id=None,
                mcp_tool_name=tool_name,
                requested_action=requested_action,
                resource_id=resource_id,
                decision="DENY",
                denial_reason=id_msg,
                attack_classification="missing_identity",
                execution_outcome="blocked"
            )
            return {
                "authorized": False,
                "decision": "DENY",
                "reason_code": "AUTHN_INVALID_IDENTITY_TOKEN",
                "message": id_msg,
                "correlation_id": corr_id,
                "content": [{"type": "text", "text": f"AgentFence Access Denied: {id_msg}"}]
            }

        # Authenticated principal claims
        tenant_id = id_payload["tid"]
        principal_id = id_payload["sub"]
        principal_type = id_payload.get("ptyp", "user")
        principal_role = id_payload.get("role", "user")
        acting_agent_id = id_payload.get("aid") or principal_id

        # -------------------------------------------------------------
        # STEP 1b: Tool registry gate. The tool must exist, be enabled, and match the definition
        # an administrator approved. Changed definitions (rug pulls, injected descriptions) stop here.
        # -------------------------------------------------------------
        registry_code, registry_msg = self._check_tool_registry(db, tool_name)
        if registry_code:
            self.audit.log_event(
                db=db,
                request_id=request_id,
                correlation_id=corr_id,
                tenant_id=tenant_id,
                user_id=principal_id if principal_type == "user" else None,
                agent_id=acting_agent_id,
                parent_delegation_id=None,
                delegation_id=None,
                mcp_tool_name=tool_name,
                requested_action=requested_action,
                resource_id=resource_id,
                decision="DENY",
                denial_reason=registry_msg,
                attack_classification="tool_definition_changed" if registry_code == "TOOL_DEFINITION_UNAPPROVED" else None,
                execution_outcome="blocked"
            )
            return {
                "authorized": False,
                "decision": "DENY",
                "reason_code": registry_code,
                "message": registry_msg,
                "correlation_id": corr_id,
                "content": [{"type": "text", "text": f"AgentFence Tool Denied [{registry_code}]: {registry_msg}"}]
            }

        # -------------------------------------------------------------
        # STEP 2: Delegation Verification (if delegation token provided or agent)
        # -------------------------------------------------------------
        delegation_payload = None
        delegation_id = None
        parent_del_id = None

        if delegation_token:
            del_valid, del_payload, del_code, del_msg = self.delegation.verify_active_delegation(
                db=db,
                delegation_token=delegation_token,
                expected_agent_id=acting_agent_id,
                expected_tool=tool_name,
                expected_action=requested_action,
                expected_resource=resource_id,
                expected_audience=client_audience,
                expected_tenant_id=tenant_id
            )

            # Map error code to attack classification
            attack_class = None
            if del_code == "DELEGATION_TENANT_MISMATCH":
                attack_class = "cross_tenant"
            elif del_code == "REPLAY_ATTACK_DETECTED":
                attack_class = "replay_attack"
            elif del_code == "DELEGATION_EXPIRED":
                attack_class = "expired_delegation"
            elif del_code == "DELEGATION_AUDIENCE_MISMATCH":
                attack_class = "audience_mismatch"
            elif del_code == "DELEGATION_TAMPERING_DETECTED":
                attack_class = "delegation_tampering"
            elif del_code == "EXCESSIVE_DELEGATION_DEPTH":
                attack_class = "excessive_depth"
            elif del_code == "UNAUTHORIZED_TOOL_EXECUTION":
                attack_class = "unauthorized_tool"
            elif del_code == "RESOURCE_ACCESS_RESTRICTED":
                attack_class = "privilege_escalation"

            if not del_valid:
                self.audit.log_event(
                    db=db,
                    request_id=request_id,
                    correlation_id=corr_id,
                    tenant_id=tenant_id,
                    user_id=del_payload.get("orig_uid") if del_payload else None,
                    agent_id=acting_agent_id,
                    parent_delegation_id=del_payload.get("pdel_id") if del_payload else None,
                    delegation_id=del_payload.get("del_id") if del_payload else None,
                    mcp_tool_name=tool_name,
                    requested_action=requested_action,
                    resource_id=resource_id,
                    decision="DENY",
                    denial_reason=del_msg,
                    attack_classification=attack_class,
                    execution_outcome="blocked"
                )
                return {
                    "authorized": False,
                    "decision": "DENY",
                    "reason_code": del_code,
                    "message": del_msg,
                    "correlation_id": corr_id,
                    "content": [{"type": "text", "text": f"AgentFence Delegation Denied [{del_code}]: {del_msg}"}]
                }

            delegation_payload = del_payload
            delegation_id = del_payload.get("del_id")
            parent_del_id = del_payload.get("pdel_id")

        def deny(reason_code: str, message: str, attack_class: Optional[str]) -> Dict[str, Any]:
            self.audit.log_event(
                db=db,
                request_id=request_id,
                correlation_id=corr_id,
                tenant_id=tenant_id,
                user_id=principal_id if principal_type == "user" else (delegation_payload.get("orig_uid") if delegation_payload else None),
                agent_id=acting_agent_id,
                parent_delegation_id=parent_del_id,
                delegation_id=delegation_id,
                mcp_tool_name=tool_name,
                requested_action=requested_action,
                resource_id=resource_id,
                decision="DENY",
                denial_reason=message,
                attack_classification=attack_class,
                execution_outcome="blocked"
            )
            return {
                "authorized": False,
                "decision": "DENY",
                "reason_code": reason_code,
                "message": message,
                "correlation_id": corr_id,
                "content": [{"type": "text", "text": f"AgentFence Policy Denied [{reason_code}]: {message}"}]
            }

        # Delegation resource restriction. Enumerating tools filter their results to the
        # permitted resources; other tools must name a resource so the restriction can apply.
        allowed_resources: Optional[List[str]] = None
        if delegation_payload is not None:
            restrictions = delegation_payload.get("resources") or []
            if restrictions and "*" not in restrictions:
                if tool_name in ENUMERATING_TOOLS:
                    allowed_resources = list(restrictions)
                elif not resource_id:
                    return deny("RESOURCE_ACCESS_RESTRICTED",
                                f"This delegation is limited to resources {restrictions}; the request must name one",
                                "privilege_escalation")

        # -------------------------------------------------------------
        # STEP 3: Policy Decision Engine (RBAC + ABAC + Tenant Isolation)
        # -------------------------------------------------------------
        policy_decision = self.policy.evaluate(
            db=db,
            principal_id=principal_id,
            principal_type=principal_type,
            principal_role=principal_role,
            acting_agent_id=acting_agent_id,
            tenant_id=tenant_id,
            tool_name=tool_name,
            requested_action=requested_action,
            resource_id=resource_id,
            delegation_payload=delegation_payload,
            correlation_id=corr_id
        )

        if policy_decision.decision != "ALLOW":
            attack_class = None
            if policy_decision.reason_code == "AUTHZ_CROSS_TENANT_VIOLATION":
                attack_class = "cross_tenant"
            elif policy_decision.reason_code == "AUTHZ_CONFUSED_DEPUTY_DETECTED":
                attack_class = "confused_deputy"

            self.audit.log_event(
                db=db,
                request_id=request_id,
                correlation_id=corr_id,
                tenant_id=tenant_id,
                user_id=principal_id if principal_type == "user" else (delegation_payload.get("orig_uid") if delegation_payload else None),
                agent_id=acting_agent_id,
                parent_delegation_id=parent_del_id,
                delegation_id=delegation_id,
                mcp_tool_name=tool_name,
                requested_action=requested_action,
                resource_id=resource_id,
                decision="DENY",
                denial_reason=policy_decision.explanation,
                attack_classification=attack_class,
                execution_outcome="blocked"
            )

            return {
                "authorized": False,
                "decision": "DENY",
                "reason_code": policy_decision.reason_code,
                "message": policy_decision.explanation,
                "matched_policy": policy_decision.matched_policy,
                "correlation_id": corr_id,
                "content": [{"type": "text", "text": f"AgentFence Policy Denied [{policy_decision.reason_code}]: {policy_decision.explanation}"}]
            }

        # Agents never act on their own authority: every agent call needs a delegation.
        if principal_type == "agent" and delegation_payload is None:
            return deny("AUTHZ_DELEGATION_REQUIRED", "Agent principals must present a delegation credential", None)

        # STEP 3b: Human approval for high-risk tools. This runs only after every policy and
        # delegation check has passed, so a pending request is created only for calls that
        # would otherwise be permitted, and an approval can never widen policy.
        tool_record = db.query(MCPTool).filter(MCPTool.name == tool_name).first()
        needs_approval = tool_record is not None and tool_record.risk_level in HIGH_RISK_LEVELS
        if needs_approval and not approval_id:
            pending = self.approvals.find_or_create_pending(
                db, tenant_id, tool_name, acting_agent_id, arguments)
            blocked = deny("APPROVAL_REQUIRED",
                           f"Tool '{tool_name}' is {tool_record.risk_level}-risk. "
                           f"An administrator must approve request '{pending.id}' before this call runs.",
                           None)
            blocked["approval_id"] = pending.id
            return blocked
        if needs_approval:
            ok, reason = self.approvals.validate(db, approval_id, tenant_id, tool_name,
                                                 acting_agent_id, arguments)
            if not ok:
                return deny("APPROVAL_INVALID", reason, None)

        # Single-use credentials are consumed only now, after every check has passed.
        # The conditional UPDATE makes concurrent requests with the same token race safely.
        if delegation_payload is not None and not self.delegation.consume_single_use(db, delegation_id):
            return deny("REPLAY_ATTACK_DETECTED",
                        f"Single-use delegation '{delegation_id}' has already been consumed",
                        "replay_attack")

        # The approval is spent only after the credential is spent, so a failed check never uses it.
        if needs_approval and not self.approvals.consume(db, approval_id):
            return deny("APPROVAL_INVALID",
                        f"Approval '{approval_id}' was already used by a concurrent request",
                        "approval_replay")

        # -------------------------------------------------------------
        # STEP 4: Forward to Upstream MCP Tool Execution (Only When Authorized)
        # -------------------------------------------------------------
        execution_result = self.upstream.execute_tool(
            db=db,
            tool_name=tool_name,
            arguments=arguments,
            tenant_id=tenant_id,
            allowed_resources=allowed_resources
        )

        outcome = "success" if not execution_result.get("isError") else "error"

        # Log authorized audit event
        self.audit.log_event(
            db=db,
            request_id=request_id,
            correlation_id=corr_id,
            tenant_id=tenant_id,
            user_id=principal_id if principal_type == "user" else (delegation_payload.get("orig_uid") if delegation_payload else None),
            agent_id=acting_agent_id,
            parent_delegation_id=parent_del_id,
            delegation_id=delegation_id,
            mcp_tool_name=tool_name,
            requested_action=requested_action,
            resource_id=resource_id,
            decision="ALLOW",
            denial_reason=None,
            attack_classification=None,
            execution_outcome=outcome
        )

        return {
            "authorized": True,
            "decision": "ALLOW",
            "reason_code": policy_decision.reason_code,
            "matched_policy": policy_decision.matched_policy,
            "correlation_id": corr_id,
            "result": execution_result
        }

gateway_interceptor = GatewayInterceptor()
