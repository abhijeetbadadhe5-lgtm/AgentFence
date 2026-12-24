"""Human approval for high-risk tool calls.

A call to a high-risk tool is allowed to run only when an administrator has approved that exact
call. The approval is bound to:

- the tenant,
- the tool name,
- the acting principal (the agent, or the user when no agent acts),
- a digest of the exact arguments, so the arguments cannot be swapped after approval.

Approvals expire after APPROVAL_TTL and can be used once. The gateway checks them only after every
policy and delegation check has passed, so an approval never widens what policy permits."""
import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Tuple

from sqlalchemy.orm import Session

from app.models.entities import ApprovalRequest, utcnow

HIGH_RISK_LEVELS = frozenset({"high", "critical"})
APPROVAL_TTL = timedelta(minutes=30)


def arguments_digest(arguments: Dict[str, Any]) -> str:
    canonical = json.dumps(arguments or {}, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    """SQLite returns naive datetimes; treat them as UTC."""
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


class ApprovalService:
    def find_or_create_pending(self, db: Session, tenant_id: str, tool_name: str,
                               principal_id: str, arguments: Dict[str, Any]) -> ApprovalRequest:
        """Return an existing live pending request for the same call, or create one.

        Reusing the pending request stops a retrying agent from filling the queue."""
        digest = arguments_digest(arguments)
        now = utcnow()
        existing = (db.query(ApprovalRequest)
                    .filter(ApprovalRequest.tenant_id == tenant_id,
                            ApprovalRequest.tool_name == tool_name,
                            ApprovalRequest.principal_id == principal_id,
                            ApprovalRequest.arguments_digest == digest,
                            ApprovalRequest.status == "pending")
                    .order_by(ApprovalRequest.requested_at.desc())
                    .all())
        for req in existing:
            if _aware(req.expires_at) > now:
                return req

        req = ApprovalRequest(
            id=f"appr_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            tool_name=tool_name,
            principal_id=principal_id,
            arguments_digest=digest,
            status="pending",
            requested_at=now,
            expires_at=now + APPROVAL_TTL,
        )
        db.add(req)
        db.flush()
        return req

    def validate(self, db: Session, approval_id: str, tenant_id: str, tool_name: str,
                 principal_id: str, arguments: Dict[str, Any]) -> Tuple[bool, str]:
        """Check an approval without consuming it."""
        req = db.query(ApprovalRequest).filter(ApprovalRequest.id == approval_id).first()
        if req is None:
            return False, f"Approval '{approval_id}' does not exist"
        if req.tenant_id != tenant_id:
            return False, "Approval belongs to a different tenant"
        if req.status != "approved":
            return False, f"Approval '{approval_id}' is {req.status}, not approved"
        if req.tool_name != tool_name:
            return False, "Approval was granted for a different tool"
        if req.principal_id != principal_id:
            return False, "Approval was granted to a different principal"
        if req.arguments_digest != arguments_digest(arguments):
            return False, "Arguments differ from the approved call"
        if _aware(req.expires_at) <= utcnow():
            return False, f"Approval '{approval_id}' has expired"
        return True, "ok"

    def consume(self, db: Session, approval_id: str) -> bool:
        """Mark an approval used. The conditional UPDATE makes concurrent use race safely."""
        updated = (db.query(ApprovalRequest)
                   .filter(ApprovalRequest.id == approval_id, ApprovalRequest.status == "approved")
                   .update({"status": "used", "used_at": utcnow()}, synchronize_session=False))
        return updated == 1

    def decide(self, db: Session, approval_id: str, tenant_id: str, decided_by: str,
               approve: bool) -> Tuple[Optional[ApprovalRequest], Optional[str]]:
        req = db.query(ApprovalRequest).filter(ApprovalRequest.id == approval_id,
                                               ApprovalRequest.tenant_id == tenant_id).first()
        if req is None:
            return None, "Approval not found"
        if req.status != "pending":
            return None, f"Approval is already {req.status}"
        if _aware(req.expires_at) <= utcnow():
            req.status = "expired"
            return None, "Approval has expired"
        req.status = "approved" if approve else "denied"
        req.decided_at = utcnow()
        req.decided_by = decided_by
        return req, None


approval_service = ApprovalService()
