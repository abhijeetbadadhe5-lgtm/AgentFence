# Design decisions

This records the main choices behind AgentFence, why each was made, and what it costs. Each entry
names the code that implements it. For how the pieces fit together, read
[ARCHITECTURE.md](ARCHITECTURE.md).

---

## 1. Deny by default

**Decision.** If no active policy explicitly allows a call, it is refused with
`AUTHZ_NO_MATCHING_ALLOW_POLICY`. An explicit DENY policy always wins, regardless of priority.

**Why.** An agent can be talked into asking for anything. The safe default is that unknown
requests fail, so a missing rule causes a refusal rather than an accident.

**Alternative rejected.** Allow by default and block known-bad patterns. A new tool or a new
phrasing would be permitted until someone noticed.

**Cost.** Every new tool needs a policy before it works. The Policy Decision Simulator in the
dashboard lets you test a rule before relying on it.

*Implemented in* `backend/app/policies/engine.py`.

---

## 2. Authority comes from the registry, not from the request

**Decision.** The action a call needs (`read`, `search`, `execute`, `export`, `admin`) is looked up
from the server's tool registry. Any action label in the request is ignored.

**Why.** If the caller says which action it is taking, a caller with a read-only grant could label
an export as a read. The gateway should decide what a tool does, not the request.

**Alternative rejected.** Trust the `action` field in the request. This was a real flaw in the
original code and was fixed in the P0 round.

*Implemented in* `TOOL_ACTIONS` in `backend/app/gateway/interceptor.py`.

---

## 3. Delegations can only narrow

**Decision.** A child delegation must not be broader than its parent in tenant, tools, actions,
resources, or expiry. Depth is capped (default 3).

**Why.** Delegation is how an agent passes work to a sub-agent. Without this rule, a sub-agent could
grant itself more than it was given, and the chain would stop meaning anything.

**Alternative rejected.** Check only at the final call. That lets a broad credential be issued
upstream and used later, after the original grant was meant to be limited.

**Cost.** Sub-agents can never be given more than their parent holds. That is the intent, but it
means a root administrator has to grant broadly enough for the whole chain.

*Implemented in* `backend/app/delegation/engine.py`: `validate_permission_attenuation` runs inside
`create_delegation` whenever a parent is given.

---

## 4. Both layers must allow the call

**Decision.** A call needs a valid delegation and an allowing policy. Each is checked separately,
and failing either refuses the call.

**Why.** The delegation says what a human has handed to the agent. The policy says what the agent
may do at all. Either one alone is too weak: a delegation can be issued too broadly, and a policy
applies to every agent with that role.

**Consequence.** The two can disagree, and that is a feature. During testing, a delegation covering
one document and a policy covering another produced a refusal, which is correct. The
demonstration's first version made exactly that mistake.

*Implemented in* `backend/app/gateway/interceptor.py`, steps 2 and 3.

---

## 5. Single-use credentials are spent last

**Decision.** A single-use delegation is consumed only after every other check has passed. The
consumption is one conditional database update, so two concurrent requests cannot both win.

**Why.** If a credential is spent at the start, any refused request burns it. An attacker could
then use a rejected call to exhaust a grant someone else needed. Spending it last means only a call
that will actually run consumes it.

**Alternative rejected.** An in-memory replay list. It does not survive a restart and does not work
across processes.

*Implemented in* `DelegationEngine.consume_single_use` in
`backend/app/delegation/engine.py`.

---

## 6. Audit records are chained and keyed outside the database

**Decision.** Each audit record stores the previous record's hash and an HMAC over every field.
The HMAC key comes from configuration, not from the database.

**Why.** Someone who can write to the table can rewrite rows, but cannot recompute a valid chain
without the key. The check lets an operator confirm the history has not been edited.

**Limit, stated plainly.** Deleting the newest records leaves a shorter, still-valid chain. Catching
that needs the chain head published somewhere the database writer cannot reach. The verification
endpoint returns the head so an operator can do that.

*Implemented in* `backend/app/audit/service.py` and `SecurityEngine.calculate_audit_hash`.

---

## 7. Changed tools are refused until re-approved

**Decision.** Each tool's approved definition is stored as a fingerprint. If its name, description,
schema, risk, or endpoint changes, the tool is hidden from the tool list and refused with
`TOOL_DEFINITION_UNAPPROVED`, until an administrator approves it again.

**Why.** An agent decides whether to use a tool partly from its description. A description that
changes quietly is a way to change the agent's behavior, including by injecting instructions. This
is sometimes called a rug pull.

*Implemented in* `MCPTool.current_fingerprint` in `backend/app/models/entities.py` and
`_check_tool_registry` in the interceptor.

---

## 8. High-risk calls wait for a human, bound to the exact call

**Decision.** A call to a high-risk or critical tool is held after all policy and delegation checks
have passed. An administrator then approves or denies that specific request. The approval is bound
to:

- the tenant,
- the tool,
- the acting principal,
- a SHA-256 digest of the exact arguments.

An approval expires after 30 minutes and can be used once.

**Why.** Some actions should not be left to an agent's judgment, even when policy allows them. The
binding stops an approval for one request from being reused for a different one. Changing the
arguments changes the digest, so the approval no longer matches.

**Ordering.** The approval gate runs after policy, so an approval can never widen what policy
allows. A pending request is created only for a call that would otherwise have run, so the queue
cannot be filled with calls that were never permitted.

**Cost.** A human has to be in the loop, which slows that tool down. That is the point of marking
a tool high risk.

*Implemented in* `backend/app/gateway/approvals.py` and step 3b of the interceptor.

---

## 9. Tenants are checked at every hop

**Decision.** A call is refused if the identity's tenant, the delegation's tenant, the resource's
tenant, or the policy's tenant disagrees. Management APIs return only the caller's tenant.

**Why.** Multi-tenant leaks usually happen where one check is missing. Checking at each hop means a
gap in one place does not expose another tenant's data.

*Implemented in* `backend/app/delegation/engine.py`, `backend/app/policies/engine.py`, and
`require_tenant_admin` in `backend/app/api/routes.py`.

---

## 10. Sign-in is throttled in memory, for now

**Decision.** Failed sign-ins are counted per client and account over a 15-minute window. After five
failures the client gets a 429 with `Retry-After`.

**Why.** Password guessing is the cheapest attack on an agent gateway. A simple throttle stops it
without new infrastructure.

**Trade-off.** The counters live in one process's memory, so a restart clears them and several
workers each keep their own. Production needs a shared store such as Redis.

*Implemented in* `backend/app/core/ratelimit.py`.

---

## 11. SQLite and an in-process upstream, deliberately

**Decision.** The database is SQLite, and the upstream tools run inside the same process.

**Why.** Someone should be able to clone the repository and run the whole system with no setup. The
security logic is the same whichever database or transport sits underneath.

**Trade-off.** Concurrency is limited, and the upstream does not exercise a real network protocol.
The roadmap lists both as the next infrastructure steps.

---

## Things deliberately not built

- **An external identity provider.** Identity tokens are issued locally with a symmetric key. Real
  deployments need OAuth 2.1 with an external authorization server, as the MCP specification
  describes.
- **Asymmetric signing.** HS256 means every verifier can also mint tokens. Moving to published
  public keys is on the roadmap.
- **Rate limiting beyond sign-in.** Tool calls are not rate-limited. A flood of valid calls is not
  stopped.
