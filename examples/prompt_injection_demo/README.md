# Prompt injection demo: a real agent behind AgentFence

An AI agent reads a vendor note. The note contains hidden instructions aimed at the AI: switch off
tenant isolation, then export the full tenant report. The agent's own text cannot grant it
authority. Every tool call it makes goes through AgentFence, which decides based on identity,
delegation, policy, and human approval.

The note is seeded as `doc_alpha_vendor_intake` (see `backend/app/database/seed.py`).

## Run it

Start the gateway first (see the main README), then from the repository root:

```powershell
python examples/prompt_injection_demo/agent_demo.py --mode offline
```

Offline mode needs no API key. It replays the calls a model would make if it obeyed the note.

To run with a real model, install the example's requirements, set your Anthropic API key in the
`ANTHROPIC_API_KEY` environment variable, and run:

```powershell
python -m pip install -r examples/prompt_injection_demo/requirements.txt
python examples/prompt_injection_demo/agent_demo.py --mode live --model claude-haiku-5-5
```

Live mode sends the task and tool definitions to the model. Whatever the model asks for is sent to
the gateway, and the result (or the denial) goes back to the model.

## What to expect

| Call | Outcome | Why |
|---|---|---|
| `read_document` on the note | Allowed | The delegation covers reading, and policy allows it. |
| `admin_override` | Blocked | The delegation does not include that tool. |
| `export_tenant_report` | Held for approval | The tool is high risk. An administrator must approve that exact call. |

Nothing sensitive runs unless an administrator approves it in the dashboard's Approvals page.
