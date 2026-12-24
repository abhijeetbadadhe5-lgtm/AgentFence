"""Record the approval flow in the dashboard and save it as an animated GIF for the README.

Needs a running gateway with the built dashboard, Playwright, and Pillow:

    python -m pip install playwright pillow httpx
    python -m playwright install chromium
    python scripts/make_demo_gif.py --url http://127.0.0.1:8080

Writes docs/screenshots/approval-flow.gif. The script creates one pending approval, approves it
through the Approvals page, and then runs the agent's retry so the flow ends on a completed call."""
import argparse
import io
from pathlib import Path

import httpx
from PIL import Image
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "screenshots" / "approval-flow.gif"
ARGS = {"report_format": "json"}


def create_pending(url):
    c = httpx.Client(base_url=url, timeout=10)
    admin = {"Authorization": "Bearer " + c.post("/api/v1/auth/login", json={
        "username": "alpha_admin", "password": "Password123!"}).json()["access_token"]}
    agent = {"Authorization": "Bearer " + c.post("/api/v1/auth/login", json={
        "agent_id": "agent_alpha_primary", "agent_secret": "AgentSecret-Dev-123!"}).json()["access_token"]}
    token = c.post("/api/v1/delegations", headers=admin, json={
        "delegating_agent_id": "usr_alpha_admin", "receiving_agent_id": "agent_alpha_primary",
        "permitted_tools": ["export_tenant_report"], "permitted_actions": ["export"],
        "resource_restrictions": [], "duration_minutes": 30}).json()["signature"]
    held = c.post("/mcp/v1/call", headers={**agent, "X-Delegation-Token": token},
                  json={"tool_name": "export_tenant_report", "arguments": ARGS}).json()
    return c, agent, token, held["approval_id"]


def shot(page):
    return Image.open(io.BytesIO(page.screenshot())).convert("RGB")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:8080")
    args = parser.parse_args()

    client, agent, token, approval_id = create_pending(args.url)
    frames = []

    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1280, "height": 800})
        page.goto(args.url)
        page.locator("input[autocomplete='username']").fill("alpha_admin")
        page.locator("input[autocomplete='current-password']").fill("Password123!")
        page.get_by_role("button", name="Sign in").click()
        page.locator(".sidebar .nav-item").first.wait_for(timeout=10000)

        page.get_by_text("Approvals", exact=True).click()
        page.get_by_text(approval_id).wait_for(timeout=10000)
        frames.append(shot(page))

        row = page.locator("tr", has_text=approval_id)
        row.get_by_role("button", name="Approve").click()
        page.get_by_text("approved.").wait_for(timeout=10000)
        frames.append(shot(page))
        browser.close()

    retry = client.post("/mcp/v1/call", headers={**agent, "X-Delegation-Token": token,
                                                 "X-Approval-Id": approval_id},
                        json={"tool_name": "export_tenant_report", "arguments": ARGS})
    print(f"Agent retry after approval: HTTP {retry.status_code}, authorized={retry.json().get('authorized')}")

    OUT.parent.mkdir(parents=True, exist_ok=True)
    frames[0].save(OUT, save_all=True, append_images=frames[1:], duration=3000, loop=0)
    print(f"Wrote {OUT}")


if __name__ == "__main__":
    main()
