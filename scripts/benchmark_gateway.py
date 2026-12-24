"""Measure what the gateway's checks cost per request, against a running local server.

Run the server first (see the README), then from the repository root:

    python scripts/benchmark_gateway.py --url http://127.0.0.1:8080 --requests 300

It writes docs/BENCHMARKS.md. The numbers depend on the machine, so compare runs on the same
machine rather than across machines. Each scenario sends the same request repeatedly, and the
first few requests are discarded as warm-up."""
import argparse
import datetime as dt
import statistics
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
PASSWORD = "Password123!"
AGENT_SECRET = "AgentSecret-Dev-123!"


def percentile(samples, pct):
    ordered = sorted(samples)
    k = max(0, min(len(ordered) - 1, round(pct / 100 * (len(ordered) - 1))))
    return ordered[k]


def timed(client, method, path, **kwargs):
    start = time.perf_counter()
    response = client.request(method, path, **kwargs)
    return (time.perf_counter() - start) * 1000, response.status_code


def run_scenario(name, client, method, path, requests, warmup, **kwargs):
    for _ in range(warmup):
        timed(client, method, path, **kwargs)
    samples, codes = [], set()
    for _ in range(requests):
        elapsed, code = timed(client, method, path, **kwargs)
        samples.append(elapsed)
        codes.add(code)
    return {
        "name": name,
        "n": len(samples),
        "p50": percentile(samples, 50),
        "p95": percentile(samples, 95),
        "p99": percentile(samples, 99),
        "mean": statistics.fmean(samples),
        "status_codes": sorted(codes),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:8080")
    parser.add_argument("--requests", type=int, default=300)
    parser.add_argument("--warmup", type=int, default=20)
    args = parser.parse_args()

    client = httpx.Client(base_url=args.url, timeout=10)
    admin = client.post("/api/v1/auth/login", json={"username": "alpha_admin", "password": PASSWORD}).json()
    agent = client.post("/api/v1/auth/login",
                        json={"agent_id": "agent_alpha_research", "agent_secret": AGENT_SECRET}).json()
    admin_h = {"Authorization": f"Bearer {admin['access_token']}"}
    agent_h = {"Authorization": f"Bearer {agent['access_token']}"}

    grant = client.post("/api/v1/delegations", headers=admin_h, json={
        "delegating_agent_id": "usr_alpha_admin",
        "receiving_agent_id": "agent_alpha_research",
        "permitted_tools": ["read_document"],
        "permitted_actions": ["read"],
        "resource_restrictions": ["doc_alpha_radar"],
        "duration_minutes": 60,
    }).json()
    token = grant["signature"]

    call_body = {"tool_name": "read_document", "arguments": {"resource_id": "doc_alpha_radar"}}
    results = [
        run_scenario("Health check (no gateway checks)", client, "GET", "/api/v1/health",
                     args.requests, args.warmup),
        run_scenario("Allowed tool call (full pipeline)", client, "POST", "/mcp/v1/call",
                     args.requests, args.warmup,
                     headers={**agent_h, "X-Delegation-Token": token}, json=call_body),
        run_scenario("Denied: no delegation (stops at step 2)", client, "POST", "/mcp/v1/call",
                     args.requests, args.warmup, headers=agent_h, json=call_body),
        run_scenario("Denied: resource outside delegation (step 2b)", client, "POST", "/mcp/v1/call",
                     args.requests, args.warmup,
                     headers={**agent_h, "X-Delegation-Token": token},
                     json={"tool_name": "read_document", "arguments": {"resource_id": "doc_alpha_falcon"}}),
        run_scenario("Tool list (JSON-RPC)", client, "POST", "/mcp/v1/jsonrpc",
                     args.requests, args.warmup, headers=agent_h,
                     json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    ]

    baseline = results[0]["p50"]
    stamp = dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")
    lines = [
        "# Gateway latency",
        "",
        f"Measured {stamp} against `{args.url}` with {args.requests} requests per scenario "
        f"after {args.warmup} warm-up requests. Each request goes over HTTP to the local server, so "
        "the figures include loopback networking and JSON handling.",
        "",
        "Results depend on the machine and on whatever else is running. Compare runs on the same "
        "machine. Re-run with `python scripts/benchmark_gateway.py` to refresh.",
        "",
        "| Scenario | p50 (ms) | p95 (ms) | p99 (ms) | Mean (ms) | Added p50 vs health (ms) | HTTP codes |",
        "|---|---:|---:|---:|---:|---:|---|",
    ]
    for r in results:
        added = r["p50"] - baseline
        lines.append(f"| {r['name']} | {r['p50']:.2f} | {r['p95']:.2f} | {r['p99']:.2f} | "
                     f"{r['mean']:.2f} | {added:+.2f} | {', '.join(map(str, r['status_codes']))} |")
    lines += [
        "",
        "How to read it: the health row is the cost of the HTTP round trip alone. The difference "
        "for the allowed call is the cost of authentication, delegation verification, policy "
        "evaluation, the audit write, and the mock upstream tool.",
        "",
        "Caveats:",
        "",
        "- Single process on a development laptop, with the benchmark, the server, and other "
        "applications sharing the CPU. The p95 and p99 columns are noisy for that reason.",
        "- Every gateway call writes one audit row to SQLite inside the same request. Disk sync "
        "time on the machine shows up in the tail latency.",
        "- The figures are not a capacity claim. They show the relative cost of each check, "
        "not how many requests per second the gateway can serve.",
        "",
    ]
    out = ROOT / "docs" / "BENCHMARKS.md"
    out.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    print(f"\nWrote {out}")


if __name__ == "__main__":
    main()
