"""
MCP Cloud Security Scanner — interactive CLI client.
"""

import json
import os
import sys
from typing import Any

import itertools
import threading
import time

import requests
from agent import AgentContext, extract_intent, friendly_region_prompt, generate_natural_response

# ---------------------------------------------------------------------------
# Session context  (single instance for the full CLI session)
# ---------------------------------------------------------------------------

_ctx = AgentContext()

SCAN_TIMEOUT = 120   # seconds — long enough for large environments

BASE_URL = os.getenv("MCP_SERVER_URL", "http://127.0.0.1:8000")
_api_key = os.getenv("ADMIN_KEY", "admin-key")
if _api_key == "admin-key":
    import warnings
    warnings.warn("ADMIN_KEY env var not set — using insecure default. Set it before use.", stacklevel=2)
HEADERS = {"x-api-key": _api_key, "Content-Type": "application/json"}
TIMEOUT = 30          # default for lightweight calls (listings, findings)

# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

def _post(path: str, payload: dict | None = None, timeout: int = TIMEOUT) -> dict | None:
    try:
        resp = requests.post(
            f"{BASE_URL}{path}",
            json=payload or {},
            headers=HEADERS,
            timeout=timeout,
        )
        data = resp.json()
        if resp.status_code != 200:
            _print_error(f"HTTP {resp.status_code}: {data.get('detail', resp.text)}")
            return None
        if "error" in data:
            _print_error(data["error"])
            return None
        return data
    except requests.exceptions.Timeout:
        print("\n  ⚠️  Scan is taking longer than expected. Still processing on server...")
        return None
    except requests.exceptions.ConnectionError:
        _print_error("Cannot reach the MCP server. Is it running on port 8000?")
        return None
    except Exception as e:
        _print_error(str(e))
        return None


def _get(path: str, params: dict | None = None, timeout: int = TIMEOUT) -> dict | None:
    try:
        resp = requests.get(
            f"{BASE_URL}{path}",
            params=params or {},
            headers=HEADERS,
            timeout=timeout,
        )
        data = resp.json()
        if resp.status_code != 200:
            _print_error(f"HTTP {resp.status_code}: {data.get('detail', resp.text)}")
            return None
        if "error" in data:
            _print_error(data["error"])
            return None
        return data
    except requests.exceptions.Timeout:
        print("\n  ⚠️  Request timed out. The server may still be processing.")
        return None
    except requests.exceptions.ConnectionError:
        _print_error("Cannot reach the MCP server. Is it running on port 8000?")
        return None
    except Exception as e:
        _print_error(str(e))
        return None

# ---------------------------------------------------------------------------
# Display helpers
# ---------------------------------------------------------------------------

def _section(title: str) -> None:
    width = max(len(title) + 4, 40)
    print(f"\n{'=' * width}")
    print(f"  {title}")
    print(f"{'=' * width}")


def _print_error(msg: str) -> None:
    print(f"\n  [ERROR] {msg}")


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2, default=str))


_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

_SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🟢",
}

_FINDINGS_DISPLAY_LIMIT = 20


def _sev_label(sev: str) -> str:
    return f"{_SEVERITY_EMOJI.get(sev, '⚪')} {sev}"


def _print_findings(findings: list[dict]) -> None:
    if not findings:
        print("  No findings.")
        return

    sorted_findings = sorted(
        findings,
        key=lambda f: _SEVERITY_ORDER.get(f.get("severity", "LOW"), 9),
    )

    displayed = sorted_findings[:_FINDINGS_DISPLAY_LIMIT]
    skipped = len(sorted_findings) - len(displayed)

    for i, f in enumerate(displayed, start=1):
        sev      = f.get("severity", "?")
        resource = f.get("resource", "?")
        issue    = f.get("issue", "?")
        details  = f.get("details", {})
        print(f"\n  [{i}] {_sev_label(sev):<20}  {resource}")
        print(f"       Issue   : {issue}")
        if details:
            print(f"       Details : {json.dumps(details, default=str)}")

    if skipped:
        print(f"\n  … and {skipped} more finding(s) not shown. Use 'get findings' to review all.")

# ---------------------------------------------------------------------------
# Progress spinner
# ---------------------------------------------------------------------------

class _Spinner:
    """Lightweight dot-spinner that runs on a daemon thread."""

    def __init__(self, message: str) -> None:
        self._message = message
        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._spin, daemon=True)

    def _spin(self) -> None:
        frames = itertools.cycle(["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"])
        while not self._stop_event.is_set():
            frame = next(frames)
            sys.stdout.write(f"\r  {frame}  {self._message}")
            sys.stdout.flush()
            time.sleep(0.12)

    def start(self) -> None:
        self._thread.start()

    def stop(self, final: str = "✅ Scan completed") -> None:
        self._stop_event.set()
        self._thread.join()
        sys.stdout.write(f"\r  {final:<60}\n")
        sys.stdout.flush()


def _scan_post(path: str, payload: dict, label: str) -> dict | None:
    """
    POST a scan request with SCAN_TIMEOUT, spinner, and completion message.
    Drop-in replacement for bare _post() calls inside scan workflows.
    """
    print(f"\n  ⏳ Scanning in progress... this may take 30–60 seconds depending on resources.")
    spinner = _Spinner(label)
    spinner.start()
    result = _post(path, payload, timeout=SCAN_TIMEOUT)
    spinner.stop("✅ Scan completed" if result else "❌ Scan failed or timed out")
    return result

# ---------------------------------------------------------------------------
# Input helpers
# ---------------------------------------------------------------------------

def _prompt(msg: str) -> str:
    try:
        return input(f"\n  {msg} ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        sys.exit(0)


def select_region(friendly: bool = False) -> str | None:
    """
    Prompt the user for an AWS region.

    When *friendly* is True (agent-driven flows), the prompt is conversational
    and the current session region is offered as a default.
    """
    if friendly:
        msg = friendly_region_prompt(_ctx)
        answer = _prompt(msg)
        if not answer and _ctx.region:
            return _ctx.region          # accepted the default
        if answer:
            return answer
        print("  Region cannot be empty.")
        return select_region(friendly=True)

    while True:
        region = _prompt("Enter AWS region (e.g. ap-south-1):")
        if region:
            return region
        print("  Region cannot be empty.")


def select_from_list(items: list[str], noun: str) -> list[str] | None:
    """
    Display a numbered list and return selected items.

    Input formats accepted:
      0        → all items
      3        → single item at index 3
      1,2,4    → multiple items
    """
    if not items:
        print(f"  No {noun}s found.")
        return None

    print()
    for i, name in enumerate(items, start=1):
        print(f"    {i}. {name}")

    while True:
        raw = _prompt(f"Select {noun} number (0 = all, or comma-separated list):")
        if not raw:
            continue

        if raw == "0":
            return items  # all

        try:
            indices = [int(x.strip()) for x in raw.split(",")]
        except ValueError:
            print("  Invalid input — enter a number or comma-separated numbers.")
            continue

        out_of_range = [i for i in indices if i < 1 or i > len(items)]
        if out_of_range:
            print(f"  Out of range: {out_of_range}. Valid range: 1–{len(items)}.")
            continue

        return [items[i - 1] for i in indices]

# ---------------------------------------------------------------------------
# Scan workflows
# ---------------------------------------------------------------------------

def run_ecr_scan() -> None:
    region = select_region()
    if not region:
        return

    _section("Fetching ECR repositories …")
    repo_data = _post("/tools/list_ecr_repos")
    if not repo_data:
        return

    repos: list[str] = repo_data.get("repositories", [])
    if not repos:
        print("  No ECR repositories found in this account.")
        return

    print(f"  Found {len(repos)} repository(ies).")
    selected = select_from_list(repos, "repository")
    if not selected:
        return

    scan_all = len(selected) == len(repos)

    for repo in selected:
        _section(f"Scanning ECR: {repo}")
        payload: dict = {"region": region}
        if not scan_all or len(repos) == 1:
            payload["repository_name"] = repo

        result = _scan_post("/tools/scan_ecr_security", payload, f"Scanning ECR: {repo}")
        if not result:
            continue

        _display_scan_result(result, service="ecr", region=region)


def run_s3_scan() -> None:
    region = select_region()
    if not region:
        return

    _section("Scanning S3 buckets …")
    result = _scan_post("/tools/scan_s3_security", {"region": region}, "Scanning S3 buckets")
    if not result:
        return

    _display_scan_result(result, service="s3", region=region)


def run_ec2_scan() -> None:
    region = select_region()
    if not region:
        return

    _section("Scanning EC2 security …")
    result = _scan_post("/tools/scan_ec2_security", {"region": region}, "Scanning EC2 instances")
    if not result:
        return

    _display_scan_result(result, service="ec2", region=region)


def _display_scan_result(result: dict, service: str = "", region: str = "") -> None:
    scan_id  = result.get("scan_id", "")
    summary  = result.get("summary", {})
    risk     = result.get("risk", {})
    insights = result.get("insights", {})

    # ------------------------------------------------------------------ #
    # SCAN SUMMARY
    # ------------------------------------------------------------------ #
    _section("SCAN SUMMARY")
    if scan_id:
        print(f"  Scan ID  : {scan_id}")
    if service:
        print(f"  Service  : {service.upper()}")
    if region:
        print(f"  Region   : {region}")

    risk_level = risk.get("risk_level", "")
    if risk_level:
        print(f"  Risk Level: {_sev_label(risk_level)}")

    total = summary.get("total_findings", 0)
    print(f"  Total Findings: {total}")

    errors = summary.get("errors", [])
    if errors:
        print(f"  Errors   : {len(errors)} (see scan detail for list)")

    # ------------------------------------------------------------------ #
    # TOP ISSUES
    # ------------------------------------------------------------------ #
    top_issues: list[str] = insights.get("top_issues", [])
    if top_issues:
        _section("TOP ISSUES")
        for issue in top_issues:
            print(f"  • {issue}")

    # ------------------------------------------------------------------ #
    # SEVERITY BREAKDOWN
    # ------------------------------------------------------------------ #
    breakdown: dict = risk.get("score_breakdown", {})
    if not breakdown:
        # fall back to whatever key the service uses
        breakdown = summary.get("severity_counts") or summary.get("severity_summary", {})

    if breakdown:
        _section("SEVERITY BREAKDOWN")
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            count = breakdown.get(sev, 0)
            bar = "█" * min(count, 30)
            print(f"  {_sev_label(sev):<22}  {count:>4}  {bar}")

    # ------------------------------------------------------------------ #
    # FINDINGS
    # ------------------------------------------------------------------ #
    if not scan_id:
        return

    detail = _get("/tools/get_finding_detail", {"scan_id": scan_id})
    if not detail:
        return

    findings: list[dict] = detail.get("findings", [])
    _section(f"FINDINGS  ({len(findings)} total, showing up to {_FINDINGS_DISPLAY_LIMIT})")
    _print_findings(findings)

# ---------------------------------------------------------------------------
# get findings workflow
# ---------------------------------------------------------------------------

def show_findings() -> None:
    _section("All Scans")
    data = _get("/tools/get_findings")
    if not data:
        return

    scans: list[dict] = data.get("scans", [])
    if not scans:
        print("  No scans recorded yet.")
        return

    for s in scans:
        print(
            f"\n  scan_id : {s.get('scan_id')}"
            f"\n  service : {s.get('service')}   region: {s.get('region')}"
            f"\n  scanned : {s.get('scanned_at')}"
            f"\n  summary : {json.dumps(s.get('summary', {}), default=str)}"
            f"\n  {'-' * 60}"
        )

    raw = _prompt("Enter scan_id for full details (or press Enter to skip):")
    if not raw:
        return

    detail = _get("/tools/get_finding_detail", {"scan_id": raw})
    if not detail:
        return

    findings = detail.get("findings", [])
    _section(f"FINDINGS  ({len(findings)} total)")
    _print_findings(findings)

# ---------------------------------------------------------------------------
# Natural response printer
# ---------------------------------------------------------------------------

def _print_natural_response(result: dict, service: str, region: str) -> None:
    """Print the one/two-sentence AI summary, then offer to show detailed findings."""
    risk_level    = result.get("risk", {}).get("risk_level", "LOW")
    total         = result.get("summary", {}).get("total_findings", 0)
    top_issues    = result.get("insights", {}).get("top_issues", [])
    msg = generate_natural_response(service, region, risk_level, total, top_issues)
    print(f"\n  💬 {msg}")

    if total > 0:
        answer = _prompt("Do you want me to show the detailed findings? (yes/no)")
        if answer.lower() in {"yes", "y"}:
            scan_id = result.get("scan_id", "")
            if scan_id:
                detail = _get("/tools/get_finding_detail", {"scan_id": scan_id})
                if detail:
                    findings = detail.get("findings", [])
                    _section(f"FINDINGS  ({len(findings)} total, showing up to {_FINDINGS_DISPLAY_LIMIT})")
                    _print_findings(findings)


# ---------------------------------------------------------------------------
# Agent-driven query handler
# ---------------------------------------------------------------------------

_TOOL_TO_RUNNER = {
    "scan_ecr_security": "ecr",
    "scan_s3_security":  "s3",
    "scan_ec2_security": "ec2",
}


def handle_agent_query(user_input: str) -> bool:
    """
    Attempt to fulfil *user_input* via the AI agent layer.

    Returns True  → agent handled it (whether successfully or not).
    Returns False → agent unavailable / intent unrecognised; fall back to CLI.
    """
    intent = extract_intent(user_input, _ctx)
    if intent is None:
        return False  # Ollama down or unrecognised intent → let CLI fallback handle it

    tool    = intent["tool"]
    region  = intent["region"]
    missing = list(intent["missing_inputs"])

    print(f"\n  🤖  Understood: {tool}")

    # ------------------------------------------------------------------ #
    # Resolve missing inputs interactively
    # ------------------------------------------------------------------ #

    # Region
    if "region" in missing:
        region = select_region(friendly=True)
    elif region:
        pass  # LLM extracted it from the query
    elif _ctx.region:
        region = _ctx.region
        print(f"  ↳  I'll use {region} — let me know if you want a different region.")

    if not region:
        return True  # user aborted region prompt

    # Update session context
    _ctx.region = region

    # ------------------------------------------------------------------ #
    # Route to the correct run_* function
    # ------------------------------------------------------------------ #

    if tool == "get_findings":
        show_findings()
        return True

    service = _TOOL_TO_RUNNER.get(tool)
    if not service:
        return False  # unknown tool — shouldn't happen given ALLOWED_TOOLS validation

    _ctx.last_service = service

    # ECR needs repo selection — delegate entirely to run_ecr_scan which already
    # handles list + selection, but we must inject the region we just resolved.
    if service == "ecr":
        # Temporarily override select_region so run_ecr_scan uses the agent-resolved one
        _run_scan_with_region(service, region)
        return True

    # S3 and EC2 go straight to their run_* functions via the same helper
    _run_scan_with_region(service, region)
    return True


def _run_scan_with_region(service: str, region: str) -> None:
    """
    Call the appropriate scan endpoint for *service* using *region*,
    then display structured output followed by the natural-language summary.

    For ECR, the repo listing / selection flow is preserved inside run_ecr_scan
    but region selection is bypassed by injecting a patched select_region.
    """
    import unittest.mock as _mock

    if service == "ecr":
        # Patch select_region inside this module so run_ecr_scan gets the
        # agent-resolved region without asking the user again.
        with _mock.patch(__name__ + ".select_region", return_value=region):
            run_ecr_scan()
        return

    # S3
    if service == "s3":
        print(f"\n  I'll check your S3 buckets in {region}. Here's what I find:")
        _section("Scanning S3 buckets …")
        result = _scan_post("/tools/scan_s3_security", {"region": region}, "Scanning S3 buckets")
        if result:
            _display_scan_result(result, service="s3", region=region)
            _print_natural_response(result, "s3", region)
        return

    # EC2
    if service == "ec2":
        print(f"\n  I'll check your EC2 instances in {region}. Here's what I find:")
        _section("Scanning EC2 security …")
        result = _scan_post("/tools/scan_ec2_security", {"region": region}, "Scanning EC2 instances")
        if result:
            _display_scan_result(result, service="ec2", region=region)
            _print_natural_response(result, "ec2", region)
        return

# ---------------------------------------------------------------------------
# Help / command map
# ---------------------------------------------------------------------------

_COMMANDS = {
    "scan ecr": run_ecr_scan,
    "scan s3":  run_s3_scan,
    "scan ec2": run_ec2_scan,
    "get findings": show_findings,
}

_GREETING = """
   Hi! I am your Cloud Security Assistant!

  You can say things like:
    - 'check my storage security'
    - 'scan my EC2 instances'
    - 'show my findings'

  Or use direct commands:
    scan s3   |  scan ec2   |  scan ecr   |  get findings   |  help   |  exit
"""

_HELP = """
  Commands:
    scan ecr        — scan ECR repositories for CVEs and config risks
    scan s3         — scan S3 buckets for public access, encryption, versioning
    scan ec2        — scan EC2 instances for open SGs, EBS encryption, IMDSv2
    get findings    — list completed scans / view details
    help            — show this message
    exit            — quit

  You can also type naturally, e.g. "check storage in us-east-1"
"""

# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------

def main() -> None:
    print(_GREETING)

    while True:
        raw = _prompt("Command:")
        cmd = raw.lower()

        if not cmd:
            continue

        if cmd in {"exit", "quit"}:
            print("  Goodbye.")
            break

        if cmd == "help":
            print(_HELP)
            continue

        handler = _COMMANDS.get(cmd)
        if handler:
            try:
                handler()
            except KeyboardInterrupt:
                print("\n  Scan cancelled.")
            continue

        # Unrecognised as a direct command → try the agent layer
        if not handle_agent_query(raw):
            print(f"  I didn't quite get that. Try 'help' to see what I can do.")


if __name__ == "__main__":
    main()
