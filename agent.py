"""
Agent layer — intent extraction and natural language response generation.

Responsibilities:
  - Parse natural language into a structured AgentResult via Ollama / LLaMA3
  - Maintain per-session context (region, last service)
  - Generate short natural-language summaries after a scan

Explicitly NOT responsible for:
  - Any HTTP calls to the MCP server
  - Any AWS / boto3 calls
  - Any interactive prompting (that stays in client.py)
"""

import json
import re
from dataclasses import dataclass
from typing import TypedDict

# ---------------------------------------------------------------------------
# Session context — one instance lives in client.py for the full CLI session
# ---------------------------------------------------------------------------

@dataclass
class AgentContext:
    region: str | None = None
    last_service: str | None = None


# ---------------------------------------------------------------------------
# Typed result returned to client.py
# ---------------------------------------------------------------------------

class AgentResult(TypedDict):
    tool: str
    region: str | None           # extracted from query or None
    missing_inputs: list[str]    # inputs the agent could NOT resolve


# ---------------------------------------------------------------------------
# Tool registry — the ONLY tools the agent is allowed to route to
# ---------------------------------------------------------------------------

ALLOWED_TOOLS: frozenset[str] = frozenset({
    "scan_s3_security",
    "scan_ecr_security",
    "scan_ec2_security",
    "get_findings",
})

_TOOL_DESCRIPTIONS = """\
- scan_s3_security   : Scan S3 buckets for public access, encryption, and versioning issues.
                       Synonyms / trigger words: s3, bucket, buckets, storage, object storage, files, blobs
- scan_ec2_security  : Scan EC2 instances for open security groups, EBS encryption, and IMDSv2.
                       Synonyms / trigger words: ec2, instance, instances, server, servers, vm, vms, machine, machines, compute, virtual machine
- scan_ecr_security  : Scan ECR container repositories for CVEs and configuration risks.
                       Synonyms / trigger words: ecr, container, containers, image, images, docker, registry, repo, repos, repository
- get_findings       : List all previously completed security scan records. No region needed.
                       Synonyms / trigger words: findings, results, history, past scans, show scans, list scans"""

# ---------------------------------------------------------------------------
# Prompt template
# ---------------------------------------------------------------------------

_PROMPT = """You are a strict intent parser for a Cloud Security Scanner CLI.
You MUST return valid JSON and NOTHING else -- no markdown, no backticks, no explanation, no preamble.

Available tools and their synonyms:
{tool_descriptions}

Session context:
  last_region  : {region}
  last_service : {last_service}

User query: {user_input}

Rules:
1. Pick exactly one tool from the list above using the synonyms as guidance. Any other tool name is INVALID.
2. Common phrase mappings to help you:
   - "check/scan/audit my storage / buckets / files"    -> scan_s3_security
   - "check/scan/audit my servers / instances / vms"    -> scan_ec2_security
   - "check/scan/audit my containers / images / docker" -> scan_ecr_security
   - "show/list/get findings / results / history"       -> get_findings
3. If the user mentions an AWS region (pattern: xx-xxxx-N, e.g. ap-south-1), extract it into "region".
4. If region is unknown and the tool requires it, add "region" to missing_inputs.
5. get_findings never needs a region.
6. Use null (JSON null) when region is unknown -- not the string "null".

Return ONLY this JSON object, with no surrounding text:
{{"tool": "<tool_name>", "region": <region_string_or_null>, "missing_inputs": [<strings>]}}"""


# ---------------------------------------------------------------------------
# Input normalisation
# ---------------------------------------------------------------------------

def _normalise(text: str) -> str:
    """Lowercase and strip — applied before both LLM and keyword fallback."""
    return text.lower().strip()


# ---------------------------------------------------------------------------
# Deterministic keyword fallback
# ---------------------------------------------------------------------------

# Each entry: (tool_name, set_of_trigger_keywords)
# Order matters — more specific checks first.
_KEYWORD_RULES: list[tuple[str, set[str]]] = [
    ("get_findings",    {"findings", "results", "history", "past scans", "show scans", "list scans"}),
    ("scan_s3_security",  {"s3", "bucket", "buckets", "storage", "object storage", "files", "blobs"}),
    ("scan_ec2_security", {"ec2", "instance", "instances", "server", "servers", "vm", "vms",
                           "machine", "machines", "compute", "virtual machine"}),
    ("scan_ecr_security", {"ecr", "container", "containers", "image", "images", "docker",
                           "registry", "repo", "repos", "repository"}),
]


def _keyword_fallback(normalised_input: str) -> str | None:
    """
    Scan the normalised user input for known trigger words.
    Returns a tool name from ALLOWED_TOOLS, or None if nothing matches.
    Word-boundary matching prevents 'images' matching 'image' mid-word, etc.
    """
    tokens: set[str] = set(re.findall(r"[\w]+", normalised_input))
    # Also test multi-word phrases for entries like "object storage"
    for tool, keywords in _KEYWORD_RULES:
        for kw in keywords:
            if " " in kw:
                if kw in normalised_input:
                    return tool
            elif kw in tokens:
                return tool
    return None


# ---------------------------------------------------------------------------
# JSON extraction — handles raw JSON, markdown-fenced JSON, and embedded JSON
# ---------------------------------------------------------------------------

def _extract_json(text: str) -> dict | None:
    text = text.strip()

    # 1. Direct parse
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    # 2. Strip markdown code fences then retry
    stripped = re.sub(r"```(?:json)?", "", text).strip()
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        pass

    # 3. Extract first {...} block
    match = re.search(r"\{[^{}]+\}", text, re.DOTALL)
    if match:
        try:
            return json.loads(match.group())
        except json.JSONDecodeError:
            pass

    return None


# ---------------------------------------------------------------------------
# LLM call — isolated so tests can monkey-patch it
# ---------------------------------------------------------------------------

def _call_llm(prompt: str) -> str | None:
    """Call Ollama with llama3. Returns raw response text or None on failure."""
    try:
        import ollama
    except ImportError:
        return None

    try:
        resp = ollama.chat(
            model="llama3",
            messages=[{"role": "user", "content": prompt}],
        )
        return resp["message"]["content"]
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Intent extraction  (public API — called by client.py)
# ---------------------------------------------------------------------------

def extract_intent(user_input: str, context: AgentContext) -> AgentResult | None:
    """
    Convert a natural-language query into a structured AgentResult.

    Pipeline:
      1. Normalise input (lowercase + strip).
      2. Try the LLM (up to 2 attempts).  Validate the returned tool.
         If the tool is not in ALLOWED_TOOLS, fall through to step 3.
      3. Deterministic keyword fallback — no LLM needed.
      4. Return None only if both steps fail (triggers CLI fallback in client.py).
    """
    normalised = _normalise(user_input)

    prompt = _PROMPT.format(
        tool_descriptions=_TOOL_DESCRIPTIONS,
        region=context.region or "unknown",
        last_service=context.last_service or "none",
        user_input=normalised,
    )

    tool: str | None = None
    region: str | None = None
    missing: list[str] = []

    # ------------------------------------------------------------------ #
    # Step 1 + 2 — LLM with one retry
    # ------------------------------------------------------------------ #
    for attempt in range(2):
        raw = _call_llm(prompt)
        if raw is None:
            break  # Ollama unavailable — skip to keyword fallback

        parsed = _extract_json(raw)
        if parsed is None:
            if attempt == 0:
                continue  # retry once
            break  # both attempts failed

        candidate = parsed.get("tool", "")
        if candidate not in ALLOWED_TOOLS:
            break  # LLM hallucinated an invalid tool — fall through to keyword check

        # Valid LLM result — extract fields
        tool = candidate

        region = parsed.get("region") or None
        if isinstance(region, str) and region.lower() in {"null", "none", "unknown", "n/a", ""}:
            region = None

        missing = [str(m) for m in parsed.get("missing_inputs", [])]
        if region and "region" in missing:
            missing = [m for m in missing if m != "region"]

        break  # success

    # ------------------------------------------------------------------ #
    # Step 3 — keyword fallback if LLM didn't resolve a valid tool
    # ------------------------------------------------------------------ #
    if tool is None:
        tool = _keyword_fallback(normalised)

    if tool is None:
        return None  # nothing matched — caller falls back to direct CLI parser

    # ------------------------------------------------------------------ #
    # Step 4 — ensure region requirement is reflected in missing_inputs
    # ------------------------------------------------------------------ #
    if not region and not context.region and tool != "get_findings":
        if "region" not in missing:
            missing.append("region")

    return AgentResult(tool=tool, region=region, missing_inputs=missing)


# ---------------------------------------------------------------------------
# Natural language response generation  (public API — called by client.py)
# ---------------------------------------------------------------------------

_SERVICE_LABELS: dict[str, str] = {
    "s3":  "S3 buckets",
    "ecr": "ECR repositories",
    "ec2": "EC2 instances",
}

_RISK_ADJECTIVES: dict[str, str] = {
    "CRITICAL": "critical",
    "HIGH":     "high-severity",
    "MEDIUM":   "medium-severity",
    "LOW":      "low",
}


def friendly_region_prompt(context: AgentContext) -> str:
    """
    Return a conversational region prompt appropriate for the current context.
    Called by client.py to decide what to print before asking for a region.
    """
    if context.region:
        return f"I'll use {context.region} unless you want to change it. Press Enter to keep or type a new region:"
    return "Sure — which AWS region should I check? (e.g. ap-south-1)"


def generate_natural_response(
    service: str,
    region: str,
    risk_level: str,
    total_findings: int,
    top_issues: list[str],
) -> str:
    """
    Return a one-to-two sentence human-readable summary of a completed scan.
    Uses string formatting only — no LLM call needed here.
    """
    label = _SERVICE_LABELS.get(service.lower(), f"{service.upper()} resources")
    adj   = _RISK_ADJECTIVES.get(risk_level, "")

    if total_findings == 0:
        return f"I scanned your {label} in {region}. No security issues were found — you're clean!"

    sentence = f"I scanned your {label} in {region}. "
    sentence += f"I found {total_findings} issue(s)"
    sentence += f" at {adj} risk." if adj else "."

    if top_issues:
        sentence += f" The top concern is: {top_issues[0].rstrip('.')}."
        if len(top_issues) > 1:
            sentence += f" Also flagged: {top_issues[1].rstrip('.')}."

    return sentence
