import datetime
import re


def utc_now_iso() -> str:
    return datetime.datetime.utcnow().isoformat() + "Z"


def sanitize_region(region: str) -> str:
    """Validate that region looks like a real AWS region string."""
    if not re.fullmatch(r"[a-z]{2}-[a-z]+-\d", region):
        raise ValueError(f"Invalid AWS region format: '{region}'")
    return region


def sanitize_resource_name(name: str, max_len: int = 256) -> str:
    """Strip whitespace and enforce a length cap."""
    name = name.strip()
    if not name or len(name) > max_len:
        raise ValueError(f"Resource name must be 1–{max_len} characters")
    return name


def build_finding(
    resource: str,
    issue: str,
    severity: str,
    details: dict,
) -> dict:
    """Canonical finding envelope shared by all rule modules."""
    severity = severity.upper()
    assert severity in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}, f"Bad severity: {severity}"
    return {
        "resource": resource,
        "issue": issue,
        "severity": severity,
        "details": details,
    }
