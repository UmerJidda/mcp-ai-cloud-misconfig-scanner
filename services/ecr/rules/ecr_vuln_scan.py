"""
Rule: ECR image vulnerability scan findings.

Converts the raw AWS imageScanFindings dict into zero or more structured
finding objects — one per severity band that has at least one CVE.
"""

from utils.helpers import build_finding

# Map AWS severity names to our canonical set
_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "UNDEFINED"]

# Findings at or above this threshold are escalated in the summary
HIGH_SEVERITY_THRESHOLD = {"CRITICAL", "HIGH"}


def evaluate(
    repository_name: str,
    image_tag: str,
    raw_findings: dict,
) -> tuple[list[dict], dict]:
    """
    Parameters
    ----------
    repository_name : str
    image_tag       : str
    raw_findings    : dict
        The ``imageScanFindings`` block returned by AWS
        (keys: ``findingSeverityCounts``, ``findings``, ``imageScanCompletedAt`` …)

    Returns
    -------
    findings : list[dict]
        One finding per severity band that has ≥1 CVE.
    severity_counts : dict
        { "CRITICAL": int, "HIGH": int, "MEDIUM": int, "LOW": int }
    """
    severity_counts_raw: dict = raw_findings.get("findingSeverityCounts", {})
    raw_cves: list[dict] = raw_findings.get("findings", [])

    # Build the canonical severity count dict
    severity_counts = {
        "CRITICAL": severity_counts_raw.get("CRITICAL", 0),
        "HIGH": severity_counts_raw.get("HIGH", 0),
        "MEDIUM": severity_counts_raw.get("MEDIUM", 0),
        "LOW": severity_counts_raw.get("LOW", 0),
    }

    resource = f"ecr:{repository_name}:{image_tag}"
    findings: list[dict] = []

    for sev in _SEVERITY_ORDER:
        count = severity_counts_raw.get(sev, 0)
        if count == 0:
            continue

        # Collect CVE names for this severity band
        cve_names = [
            f.get("name", "UNKNOWN")
            for f in raw_cves
            if f.get("severity") == sev
        ]

        # Normalise to our four tiers
        canonical_sev = sev if sev in HIGH_SEVERITY_THRESHOLD else (
            "MEDIUM" if sev == "MEDIUM" else "LOW"
        )

        findings.append(
            build_finding(
                resource=resource,
                issue=f"{count} {sev} severity CVE(s) found in image",
                severity=canonical_sev,
                details={
                    "severity_band": sev,
                    "count": count,
                    "sample_cves": cve_names[:10],  # cap to avoid huge payloads
                },
            )
        )

    return findings, severity_counts


def check_scan_on_push(repository_name: str, config: dict) -> dict | None:
    """
    Rule: scan-on-push should be enabled.
    Returns a finding dict or None if the setting is correct.
    """
    scanning_cfg = config.get("imageScanningConfiguration", {})
    if not scanning_cfg.get("scanOnPush", False):
        return build_finding(
            resource=f"ecr:{repository_name}",
            issue="Scan-on-push is disabled for this repository",
            severity="MEDIUM",
            details={"scanOnPush": False},
        )
    return None


def check_tag_mutability(repository_name: str, config: dict) -> dict | None:
    """
    Rule: image tags should be immutable to prevent tag overwriting.
    Returns a finding dict or None if the setting is correct.
    """
    mutability = config.get("imageTagMutability", "MUTABLE")
    if mutability != "IMMUTABLE":
        return build_finding(
            resource=f"ecr:{repository_name}",
            issue="Image tag mutability is set to MUTABLE — tags can be overwritten",
            severity="LOW",
            details={"imageTagMutability": mutability},
        )
    return None
