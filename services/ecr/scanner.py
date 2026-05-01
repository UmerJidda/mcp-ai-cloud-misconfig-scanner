"""
ECR security scanner — orchestrates fetch + rules for a single repository.
"""

from botocore.exceptions import ClientError

from services.ecr import fetch
from services.ecr.rules import ecr_vuln_scan


def scan_repository(repository_name: str, region: str) -> dict:
    """
    Run all ECR security checks against *repository_name*.

    Returns
    -------
    {
        "repository": str,
        "findings":   list[dict],   # canonical finding objects
        "severity_counts": dict,    # aggregated CVE counts across all tags
        "errors":     list[str],    # non-fatal errors encountered during scan
    }
    """
    findings: list[dict] = []
    errors: list[str] = []
    aggregate_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

    # ------------------------------------------------------------------ #
    # 1. Repository-level configuration checks
    # ------------------------------------------------------------------ #
    config = fetch.get_repository_scanning_config(repository_name, region)

    f = ecr_vuln_scan.check_scan_on_push(repository_name, config)
    if f:
        findings.append(f)

    f = ecr_vuln_scan.check_tag_mutability(repository_name, config)
    if f:
        findings.append(f)

    # ------------------------------------------------------------------ #
    # 2. Per-image vulnerability scan findings
    # ------------------------------------------------------------------ #
    try:
        tags = fetch.list_images(repository_name, region)
    except ClientError as e:
        errors.append(f"list_images failed: {e.response['Error']['Message']}")
        tags = []

    if not tags:
        errors.append(f"No tagged images found in '{repository_name}'")

    for tag in tags:
        try:
            raw = fetch.get_image_vulnerabilities(repository_name, tag, region)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code == "ScanNotFoundException":
                errors.append(f"No vulnerability scan available for {repository_name}:{tag}")
            else:
                errors.append(f"get_image_vulnerabilities({tag}) → {e.response['Error']['Message']}")
            continue

        tag_findings, counts = ecr_vuln_scan.evaluate(repository_name, tag, raw)
        findings.extend(tag_findings)

        for sev in aggregate_counts:
            aggregate_counts[sev] += counts.get(sev, 0)

    return {
        "repository": repository_name,
        "findings": findings,
        "severity_counts": aggregate_counts,
        "errors": errors,
    }


def scan_all_repositories(region: str) -> dict:
    """
    Scan every ECR repository in *region*.

    Returns
    -------
    {
        "repositories_scanned": int,
        "findings":             list[dict],
        "severity_counts":      dict,   # totals across all repos
        "errors":               list[str],
        "per_repo":             list[dict],
    }
    """
    errors: list[str] = []
    all_findings: list[dict] = []
    aggregate_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    per_repo: list[dict] = []

    try:
        repos = fetch.list_repositories(region)
    except ClientError as e:
        return {
            "repositories_scanned": 0,
            "findings": [],
            "severity_counts": aggregate_counts,
            "errors": [f"list_repositories failed: {e.response['Error']['Message']}"],
            "per_repo": [],
        }

    for repo in repos:
        repo_name = repo["repositoryName"]
        result = scan_repository(repo_name, region)

        all_findings.extend(result["findings"])
        errors.extend(result["errors"])
        per_repo.append(result)

        for sev in aggregate_counts:
            aggregate_counts[sev] += result["severity_counts"].get(sev, 0)

    return {
        "repositories_scanned": len(repos),
        "findings": all_findings,
        "severity_counts": aggregate_counts,
        "errors": errors,
        "per_repo": per_repo,
    }
