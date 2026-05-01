"""
S3 security scanner — orchestrates fetch + rules for all buckets in a region.
"""

from botocore.exceptions import ClientError
from concurrent.futures import ThreadPoolExecutor, as_completed

from services.s3 import fetch
from services.s3.rules import check_public_access, check_encryption, check_versioning

_MAX_WORKERS = 8


def scan_bucket(bucket_name: str, region: str) -> dict:
    """
    Run all S3 security rules against a single bucket.

    Returns
    -------
    {
        "bucket":   str,
        "findings": list[dict],
        "errors":   list[str],
    }
    """
    findings: list[dict] = []
    errors: list[str] = []

    # ------------------------------------------------------------------ #
    # Fetch all raw data first so rule functions stay pure / testable
    # ------------------------------------------------------------------ #
    def safe_fetch(fn, *args, label: str):
        try:
            return fn(*args)
        except ClientError as e:
            errors.append(f"{label}: {e.response['Error']['Message']}")
            return None

    public_access_block = safe_fetch(
        fetch.get_public_access_block, bucket_name, region,
        label="get_public_access_block",
    )
    policy_status = safe_fetch(
        fetch.get_bucket_policy_status, bucket_name, region,
        label="get_bucket_policy_status",
    )
    acl = safe_fetch(
        fetch.get_bucket_acl, bucket_name, region,
        label="get_bucket_acl",
    )
    encryption = safe_fetch(
        fetch.get_bucket_encryption, bucket_name, region,
        label="get_bucket_encryption",
    )
    versioning = safe_fetch(
        fetch.get_bucket_versioning, bucket_name, region,
        label="get_bucket_versioning",
    )

    # ------------------------------------------------------------------ #
    # Run rules (only when we have the data they need)
    # ------------------------------------------------------------------ #
    if public_access_block is not None and policy_status is not None and acl is not None:
        findings.extend(
            check_public_access.evaluate(bucket_name, public_access_block, policy_status, acl)
        )

    if encryption is not None:
        findings.extend(check_encryption.evaluate(bucket_name, encryption))

    if versioning is not None:
        findings.extend(check_versioning.evaluate(bucket_name, versioning))

    return {"bucket": bucket_name, "findings": findings, "errors": errors}


def scan_all_buckets(region: str) -> dict:
    """
    Scan every S3 bucket in *region*.

    Returns
    -------
    {
        "buckets_scanned":  int,
        "findings":         list[dict],
        "severity_summary": dict,   # counts per severity tier
        "errors":           list[str],
        "per_bucket":       list[dict],
    }
    """
    errors: list[str] = []
    all_findings: list[dict] = []
    per_bucket: list[dict] = []
    severity_summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

    try:
        buckets = fetch.list_buckets(region)
    except ClientError as e:
        return {
            "buckets_scanned": 0,
            "findings": [],
            "severity_summary": severity_summary,
            "errors": [f"list_buckets failed: {e.response['Error']['Message']}"],
            "per_bucket": [],
        }

    with ThreadPoolExecutor(max_workers=_MAX_WORKERS) as pool:
        future_to_name = {
            pool.submit(scan_bucket, bucket["Name"], region): bucket["Name"]
            for bucket in buckets
        }
        for future in as_completed(future_to_name):
            try:
                result = future.result()
            except Exception as exc:
                bucket_name = future_to_name[future]
                errors.append(f"scan_bucket({bucket_name}) raised: {exc}")
                continue

            all_findings.extend(result["findings"])
            errors.extend(result["errors"])
            per_bucket.append(result)

            for f in result["findings"]:
                sev = f.get("severity", "LOW")
                if sev in severity_summary:
                    severity_summary[sev] += 1

    return {
        "buckets_scanned": len(buckets),
        "findings": all_findings,
        "severity_summary": severity_summary,
        "errors": errors,
        "per_bucket": per_bucket,
    }
