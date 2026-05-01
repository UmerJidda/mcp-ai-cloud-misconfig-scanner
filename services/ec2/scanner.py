"""
EC2 security scanner — orchestrates fetch + rules for instances in a region.
"""

from botocore.exceptions import ClientError
from concurrent.futures import ThreadPoolExecutor, as_completed

from services.ec2 import fetch
from services.ec2.rules import check_public_sg, check_ebs_encryption, check_imds

_MAX_WORKERS = 5


def scan_instance(instance_id: str, region: str) -> dict:
    """
    Run all EC2 security rules against a single instance.

    Returns
    -------
    {
        "instance_id": str,
        "findings":    list[dict],
        "errors":      list[str],
    }
    """
    findings: list[dict] = []
    errors: list[str] = []

    def safe_fetch(fn, *args, label: str):
        try:
            return fn(*args)
        except ClientError as e:
            errors.append(f"{label}: {e.response['Error']['Message']}")
            return None

    security_groups = safe_fetch(
        fetch.get_security_groups, instance_id, region,
        label="get_security_groups",
    )
    metadata_options = safe_fetch(
        fetch.get_instance_metadata_options, instance_id, region,
        label="get_instance_metadata_options",
    )
    block_device_mappings = safe_fetch(
        fetch.get_block_device_mappings, instance_id, region,
        label="get_block_device_mappings",
    )

    if security_groups is not None:
        findings.extend(check_public_sg.evaluate(instance_id, security_groups))

    if metadata_options is not None:
        findings.extend(check_imds.evaluate(instance_id, metadata_options))

    if block_device_mappings is not None:
        findings.extend(check_ebs_encryption.evaluate(instance_id, block_device_mappings))

    return {"instance_id": instance_id, "findings": findings, "errors": errors}


def scan_all_instances(region: str) -> dict:
    """
    Scan every non-terminated EC2 instance in *region*.

    Returns
    -------
    {
        "instances_scanned": int,
        "findings":          list[dict],
        "severity_summary":  dict,   # counts per severity tier
        "errors":            list[str],
        "per_instance":      list[dict],
    }
    """
    errors: list[str] = []
    all_findings: list[dict] = []
    per_instance: list[dict] = []
    severity_summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

    try:
        instances = fetch.list_instances(region)
    except ClientError as e:
        return {
            "instances_scanned": 0,
            "findings": [],
            "severity_summary": severity_summary,
            "errors": [f"list_instances failed: {e.response['Error']['Message']}"],
            "per_instance": [],
        }

    with ThreadPoolExecutor(max_workers=_MAX_WORKERS) as pool:
        future_to_id = {
            pool.submit(scan_instance, instance.get("InstanceId", "unknown"), region): instance
            for instance in instances
        }
        for future in as_completed(future_to_id):
            instance_id = future_to_id[future].get("InstanceId", "unknown")
            try:
                result = future.result()
            except Exception as exc:
                errors.append(f"scan_instance({instance_id}) raised: {exc}")
                continue

            all_findings.extend(result["findings"])
            errors.extend(result["errors"])
            per_instance.append(result)

            for f in result["findings"]:
                sev = f.get("severity", "LOW")
                if sev in severity_summary:
                    severity_summary[sev] += 1

    return {
        "instances_scanned": len(instances),
        "findings": all_findings,
        "severity_summary": severity_summary,
        "errors": errors,
        "per_instance": per_instance,
    }
