"""
Rule: S3 bucket should have versioning enabled (and not merely suspended).
"""

from utils.helpers import build_finding


def evaluate(bucket_name: str, versioning: dict) -> list[dict]:
    """
    Parameters
    ----------
    bucket_name : str
    versioning  : dict  — from fetch.get_bucket_versioning()
                          { "Status": "Enabled"|"Suspended"|"", "MFADelete": "..." }

    Returns a (possibly empty) list of finding dicts.
    """
    findings: list[dict] = []
    resource = f"s3:{bucket_name}"
    status = versioning.get("Status", "")

    if status == "Enabled":
        return []  # compliant

    if status == "Suspended":
        findings.append(
            build_finding(
                resource=resource,
                issue="S3 versioning has been suspended — new object versions are not protected",
                severity="MEDIUM",
                details={"versioning_status": "Suspended"},
            )
        )
    else:
        # "" means versioning was never enabled
        findings.append(
            build_finding(
                resource=resource,
                issue="S3 versioning is not enabled — objects cannot be recovered after deletion/overwrite",
                severity="MEDIUM",
                details={"versioning_status": "Never enabled"},
            )
        )

    return findings
