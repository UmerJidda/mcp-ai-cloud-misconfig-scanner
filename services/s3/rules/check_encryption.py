"""
Rule: S3 bucket must have server-side encryption enabled,
and ideally use aws:kms rather than AES256.
"""

from utils.helpers import build_finding


def evaluate(bucket_name: str, encryption: dict) -> list[dict]:
    """
    Parameters
    ----------
    bucket_name : str
    encryption  : dict  — from fetch.get_bucket_encryption()
                          { "Rules": [ { "ApplyServerSideEncryptionByDefault": {...} } ] }

    Returns a (possibly empty) list of finding dicts.
    """
    findings: list[dict] = []
    resource = f"s3:{bucket_name}"
    rules: list[dict] = encryption.get("Rules", [])

    if not rules:
        findings.append(
            build_finding(
                resource=resource,
                issue="Server-side encryption (SSE) is not enabled for this bucket",
                severity="HIGH",
                details={"encryption_rules": []},
            )
        )
        return findings

    for rule in rules:
        default = rule.get("ApplyServerSideEncryptionByDefault", {})
        algorithm = default.get("SSEAlgorithm", "")

        if algorithm == "AES256":
            # SSE-S3 is better than nothing but recommend KMS
            findings.append(
                build_finding(
                    resource=resource,
                    issue="Bucket uses SSE-S3 (AES256); consider upgrading to SSE-KMS for key control",
                    severity="LOW",
                    details={"sse_algorithm": "AES256"},
                )
            )
        elif algorithm == "aws:kms":
            kms_key_id = default.get("KMSMasterKeyID", "")
            if not kms_key_id:
                # Using default AWS-managed CMK rather than a customer-managed key
                findings.append(
                    build_finding(
                        resource=resource,
                        issue="SSE-KMS is enabled but uses the default AWS-managed key; consider a customer-managed CMK",
                        severity="LOW",
                        details={"sse_algorithm": "aws:kms", "kms_key_id": None},
                    )
                )
        else:
            findings.append(
                build_finding(
                    resource=resource,
                    issue=f"Unrecognised SSE algorithm: '{algorithm}'",
                    severity="MEDIUM",
                    details={"sse_algorithm": algorithm},
                )
            )

    return findings
