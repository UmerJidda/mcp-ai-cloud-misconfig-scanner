"""
Rule: S3 bucket must have all four public-access block settings enabled,
and no public ACL grants.
"""

from utils.helpers import build_finding

# All four Block Public Access flags that AWS recommends enabling
_BLOCK_FLAGS = [
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
]


def evaluate(bucket_name: str, public_access_block: dict, policy_status: dict, acl: dict) -> list[dict]:
    """
    Parameters
    ----------
    bucket_name         : str
    public_access_block : dict  — from fetch.get_public_access_block()
    policy_status       : dict  — from fetch.get_bucket_policy_status()
    acl                 : dict  — from fetch.get_bucket_acl()

    Returns a (possibly empty) list of finding dicts.
    """
    findings: list[dict] = []
    resource = f"s3:{bucket_name}"

    # ------------------------------------------------------------------ #
    # 1. Block Public Access settings
    # ------------------------------------------------------------------ #
    disabled_flags = [f for f in _BLOCK_FLAGS if not public_access_block.get(f, False)]

    if not public_access_block:
        # No Block Public Access configuration at all
        findings.append(
            build_finding(
                resource=resource,
                issue="S3 Block Public Access is not configured",
                severity="CRITICAL",
                details={"block_public_access": None},
            )
        )
    elif disabled_flags:
        findings.append(
            build_finding(
                resource=resource,
                issue=f"S3 Block Public Access has {len(disabled_flags)} flag(s) disabled",
                severity="HIGH",
                details={"disabled_flags": disabled_flags},
            )
        )

    # ------------------------------------------------------------------ #
    # 2. Bucket policy marks bucket as public
    # ------------------------------------------------------------------ #
    if policy_status.get("IsPublic", False):
        findings.append(
            build_finding(
                resource=resource,
                issue="Bucket policy makes this bucket publicly accessible",
                severity="CRITICAL",
                details={"policy_is_public": True},
            )
        )

    # ------------------------------------------------------------------ #
    # 3. ACL grants — flag any grant to AllUsers or AuthenticatedUsers
    # ------------------------------------------------------------------ #
    PUBLIC_GRANTEES = {
        "http://acs.amazonaws.com/groups/global/AllUsers",
        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
    }
    public_grants = [
        g["Permission"]
        for g in acl.get("Grants", [])
        if g.get("Grantee", {}).get("URI") in PUBLIC_GRANTEES
    ]
    if public_grants:
        findings.append(
            build_finding(
                resource=resource,
                issue="Bucket ACL grants public access",
                severity="CRITICAL",
                details={"public_acl_permissions": public_grants},
            )
        )

    return findings
