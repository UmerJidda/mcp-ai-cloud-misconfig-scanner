"""
Rule: EC2 Instance Metadata Service (IMDS) must enforce IMDSv2
by requiring session-oriented tokens (HttpTokens = "required").

IMDSv1 is unauthenticated and exploitable via SSRF attacks.

HttpTokens != "required" → MEDIUM
"""

from utils.helpers import build_finding


def evaluate(instance_id: str, metadata_options: dict) -> list[dict]:
    """
    Parameters
    ----------
    instance_id      : str
    metadata_options : dict
        The MetadataOptions block from describe_instances.
        Relevant keys: HttpTokens, HttpEndpoint, HttpPutResponseHopLimit.

    Returns a (possibly empty) list of finding dicts.
    """
    findings: list[dict] = []
    resource = f"ec2:{instance_id}"

    if not metadata_options:
        findings.append(
            build_finding(
                resource=resource,
                issue="IMDS metadata options could not be retrieved — IMDSv2 enforcement status unknown",
                severity="MEDIUM",
                details={"metadata_options": None},
            )
        )
        return findings

    http_tokens = metadata_options.get("HttpTokens", "optional")
    http_endpoint = metadata_options.get("HttpEndpoint", "enabled")
    hop_limit = metadata_options.get("HttpPutResponseHopLimit", 1)

    if http_endpoint == "disabled":
        # IMDS is fully disabled — no finding needed for IMDSv2 enforcement
        return findings

    if http_tokens != "required":
        findings.append(
            build_finding(
                resource=resource,
                issue="IMDSv2 is not enforced — instance accepts unauthenticated IMDSv1 requests (SSRF risk)",
                severity="MEDIUM",
                details={
                    "HttpTokens": http_tokens,
                    "HttpEndpoint": http_endpoint,
                    "HttpPutResponseHopLimit": hop_limit,
                },
            )
        )

    # Hop limit > 1 allows IMDS credentials to leak through container hops
    if http_tokens == "required" and hop_limit > 1:
        findings.append(
            build_finding(
                resource=resource,
                issue=f"IMDSv2 hop limit is {hop_limit} — values above 1 can expose credentials to containers",
                severity="LOW",
                details={
                    "HttpTokens": http_tokens,
                    "HttpPutResponseHopLimit": hop_limit,
                },
            )
        )

    return findings
