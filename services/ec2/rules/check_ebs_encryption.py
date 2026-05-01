"""
Rule: All EBS volumes attached to an EC2 instance must be encrypted at rest.

Unencrypted volume → HIGH
"""

from utils.helpers import build_finding


def evaluate(instance_id: str, block_device_mappings: list[dict]) -> list[dict]:
    """
    Parameters
    ----------
    instance_id           : str
    block_device_mappings : list[dict]
        Enriched mappings from fetch.get_block_device_mappings() — each item
        contains at minimum: DeviceName, VolumeId, Encrypted (bool).

    Returns a (possibly empty) list of finding dicts.
    """
    findings: list[dict] = []
    resource = f"ec2:{instance_id}"

    if not block_device_mappings:
        findings.append(
            build_finding(
                resource=resource,
                issue="No EBS block device mappings found — encryption status unknown",
                severity="MEDIUM",
                details={"block_device_mappings": []},
            )
        )
        return findings

    for vol in block_device_mappings:
        if not vol.get("Encrypted", False):
            findings.append(
                build_finding(
                    resource=resource,
                    issue=f"EBS volume '{vol.get('VolumeId', '?')}' on device '{vol.get('DeviceName', '?')}' is not encrypted",
                    severity="HIGH",
                    details={
                        "volume_id": vol.get("VolumeId"),
                        "device_name": vol.get("DeviceName"),
                        "volume_type": vol.get("VolumeType"),
                        "encrypted": False,
                    },
                )
            )

    return findings
