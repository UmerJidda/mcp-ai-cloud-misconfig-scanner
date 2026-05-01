"""
Rule: EC2 security group inbound rules must not allow unrestricted access
from the public internet (0.0.0.0/0 or ::/0).

Severity ladder:
  - Port 22 (SSH) or port 3389 (RDP) open to the world → CRITICAL
  - Any other port open to the world                   → HIGH
"""

from utils.helpers import build_finding

_PUBLIC_CIDRS = {"0.0.0.0/0", "::/0"}

# Ports that are CRITICAL when exposed to 0.0.0.0/0 or ::/0
_CRITICAL_PORTS = {22, 3389}


def _is_public_cidr(cidr: str) -> bool:
    return cidr in _PUBLIC_CIDRS


def _port_range_label(perm: dict) -> str:
    from_port = perm.get("FromPort")
    to_port = perm.get("ToPort")
    protocol = perm.get("IpProtocol", "?")

    if protocol == "-1":
        return "ALL traffic"
    if from_port == to_port:
        return f"port {from_port}/{protocol}"
    return f"ports {from_port}-{to_port}/{protocol}"


def _touches_critical_port(perm: dict) -> bool:
    protocol = perm.get("IpProtocol", "")
    if protocol == "-1":
        return True  # all traffic includes critical ports
    from_port = perm.get("FromPort", -1)
    to_port = perm.get("ToPort", -1)
    return any(from_port <= p <= to_port for p in _CRITICAL_PORTS)


def evaluate(instance_id: str, security_groups: list[dict]) -> list[dict]:
    """
    Parameters
    ----------
    instance_id     : str
    security_groups : list[dict]   raw AWS SecurityGroup objects

    Returns a (possibly empty) list of finding dicts.
    """
    findings: list[dict] = []
    resource = f"ec2:{instance_id}"

    for sg in security_groups:
        sg_id = sg.get("GroupId", "?")
        sg_name = sg.get("GroupName", "?")

        for perm in sg.get("IpPermissions", []):
            public_ipv4 = [
                r["CidrIp"]
                for r in perm.get("IpRanges", [])
                if _is_public_cidr(r.get("CidrIp", ""))
            ]
            public_ipv6 = [
                r["CidrIpv6"]
                for r in perm.get("Ipv6Ranges", [])
                if _is_public_cidr(r.get("CidrIpv6", ""))
            ]
            public_cidrs = public_ipv4 + public_ipv6

            if not public_cidrs:
                continue

            port_label = _port_range_label(perm)
            is_critical = _touches_critical_port(perm)
            severity = "CRITICAL" if is_critical else "HIGH"

            findings.append(
                build_finding(
                    resource=resource,
                    issue=f"Security group '{sg_name}' ({sg_id}) allows {port_label} from the internet",
                    severity=severity,
                    details={
                        "security_group_id": sg_id,
                        "security_group_name": sg_name,
                        "port_range": port_label,
                        "public_cidrs": public_cidrs,
                    },
                )
            )

    return findings
