"""
EC2 resource fetcher — all raw boto3 calls are isolated here.

A fresh client is created per call so region is always respected
and no module-level state is held (mirrors the ECR fetch pattern).
"""

import boto3
from botocore.exceptions import ClientError


def _client(region: str):
    return boto3.client("ec2", region_name=region)


def list_instances(region: str) -> list[dict]:
    """
    Return all non-terminated EC2 instances in *region*.

    Each item is the raw AWS Instance dict from describe_instances,
    with the reservation-level fields stripped out.
    """
    ec2 = _client(region)
    instances: list[dict] = []
    paginator = ec2.get_paginator("describe_instances")
    filters = [{"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}]
    for page in paginator.paginate(Filters=filters):
        for reservation in page.get("Reservations", []):
            instances.extend(reservation.get("Instances", []))
    return instances


def get_security_groups(instance_id: str, region: str) -> list[dict]:
    """
    Return the full SecurityGroup detail records for every group attached
    to *instance_id*.

    Returns [] if the instance or groups cannot be described.
    """
    ec2 = _client(region)
    try:
        inst_resp = ec2.describe_instances(InstanceIds=[instance_id])
        reservations = inst_resp.get("Reservations", [])
        if not reservations:
            return []

        sg_ids = [
            sg["GroupId"]
            for sg in reservations[0]["Instances"][0].get("SecurityGroups", [])
        ]
        if not sg_ids:
            return []

        sg_resp = ec2.describe_security_groups(GroupIds=sg_ids)
        return sg_resp.get("SecurityGroups", [])
    except ClientError:
        return []


def get_instance_metadata_options(instance_id: str, region: str) -> dict:
    """
    Return the MetadataOptions block for *instance_id*.

    Returns {} on any error so callers can treat it as an unknown/unsafe default.
    """
    ec2 = _client(region)
    try:
        resp = ec2.describe_instances(InstanceIds=[instance_id])
        reservations = resp.get("Reservations", [])
        if not reservations:
            return {}
        instance = reservations[0]["Instances"][0]
        return instance.get("MetadataOptions", {})
    except ClientError:
        return {}


def get_block_device_mappings(instance_id: str, region: str) -> list[dict]:
    """
    Return the BlockDeviceMappings list for *instance_id*, enriched with
    the EBS Encrypted flag fetched from describe_volumes.

    Each item shape:
      {
        "DeviceName": str,
        "VolumeId":   str,
        "Encrypted":  bool,
        "VolumeType": str,
        "State":      str,
      }

    Returns [] on any error.
    """
    ec2 = _client(region)
    try:
        inst_resp = ec2.describe_instances(InstanceIds=[instance_id])
        reservations = inst_resp.get("Reservations", [])
        if not reservations:
            return []

        raw_mappings = reservations[0]["Instances"][0].get("BlockDeviceMappings", [])
        volume_ids = [
            m["Ebs"]["VolumeId"]
            for m in raw_mappings
            if "Ebs" in m and "VolumeId" in m["Ebs"]
        ]
        if not volume_ids:
            return []

        vol_resp = ec2.describe_volumes(VolumeIds=volume_ids)
        vol_map = {
            v["VolumeId"]: v
            for v in vol_resp.get("Volumes", [])
        }

        enriched: list[dict] = []
        for mapping in raw_mappings:
            ebs = mapping.get("Ebs", {})
            vol_id = ebs.get("VolumeId", "")
            vol = vol_map.get(vol_id, {})
            enriched.append({
                "DeviceName": mapping.get("DeviceName", ""),
                "VolumeId": vol_id,
                "Encrypted": vol.get("Encrypted", False),
                "VolumeType": vol.get("VolumeType", ""),
                "State": ebs.get("Status", ""),
            })
        return enriched
    except ClientError:
        return []
