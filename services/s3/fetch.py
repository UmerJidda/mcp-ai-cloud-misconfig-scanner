"""
S3 resource fetcher — all raw AWS calls are isolated here.
"""

import boto3
from botocore.exceptions import ClientError


def _client(region: str):
    return boto3.client("s3", region_name=region)


def list_buckets(region: str) -> list[dict]:
    """
    Return all S3 buckets visible to the caller.

    S3 ListBuckets is global, but we filter by bucket region so results are
    consistent with the region parameter passed to the scanner.
    """
    client = _client(region)
    all_buckets = client.list_buckets().get("Buckets", [])

    in_region: list[dict] = []
    for bucket in all_buckets:
        try:
            loc = client.get_bucket_location(Bucket=bucket["Name"])
            bucket_region = loc.get("LocationConstraint") or "us-east-1"
            if bucket_region == region:
                in_region.append(bucket)
        except ClientError:
            # Skip buckets we can't inspect (cross-account, no permission, etc.)
            pass

    return in_region


def get_public_access_block(bucket_name: str, region: str) -> dict:
    client = _client(region)
    try:
        resp = client.get_public_access_block(Bucket=bucket_name)
        return resp.get("PublicAccessBlockConfiguration", {})
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
            return {}
        raise


def get_bucket_acl(bucket_name: str, region: str) -> dict:
    client = _client(region)
    return client.get_bucket_acl(Bucket=bucket_name)


def get_bucket_policy_status(bucket_name: str, region: str) -> dict:
    """Returns {} when no bucket policy exists."""
    client = _client(region)
    try:
        resp = client.get_bucket_policy_status(Bucket=bucket_name)
        return resp.get("PolicyStatus", {})
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchBucketPolicy":
            return {}
        raise


def get_bucket_encryption(bucket_name: str, region: str) -> dict:
    """Returns {} when server-side encryption is not configured."""
    client = _client(region)
    try:
        resp = client.get_bucket_encryption(Bucket=bucket_name)
        rules = (
            resp.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
        )
        return {"Rules": rules}
    except ClientError as e:
        if e.response["Error"]["Code"] == "ServerSideEncryptionConfigurationNotFoundError":
            return {}
        raise


def get_bucket_versioning(bucket_name: str, region: str) -> dict:
    client = _client(region)
    resp = client.get_bucket_versioning(Bucket=bucket_name)
    return {
        "Status": resp.get("Status", ""),          # "Enabled" | "Suspended" | ""
        "MFADelete": resp.get("MFADelete", ""),
    }
