"""
ECR resource fetcher.

All three functions are refactored from the original server.py ECR logic.
A fresh boto3 client is created per call so that region is always respected
without holding module-level state (the old code hard-coded ap-south-1).
"""

import boto3
from botocore.exceptions import ClientError


def _client(region: str):
    return boto3.client("ecr", region_name=region)


def list_repositories(region: str) -> list[dict]:
    """
    Return all ECR repository metadata in the given region.

    Each item mirrors the AWS RepositoryDetail shape:
      { repositoryName, repositoryArn, repositoryUri, createdAt, ... }
    """
    ecr = _client(region)
    repos: list[dict] = []
    paginator = ecr.get_paginator("describe_repositories")
    for page in paginator.paginate():
        repos.extend(page.get("repositories", []))
    return repos


def list_images(repository_name: str, region: str) -> list[str]:
    """
    Return all image tags present in *repository_name*.

    Images without any tag are silently skipped (untagged digests).
    """
    ecr = _client(region)
    tags: list[str] = []
    paginator = ecr.get_paginator("describe_images")
    for page in paginator.paginate(repositoryName=repository_name):
        for img in page.get("imageDetails", []):
            tags.extend(img.get("imageTags", []))
    return tags


def get_image_vulnerabilities(
    repository_name: str,
    image_tag: str,
    region: str,
) -> dict:
    """
    Return the imageScanFindings block for one image tag.

    Raises ClientError if the scan hasn't been run or the image doesn't exist.
    The caller is responsible for handling that exception.
    """
    ecr = _client(region)
    response = ecr.describe_image_scan_findings(
        repositoryName=repository_name,
        imageId={"imageTag": image_tag},
    )
    return response.get("imageScanFindings", {})


def get_repository_scanning_config(repository_name: str, region: str) -> dict:
    """
    Return scan-on-push configuration for a single repository.

    Returns {} when the API call fails so callers can treat it as a safe default.
    """
    ecr = _client(region)
    try:
        resp = ecr.describe_repositories(repositoryNames=[repository_name])
        repos = resp.get("repositories", [])
        if repos:
            return {
                "imageScanningConfiguration": repos[0].get(
                    "imageScanningConfiguration", {}
                ),
                "imageTagMutability": repos[0].get("imageTagMutability", "UNKNOWN"),
            }
    except ClientError:
        pass
    return {}
