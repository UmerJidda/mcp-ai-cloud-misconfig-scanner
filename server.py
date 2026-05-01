"""
MCP Cloud Security Scanner — FastAPI server.

Preserves all original endpoints and adds four new security-scanner tools.
"""

import datetime
import os

import requests
from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from auth import authenticate, authorize, rate_limit
from findings_store import create_scan, get_all_scans, get_scan
from services.ecr.scanner import scan_all_repositories, scan_repository
from services.s3.scanner import scan_all_buckets
from services.ec2.scanner import scan_all_instances
from tools import TOOLS, GitHubRepoInput
from utils.helpers import sanitize_region, sanitize_resource_name
from utils.risk import calculate_risk
from utils.summary import generate_summary

app = FastAPI(title="MCP Cloud Security Scanner", version="2.0.0")

# ---------------------------------------------------------------------------
# Audit logging  (unchanged from original)
# ---------------------------------------------------------------------------

def log_action(tool: str, input_data: dict, role: str) -> None:
    # Log only safe, non-sensitive metadata — never log key values or file contents.
    safe_fields = {k: v for k, v in input_data.items() if k in {"region", "repository_name"}}
    with open("audit.log", "a") as f:
        f.write(f"{datetime.datetime.utcnow().isoformat()}Z | {role} | {tool} | {safe_fields}\n")

# ---------------------------------------------------------------------------
# Input schemas
# ---------------------------------------------------------------------------

class ListFilesInput(BaseModel):
    path: str = "."

class ReadFileInput(BaseModel):
    path: str

class SearchTextInput(BaseModel):
    path: str
    keyword: str

class RepoInput(BaseModel):
    repository_name: str

class ScanECRInput(BaseModel):
    region: str = Field(..., description="AWS region, e.g. ap-south-1")
    repository_name: str | None = Field(
        None,
        description="Scan a single repo; omit to scan all repos in the region",
    )

class ScanS3Input(BaseModel):
    region: str = Field(..., description="AWS region, e.g. ap-south-1")

class ScanEC2Input(BaseModel):
    region: str = Field(..., description="AWS region, e.g. ap-south-1")

class GetFindingDetailInput(BaseModel):
    scan_id: str

# ---------------------------------------------------------------------------
# Tool discovery
# ---------------------------------------------------------------------------

@app.get("/tools")
def get_tools():
    return {"tools": TOOLS}

# ---------------------------------------------------------------------------
# Original file / GitHub tools (unchanged behaviour)
# ---------------------------------------------------------------------------

@app.post("/tools/list_files")
def list_files(input: ListFilesInput, request: Request, role: str = Depends(authenticate)):
    rate_limit(request)
    if ".." in input.path:
        return {"error": "Path traversal detected"}
    log_action("list_files", input.dict(), role)
    try:
        return {"files": os.listdir(input.path)}
    except Exception as e:
        return {"error": str(e)}


@app.post("/tools/read_file")
def read_file(input: ReadFileInput, request: Request, role: str = Depends(authenticate)):
    rate_limit(request)
    authorize(role, "read_file")
    if ".." in input.path:
        return {"error": "Path traversal detected"}
    log_action("read_file", input.dict(), role)
    try:
        with open(input.path, "r") as f:
            return {"content": f.read()}
    except Exception as e:
        return {"error": str(e)}


@app.post("/tools/search_text")
def search_text(input: SearchTextInput, request: Request, role: str = Depends(authenticate)):
    rate_limit(request)
    if ".." in input.path:
        return {"error": "Path traversal detected"}
    log_action("search_text", input.dict(), role)
    try:
        matches = []
        with open(input.path, "r") as f:
            for i, line in enumerate(f, start=1):
                if input.keyword in line:
                    matches.append({"line": i, "text": line.strip()})
        return {"matches": matches}
    except Exception as e:
        return {"error": str(e)}


@app.post("/tools/get_github_repos")
def get_github_repos(input: GitHubRepoInput, request: Request, role: str = Depends(authenticate)):
    rate_limit(request)
    if len(input.username) > 50:
        return {"error": "Invalid username"}
    log_action("get_github_repos", input.dict(), role)
    try:
        resp = requests.get(
            f"https://api.github.com/users/{input.username}/repos",
            timeout=10,
        )
        resp.raise_for_status()
        return {"repos": [r["name"] for r in resp.json()]}
    except Exception as e:
        return {"error": str(e)}

# ---------------------------------------------------------------------------
# Original ECR tools (preserved; now delegate to services/ecr/fetch.py)
# ---------------------------------------------------------------------------

from services.ecr import fetch as ecr_fetch
from botocore.exceptions import ClientError

_DEFAULT_REGION = "ap-south-1"


@app.post("/tools/list_ecr_repos")
def list_ecr_repos(request: Request, role: str = Depends(authenticate)):
    rate_limit(request)
    log_action("list_ecr_repos", {}, role)
    try:
        repos = ecr_fetch.list_repositories(_DEFAULT_REGION)
        return {"repositories": [r["repositoryName"] for r in repos]}
    except ClientError as e:
        return {"error": e.response["Error"]["Message"]}


@app.post("/tools/list_ecr_images")
def list_ecr_images(input: RepoInput, request: Request, role: str = Depends(authenticate)):
    rate_limit(request)
    log_action("list_ecr_images", input.dict(), role)
    try:
        return {"images": ecr_fetch.list_images(input.repository_name, _DEFAULT_REGION)}
    except ClientError as e:
        return {"error": e.response["Error"]["Message"]}


@app.post("/tools/get_image_vulnerabilities")
def get_image_vulnerabilities(input: RepoInput, request: Request, role: str = Depends(authenticate)):
    rate_limit(request)
    log_action("get_image_vulnerabilities", input.dict(), role)
    try:
        raw = ecr_fetch.get_image_vulnerabilities(input.repository_name, "latest", _DEFAULT_REGION)
        return raw.get("findingSeverityCounts", {})
    except ClientError as e:
        return {"error": e.response["Error"]["Message"]}

# ---------------------------------------------------------------------------
# New scanner tools
# ---------------------------------------------------------------------------

@app.post("/tools/scan_ecr_security")
def scan_ecr_security(
    input: ScanECRInput,
    request: Request,
    role: str = Depends(authenticate),
):
    rate_limit(request)
    authorize(role, "scan_ecr_security")
    log_action("scan_ecr_security", input.dict(), role)

    try:
        region = sanitize_region(input.region)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))

    if input.repository_name:
        try:
            repo_name = sanitize_resource_name(input.repository_name)
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e))
        result = scan_repository(repo_name, region)
        summary = {
            "repositories_scanned": 1,
            "severity_counts": result["severity_counts"],
            "total_findings": len(result["findings"]),
            "errors": result["errors"],
        }
        findings = result["findings"]
    else:
        result = scan_all_repositories(region)
        summary = {
            "repositories_scanned": result["repositories_scanned"],
            "severity_counts": result["severity_counts"],
            "total_findings": len(result["findings"]),
            "errors": result["errors"],
        }
        findings = result["findings"]

    # ECR uses "severity_counts"; normalise key for calculate_risk
    sev_key = summary.get("severity_counts", summary.get("severity_summary", {}))
    risk = calculate_risk(sev_key)
    insights = generate_summary(findings)
    scan_id = create_scan("ecr", region, summary, findings)
    return {"scan_id": scan_id, "summary": summary, "risk": risk, "insights": insights}


@app.post("/tools/scan_s3_security")
def scan_s3_security(
    input: ScanS3Input,
    request: Request,
    role: str = Depends(authenticate),
):
    rate_limit(request)
    authorize(role, "scan_s3_security")
    log_action("scan_s3_security", input.dict(), role)

    try:
        region = sanitize_region(input.region)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))

    result = scan_all_buckets(region)
    summary = {
        "buckets_scanned": result["buckets_scanned"],
        "severity_summary": result["severity_summary"],
        "total_findings": len(result["findings"]),
        "errors": result["errors"],
    }

    risk = calculate_risk(result["severity_summary"])
    insights = generate_summary(result["findings"])
    scan_id = create_scan("s3", region, summary, result["findings"])
    return {"scan_id": scan_id, "summary": summary, "risk": risk, "insights": insights}


@app.post("/tools/scan_ec2_security")
def scan_ec2_security(
    input: ScanEC2Input,
    request: Request,
    role: str = Depends(authenticate),
):
    rate_limit(request)
    authorize(role, "scan_ec2_security")
    log_action("scan_ec2_security", input.dict(), role)

    try:
        region = sanitize_region(input.region)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))

    result = scan_all_instances(region)
    summary = {
        "instances_scanned": result["instances_scanned"],
        "severity_summary": result["severity_summary"],
        "total_findings": len(result["findings"]),
        "errors": result["errors"],
    }

    risk = calculate_risk(result["severity_summary"])
    insights = generate_summary(result["findings"])
    scan_id = create_scan("ec2", region, summary, result["findings"])
    return {"scan_id": scan_id, "summary": summary, "risk": risk, "insights": insights}


@app.get("/tools/get_findings")
def get_findings(request: Request, role: str = Depends(authenticate)):
    rate_limit(request)
    log_action("get_findings", {}, role)
    return {"scans": get_all_scans()}


@app.get("/tools/get_finding_detail")
def get_finding_detail(
    scan_id: str,
    request: Request,
    role: str = Depends(authenticate),
):
    rate_limit(request)
    log_action("get_finding_detail", {"scan_id": scan_id}, role)

    record = get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"scan_id '{scan_id}' not found")
    return record

# ---------------------------------------------------------------------------
# Legacy execute shim (preserved)
# ---------------------------------------------------------------------------

@app.post("/execute")
def execute_tool(body: dict, role: str = Depends(authenticate)):
    tool = body.get("tool")
    input_data = body.get("input", {})
    if tool == "list_files":
        return {"files": os.listdir(input_data.get("path", "."))}
    raise HTTPException(status_code=400, detail=f"Unknown tool: {tool}")
