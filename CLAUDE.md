# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Running the Project

```bash
# Activate venv first
venv\Scripts\activate          # Windows
source venv/bin/activate       # Unix

# Start the MCP server (Terminal 1)
python server.py

# Start the interactive CLI client (Terminal 2)  — requires Ollama + llama3 running locally
python client.py
```

There is no build step. Dependencies: `fastapi`, `uvicorn`, `pydantic`, `boto3`, `requests`, `ollama`.

## Architecture

```
Cloud APIs (boto3)
      ↓
services/<service>/fetch.py      ← all raw AWS calls, paginated
      ↓
services/<service>/rules/*.py    ← one rule per file, returns finding dicts
      ↓
services/<service>/scanner.py    ← orchestrates fetch + rules, aggregates
      ↓
findings_store.py                ← in-memory {scan_id → record}
      ↓
server.py (FastAPI)              ← auth, rate-limit, endpoints
```

### Key files

| File | Responsibility |
|---|---|
| `auth.py` | API key auth, RBAC (`_TOOL_ROLES`), sliding-window rate limiting |
| `findings_store.py` | In-memory scan store; `create_scan` / `get_scan` / `get_all_scans` |
| `utils/helpers.py` | `build_finding()` canonical envelope, input sanitisers |
| `services/ecr/fetch.py` | Wraps original ECR boto3 logic; paginated `list_repositories`, `list_images`, `get_image_vulnerabilities`, `get_repository_scanning_config` |
| `services/ecr/rules/ecr_vuln_scan.py` | Converts raw scan findings → structured findings; also checks scan-on-push and tag mutability |
| `services/ecr/scanner.py` | `scan_repository` / `scan_all_repositories` |
| `services/s3/fetch.py` | `list_buckets` (region-filtered), public-access block, ACL, policy status, encryption, versioning |
| `services/s3/rules/check_public_access.py` | Block Public Access flags, public ACL grants, public bucket policy |
| `services/s3/rules/check_encryption.py` | SSE enabled, AES256 vs KMS, customer-managed key |
| `services/s3/rules/check_versioning.py` | Versioning enabled vs suspended vs never set |
| `services/s3/scanner.py` | `scan_bucket` / `scan_all_buckets` |

## MCP Server endpoints

| Method | Path | Role | Description |
|---|---|---|---|
| GET | `/tools` | any | Tool discovery |
| POST | `/tools/list_files` | any | List directory |
| POST | `/tools/read_file` | **admin** | Read file |
| POST | `/tools/search_text` | any | Keyword search |
| POST | `/tools/get_github_repos` | any | GitHub repos |
| POST | `/tools/list_ecr_repos` | any | ECR repo list |
| POST | `/tools/list_ecr_images` | any | ECR image tags |
| POST | `/tools/get_image_vulnerabilities` | any | Vuln severity counts |
| POST | `/tools/scan_ecr_security` | **admin** | Full ECR scan → scan_id |
| POST | `/tools/scan_s3_security` | **admin** | Full S3 scan → scan_id |
| GET | `/tools/get_findings` | any | All scan summaries |
| GET | `/tools/get_finding_detail?scan_id=` | any | Full findings for one scan |

## Security model

- API key in `x-api-key` header; credentials in `auth.py → API_KEYS`
- RBAC table in `auth.py → _TOOL_ROLES`; tools not listed are open to any authenticated role
- Rate limit: 10 req / IP / 60 s (sliding window)
- All tool calls appended to `audit.log`
- AWS region and resource names are validated by `utils/helpers.py` before use

## Canonical finding shape

Every rule returns (via `build_finding()`):
```python
{
    "resource": "ecr:repo-name:tag",   # "<service>:<identifier>"
    "issue":    "Human-readable description",
    "severity": "LOW | MEDIUM | HIGH | CRITICAL",
    "details":  { ... }                # rule-specific raw evidence
}
```

## Adding a new rule

1. Create `services/<service>/rules/check_<thing>.py` with an `evaluate(...)` function returning `list[dict]`
2. Import and call it inside `services/<service>/scanner.py`
3. No changes to `server.py` or `findings_store.py` are needed

## Adding a new service

1. Create `services/<service>/fetch.py`, `scanner.py`, `rules/__init__.py`
2. Add a new `POST /tools/scan_<service>_security` endpoint in `server.py`
3. Add the RBAC entry to `auth.py → _TOOL_ROLES` if it should be admin-only
4. Register the tool descriptor in `tools.py → TOOLS`
