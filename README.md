# MCP + AI Cloud Misconfiguration Scanner

An AI-assisted, conversational cloud security scanner built on the **Model Context Protocol (MCP)** architecture. Supports AWS S3, ECR, and EC2 with a local LLM (Ollama / LLaMA 3) powering a natural-language interface.

---

## Overview

Most cloud misconfiguration tools require you to know the exact command to run. This scanner lets you describe what you want in plain English — *"check my storage security"*, *"scan my containers"* — and handles the rest: resource discovery, parallel scanning, risk scoring, and a human-readable summary.

The backend is a **FastAPI MCP server** that exposes cloud security tools as HTTP endpoints. The frontend is an **interactive CLI** with an AI agent layer that maps natural language to the right scan tool and guides you through any missing inputs.

---

## Key Features

| Feature | Detail |
|---|---|
| **Conversational AI agent** | Type natural phrases; LLaMA 3 maps intent to the right tool |
| **Deterministic fallback** | Keyword matching ensures robustness when the LLM is unavailable |
| **MCP tool architecture** | Every scanner action is an explicit, auditable HTTP tool call |
| **Multi-service scanning** | S3, ECR, and EC2 in one unified interface |
| **Parallel scanning** | `ThreadPoolExecutor` cuts scan time for large environments |
| **Risk scoring** | CRITICAL / HIGH / MEDIUM / LOW based on finding counts |
| **Intelligent summaries** | Top issues grouped by category (public exposure, encryption, etc.) |
| **RBAC + API key auth** | Admin and user roles; keys loaded from environment variables |
| **Guided interactive CLI** | Region and resource selection with contextual prompts |
| **Audit logging** | Every tool call recorded to `audit.log` (non-sensitive fields only) |

---

## Architecture

```
User (natural language or direct command)
          │
          ▼
Conversational Agent  ←── LLaMA 3 via Ollama
  intent extraction
  keyword fallback
  session context
          │
          ▼
Client Controller  (client.py)
  region / resource selection
  progress spinner
  formatted output
          │
          ▼
MCP Server  (FastAPI — server.py)
  API key auth · RBAC · rate limiting · audit log
          │
          ▼
Scanner Engine  (services/<service>/scanner.py)
  parallel fetch · rule evaluation · findings aggregation
          │
          ▼
AWS APIs  (boto3)
  S3 · ECR · EC2
```

---

## Project Structure

```
.
├── server.py               # FastAPI MCP server — all endpoints
├── client.py               # Interactive CLI client
├── agent.py                # AI intent extraction + natural response generation
├── auth.py                 # API key auth, RBAC, rate limiting
├── findings_store.py       # In-memory scan store
├── tools.py                # MCP tool registry (schemas + descriptors)
│
├── services/
│   ├── ecr/
│   │   ├── fetch.py        # Raw boto3 calls (paginated)
│   │   ├── scanner.py      # Orchestrates fetch + rules
│   │   └── rules/
│   │       └── ecr_vuln_scan.py
│   ├── s3/
│   │   ├── fetch.py
│   │   ├── scanner.py      # Parallel bucket scanning
│   │   └── rules/
│   │       ├── check_public_access.py
│   │       ├── check_encryption.py
│   │       └── check_versioning.py
│   └── ec2/
│       ├── fetch.py
│       ├── scanner.py      # Parallel instance scanning
│       └── rules/
│           ├── check_public_sg.py
│           ├── check_ebs_encryption.py
│           └── check_imds.py
│
└── utils/
    ├── helpers.py          # build_finding(), input sanitisers
    ├── risk.py             # calculate_risk()
    └── summary.py          # generate_summary()
```

---

## Environment Variables

All secrets and runtime configuration are passed via environment variables. **Never hard-code these values or commit them to Git.**

### Server (`server.py` / `auth.py`)

| Variable | Required | Description | Default (dev only) |
|---|---|---|---|
| `ADMIN_KEY` | **Yes** | API key that grants the `admin` role (full scan access) | `admin-key` ⚠️ |
| `USER_KEY` | **Yes** | API key that grants the `user` role (read-only access) | `user-key` ⚠️ |

> ⚠️ If either key is not set, the server starts with an insecure default and prints a warning. **Always set these in any non-demo environment.**

### Client (`client.py`)

| Variable | Required | Description | Default |
|---|---|---|---|
| `ADMIN_KEY` | **Yes** | Must match the server's `ADMIN_KEY` | `admin-key` ⚠️ |
| `MCP_SERVER_URL` | No | Base URL of the MCP server | `http://127.0.0.1:8000` |

### AWS credentials

The scanner uses `boto3` which follows the standard AWS credential chain. Set **one** of the following:

| Method | Variables / Files |
|---|---|
| Environment variables | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_DEFAULT_REGION` |
| AWS CLI profile | `~/.aws/credentials` (via `aws configure`) |
| IAM instance/task role | Automatic when running on EC2 / ECS — no variables needed |

### Quick setup

```bash
cp .env.example .env
# Open .env and fill in all values, then load them:
source .env          # Linux/macOS
# or set them manually on Windows:
# set ADMIN_KEY=your-strong-key
```

A complete `.env` looks like:

```
ADMIN_KEY=your-strong-random-admin-key
USER_KEY=your-strong-random-user-key
MCP_SERVER_URL=http://127.0.0.1:8000

# Optional — only if not using aws configure or an IAM role
AWS_ACCESS_KEY_ID=AKIAxxxxxxxxxxx
AWS_SECRET_ACCESS_KEY=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
AWS_DEFAULT_REGION=ap-south-1
```

---

## Setup

**Requirements:** Python 3.11+, an AWS account with appropriate read permissions, and [Ollama](https://ollama.com) installed locally.

```bash
# 1. Clone and create a virtual environment
git clone <repo-url>
cd mcp-cloud-scanner
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

# 2. Install Python dependencies
pip install -r requirements.txt

# 3. Install Ollama and pull the model
ollama pull llama3

# 4. Configure environment variables (see section above)
cp .env.example .env
# Edit .env and fill in ADMIN_KEY, USER_KEY, and optionally AWS credentials

# 5. Configure AWS access (if not using IAM roles or env vars)
aws configure
```

---

## Running the Project

```bash
# Terminal 1 — start the MCP server
export ADMIN_KEY=your-admin-key   # or load from .env
export USER_KEY=your-user-key
uvicorn server:app --reload --port 8000

# Terminal 2 — start the interactive client
export ADMIN_KEY=your-admin-key   # must match the server value
python client.py
```

The Swagger UI is available at **http://127.0.0.1:8000/docs** for direct API exploration.

---

## Example Usage

```
👋 Hi! I can help you check your AWS security.

  Command: check my storage security
  🤖  Understood: scan_s3_security
  ↳  Sure — which AWS region should I check? (e.g. ap-south-1): ap-south-1

  ⏳ Scanning in progress... this may take 30–60 seconds depending on resources.
  ✅ Scan completed

  ════════════════════════════════════════
    SCAN SUMMARY
  ════════════════════════════════════════
  Scan ID   : 3f2a1c8e-...
  Service   : S3
  Region    : ap-south-1
  Risk Level: 🔴 CRITICAL
  Total Findings: 19

  ════════════════════════════════════════
    TOP ISSUES
  ════════════════════════════════════════
  • S3 Block Public Access is not configured
  • Server-side encryption (SSE) is not enabled
  • S3 versioning is not enabled

  ════════════════════════════════════════
    SEVERITY BREAKDOWN
  ════════════════════════════════════════
  🔴 CRITICAL       5  █████
  🟠 HIGH           8  ████████
  🟡 MEDIUM         4  ████
  🟢 LOW            2  ██

  💬 I scanned your S3 buckets in ap-south-1. I found 19 issue(s) at critical risk.
     The top concern is: S3 Block Public Access is not configured.

  Do you want me to show the detailed findings? (yes/no): yes
```

Other natural-language phrases that work:

```
scan my containers
audit my EC2 instances in us-east-1
check my docker images
show my findings
list results
```

---

## Security Considerations

- **API key authentication** on every endpoint; keys are loaded from environment variables — never hard-coded.
- **RBAC**: scan tools (`scan_ecr_security`, `scan_s3_security`, `scan_ec2_security`) require the `admin` role.
- **Audit logging**: every tool call is logged with timestamp, role, tool name, and region — no sensitive values.
- **Input validation**: AWS regions and resource names are validated by regex before reaching boto3.
- **Rate limiting**: sliding-window per-IP limiter (10 requests / 60 seconds) on all endpoints.
- **No credential storage**: AWS credentials are read from the environment or instance profile, never written to disk by this project.

---

## Limitations

- **In-memory findings store** — scan results are lost when the server restarts.
- **AWS permissions** — the scanner requires read-only access to S3, ECR, and EC2. Missing permissions result in skipped checks rather than crashes.
- **Single-region scans** — each scan targets one region at a time.
- **LLM dependency** — conversational features require Ollama running locally. Direct CLI commands (`scan s3`, `scan ec2`, etc.) work without it.

---

## Future Improvements

- Persistent findings store (PostgreSQL / DynamoDB)
- Multi-region scan support
- Additional services (IAM, RDS, Lambda, CloudTrail)
- Web dashboard for findings visualisation
- Multi-cloud support (Azure, GCP)
- Scheduled scans via cron / EventBridge
