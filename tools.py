from pydantic import BaseModel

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

class GitHubRepoInput(BaseModel):
    username: str

# ---------------------------------------------------------------------------
# Tool registry  (MCP-style descriptors)
# ---------------------------------------------------------------------------

TOOLS = [
    {
        "name": "list_files",
        "description": "List files in a directory",
        "input_schema": ListFilesInput.schema(),
    },
    {
        "name": "read_file",
        "description": "Read contents of a file (admin only)",
        "input_schema": ReadFileInput.schema(),
    },
    {
        "name": "search_text",
        "description": "Search a keyword inside a file",
        "input_schema": SearchTextInput.schema(),
    },
    {
        "name": "get_github_repos",
        "description": "Get public GitHub repositories of a user",
        "input_schema": GitHubRepoInput.schema(),
    },
    {
        "name": "list_ecr_repos",
        "description": "List all ECR repositories in the default region",
        "input_schema": {"type": "object", "properties": {}},
    },
    {
        "name": "list_ecr_images",
        "description": "List image tags in an ECR repository",
        "input_schema": {
            "type": "object",
            "properties": {"repository_name": {"type": "string"}},
            "required": ["repository_name"],
        },
    },
    {
        "name": "get_image_vulnerabilities",
        "description": "Get vulnerability scan severity counts for the latest image in an ECR repo",
        "input_schema": {
            "type": "object",
            "properties": {"repository_name": {"type": "string"}},
            "required": ["repository_name"],
        },
    },
    {
        "name": "scan_ecr_security",
        "description": (
            "Run a full security scan of ECR repositories in a region. "
            "Checks vulnerability findings, scan-on-push, and tag mutability. "
            "Returns a scan_id and summary. Admin only."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "region": {"type": "string", "description": "AWS region, e.g. ap-south-1"},
                "repository_name": {
                    "type": "string",
                    "description": "Optional — scan one repo instead of all",
                },
            },
            "required": ["region"],
        },
    },
    {
        "name": "scan_s3_security",
        "description": (
            "Run a full security scan of S3 buckets in a region. "
            "Checks public access, encryption, and versioning. "
            "Returns a scan_id and summary. Admin only."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "region": {"type": "string", "description": "AWS region, e.g. ap-south-1"},
            },
            "required": ["region"],
        },
    },
    {
        "name": "scan_ec2_security",
        "description": (
            "Run a full security scan of EC2 instances in a region. "
            "Checks public security groups, EBS encryption, and IMDSv2 enforcement. "
            "Returns a scan_id and summary. Admin only."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "region": {"type": "string", "description": "AWS region, e.g. ap-south-1"},
            },
            "required": ["region"],
        },
    },
    {
        "name": "get_findings",
        "description": "List all completed security scan records (without full finding details)",
        "input_schema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_finding_detail",
        "description": "Retrieve full findings for a specific scan by scan_id",
        "input_schema": {
            "type": "object",
            "properties": {"scan_id": {"type": "string"}},
            "required": ["scan_id"],
        },
    },
]
