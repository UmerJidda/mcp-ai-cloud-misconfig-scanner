from fastapi import Header, HTTPException, Request
from collections import defaultdict
import os
import time

# ---------------------------------------------------------------------------
# Credentials — loaded from environment variables.
# Set ADMIN_KEY and USER_KEY before starting the server:
#   export ADMIN_KEY=your-secret-admin-key
#   export USER_KEY=your-secret-user-key
# Falls back to insecure defaults so the server still starts in dev/demo mode,
# but a warning is printed to make the situation visible.
# ---------------------------------------------------------------------------

def _load_api_keys() -> dict[str, str]:
    keys: dict[str, str] = {}
    admin_key = os.getenv("ADMIN_KEY", "")
    user_key  = os.getenv("USER_KEY", "")

    if not admin_key:
        import warnings
        warnings.warn(
            "ADMIN_KEY environment variable not set. "
            "Using insecure default 'admin-key'. Set ADMIN_KEY in production.",
            stacklevel=2,
        )
        admin_key = "admin-key"

    if not user_key:
        user_key = "user-key"

    keys[admin_key] = "admin"
    keys[user_key]  = "user"
    return keys


API_KEYS: dict[str, str] = _load_api_keys()

# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

def authenticate(x_api_key: str = Header(...)) -> str:
    role = API_KEYS.get(x_api_key)
    if role is None:
        raise HTTPException(status_code=401, detail="Unauthorized")
    return role

# ---------------------------------------------------------------------------
# RBAC
# ---------------------------------------------------------------------------

# Maps tool name → minimum required role.
# Tools not listed here are accessible by any authenticated caller.
_TOOL_ROLES: dict[str, str] = {
    "read_file": "admin",
    "scan_ecr_security": "admin",
    "scan_s3_security": "admin",
    "scan_ec2_security": "admin",
}

def authorize(role: str, tool_name: str) -> None:
    required = _TOOL_ROLES.get(tool_name)
    if required and role != required:
        raise HTTPException(status_code=403, detail=f"'{tool_name}' requires role '{required}'")

# ---------------------------------------------------------------------------
# Rate limiting  (sliding window, per IP)
# ---------------------------------------------------------------------------

_request_log: dict[str, list[float]] = defaultdict(list)
_RATE_LIMIT = 10
_RATE_WINDOW = 60  # seconds


def rate_limit(request: Request) -> None:
    ip: str = request.client.host
    now = time.time()
    window_start = now - _RATE_WINDOW

    _request_log[ip] = [t for t in _request_log[ip] if t > window_start]

    if len(_request_log[ip]) >= _RATE_LIMIT:
        raise HTTPException(status_code=429, detail="Too many requests")

    _request_log[ip].append(now)
