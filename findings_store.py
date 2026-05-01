import uuid
import datetime
from typing import Any

# ---------------------------------------------------------------------------
# In-memory findings store
# ---------------------------------------------------------------------------
# Structure:
#   {
#     "<scan_id>": {
#       "scan_id":   str,
#       "service":   str,        # "ecr" | "s3"
#       "region":    str,
#       "scanned_at": str,       # ISO-8601
#       "summary":   dict,       # service-specific counts / stats
#       "findings":  list[dict], # individual finding objects
#     }
#   }

_store: dict[str, dict[str, Any]] = {}


def create_scan(service: str, region: str, summary: dict, findings: list[dict]) -> str:
    scan_id = str(uuid.uuid4())
    _store[scan_id] = {
        "scan_id": scan_id,
        "service": service,
        "region": region,
        "scanned_at": datetime.datetime.utcnow().isoformat() + "Z",
        "summary": summary,
        "findings": findings,
    }
    return scan_id


def get_all_scans() -> list[dict]:
    """Return all scan records (without the full findings list for brevity)."""
    return [
        {k: v for k, v in record.items() if k != "findings"}
        for record in _store.values()
    ]


def get_scan(scan_id: str) -> dict | None:
    return _store.get(scan_id)


def finding_count() -> int:
    return sum(len(r["findings"]) for r in _store.values())
