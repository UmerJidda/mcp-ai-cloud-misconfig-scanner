"""
Risk scoring utility.

Consumes a severity_summary / severity_counts dict and returns a single
risk_level plus the raw breakdown that justified it.
"""

_LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def calculate_risk(severity_summary: dict) -> dict:
    """
    Parameters
    ----------
    severity_summary : dict
        Keys: CRITICAL, HIGH, MEDIUM, LOW  (missing keys default to 0).

    Returns
    -------
    {
        "risk_level":      "CRITICAL" | "HIGH" | "MEDIUM" | "LOW",
        "score_breakdown": { "CRITICAL": int, "HIGH": int, ... }
    }
    """
    counts = {lvl: int(severity_summary.get(lvl, 0)) for lvl in _LEVELS}

    if counts["CRITICAL"] > 0:
        risk_level = "CRITICAL"
    elif counts["HIGH"] > 5:
        risk_level = "HIGH"
    elif counts["HIGH"] > 0:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "risk_level": risk_level,
        "score_breakdown": counts,
    }
