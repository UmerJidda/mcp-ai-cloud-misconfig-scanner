"""
Intelligent summary utility.

Groups findings by issue keyword categories and surfaces the top issues
so callers get an instant human-readable picture without reading every finding.
"""

from collections import Counter

# Ordered list of (category_key, display_label, keyword_set)
# A finding's issue string is matched against all keywords; first match wins.
_CATEGORIES: list[tuple[str, str, set[str]]] = [
    ("public_exposure",   "Public exposure",    {"public", "internet", "0.0.0.0", "::/0", "unrestricted"}),
    ("encryption_issues", "Encryption issues",  {"encrypt", "kms", "sse", "aes"}),
    ("network_exposure",  "Network exposure",   {"security group", "sg", "port", "ingress", "firewall"}),
    ("access_issues",     "Access / IAM issues",{"access", "policy", "permission", "acl", "iam", "role"}),
    ("data_protection",   "Data protection",    {"versioning", "backup", "retention", "lifecycle"}),
    ("imds_risk",         "IMDS / metadata risk",{"imds", "metadata", "tokens", "imdsv1", "imdsv2", "ssrf"}),
]


def _classify(issue: str) -> str | None:
    """Return the first matching category key, or None."""
    lower = issue.lower()
    for key, _label, keywords in _CATEGORIES:
        if any(kw in lower for kw in keywords):
            return key
    return None


def generate_summary(findings: list[dict]) -> dict:
    """
    Parameters
    ----------
    findings : list[dict]
        Canonical finding dicts (resource, issue, severity, details).

    Returns
    -------
    {
        "top_issues":  [str, ...],          # ≤3 most common issue strings
        "counts": {
            "public_exposure":   int,
            "encryption_issues": int,
            "network_exposure":  int,
            "access_issues":     int,
            "data_protection":   int,
            "imds_risk":         int,
            "other":             int,
        }
    }
    """
    category_counts: Counter = Counter()
    issue_counter: Counter = Counter()

    for f in findings:
        issue: str = f.get("issue", "")
        if issue:
            issue_counter[issue] += 1

        cat = _classify(issue)
        category_counts[cat if cat else "other"] += 1

    # Build counts dict — every category present even if zero
    counts: dict[str, int] = {key: category_counts.get(key, 0) for key, *_ in _CATEGORIES}
    counts["other"] = category_counts.get("other", 0)

    top_issues = [issue for issue, _ in issue_counter.most_common(3)]

    return {
        "top_issues": top_issues,
        "counts": counts,
    }
