import re

SEVERITY_ORDER = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

TOKEN_PATTERN = re.compile(r"(?i)(token|secret|api[_-]?key|password|authorization)\s*[:=]\s*[\"']?[^\s\"',;]+")
EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
LONG_SECRET_PATTERN = re.compile(r"\b[A-Fa-f0-9]{32,}\b")
QUERY_PATTERN = re.compile(r"\?[^\s\"'<>]+")


def mask_evidence(value, limit=400):
    text = "" if value is None else str(value)
    text = TOKEN_PATTERN.sub(lambda match: match.group(1) + "=[REDACTED]", text)
    text = EMAIL_PATTERN.sub("[EMAIL_REDACTED]", text)
    text = LONG_SECRET_PATTERN.sub("[HEX_REDACTED]", text)
    text = QUERY_PATTERN.sub("?[QUERY_REDACTED]", text)
    text = " ".join(text.split())
    if len(text) > limit:
        return text[: limit - 3] + "..."
    return text


def make_finding(
    rule_id,
    category,
    severity,
    title,
    message,
    explanation="",
    evidence="",
    recommendation="",
    path="",
    line=None,
    column=None,
    source="custom",
    **extra,
):
    if severity not in SEVERITY_ORDER:
        raise ValueError(f"Unsupported severity: {severity}")
    finding = {
        "rule_id": rule_id,
        "category": category,
        "severity": severity,
        "title": title,
        "message": message,
        "explanation": explanation or message,
        "evidence": mask_evidence(evidence),
        "recommendation": recommendation,
        "path": path,
        "line": line,
        "column": column,
        "source": source,
    }
    finding.update(extra)
    return finding
