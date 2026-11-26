import json
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

from .archive import ExtractedArchive
from .findings import make_finding
from .manifest import ManifestResult

URL_PATTERN = re.compile(r"(?i)\bhttps?://[^\s\"'`<>)]+")
MAX_SCAN_BYTES = 2 * 1024 * 1024

TRACKERS = {
    "google-analytics": ("analytics", "A reference to Google Analytics was found."),
    "googletagmanager": ("analytics", "A reference to Google Tag Manager was found."),
    "doubleclick": ("advertising", "A reference to DoubleClick advertising infrastructure was found."),
    "facebook": ("social", "A reference to Facebook infrastructure was found."),
    "connect.facebook": ("social", "A reference to Facebook Connect was found."),
    "segment": ("analytics", "A reference to Segment analytics infrastructure was found."),
    "mixpanel": ("analytics", "A reference to Mixpanel analytics infrastructure was found."),
    "amplitude": ("analytics", "A reference to Amplitude analytics infrastructure was found."),
    "hotjar": ("analytics", "A reference to Hotjar analytics infrastructure was found."),
    "sentry": ("telemetry", "A reference to Sentry telemetry infrastructure was found."),
    "mc.yandex": ("analytics", "A reference to Yandex Metrica was found."),
    "scorecardresearch": ("analytics", "A reference to ScorecardResearch was found."),
    "quantserve": ("advertising", "A reference to QuantServe advertising infrastructure was found."),
}

CATEGORY_WEIGHTS = {
    "critical": 4.0,
    "high": 3.0,
    "medium": 2.0,
    "low": 1.0,
    "info": 0.25,
}

CORRELATIONS = [
    {
        "indicator": "cookies",
        "permissions": ("cookies",),
        "static": ("chrome_cookies", "cookies.getall", "cookie"),
        "explanation": "The extension requests cookie access and static analysis observed a cookie-related call.",
        "permission_only": "The extension requests cookie access; no matching static call was observed.",
        "recommendation": "Restrict cookie access to specific origins and avoid transmitting cookie values to external services.",
    },
    {
        "indicator": "browsing history",
        "permissions": ("history",),
        "static": ("history", "browsing"),
        "explanation": "The extension requests browsing history access and static analysis observed a related indicator.",
        "permission_only": "The extension requests browsing history access; no matching static call was observed.",
        "recommendation": "Remove history access unless it is essential and explain its use in the privacy policy.",
    },
    {
        "indicator": "tabs",
        "permissions": ("tabs", "activetab"),
        "static": ("chrome_tabs", "chrome.tabs", "tab_url"),
        "explanation": "The extension requests tab access and static analysis observed tab-related calls.",
        "permission_only": "The extension requests tab access; no matching static call was observed.",
        "recommendation": "Read only the tab fields needed for the feature and avoid persisting tab URLs.",
    },
    {
        "indicator": "geolocation",
        "permissions": ("geolocation",),
        "static": ("geolocation", "getcurrentposition"),
        "explanation": "The extension requests geolocation access and static analysis observed a location-related call.",
        "permission_only": "The extension requests geolocation access; no matching static call was observed.",
        "recommendation": "Request location only after an explicit user action and avoid sending it to third parties.",
    },
    {
        "indicator": "clipboard",
        "permissions": ("clipboardread", "clipboardwrite"),
        "static": ("clipboard", "readtext", "writetext"),
        "explanation": "The extension requests clipboard access and static analysis observed a clipboard-related call.",
        "permission_only": "The extension requests clipboard access; no matching static call was observed.",
        "recommendation": "Read the clipboard only after user intent and do not upload clipboard contents.",
    },
    {
        "indicator": "downloads",
        "permissions": ("downloads", "downloads.open"),
        "static": ("chrome_downloads", "chrome.downloads", "download("),
        "explanation": "The extension requests download access and static analysis observed a download-related call.",
        "permission_only": "The extension requests download access; no matching static call was observed.",
        "recommendation": "Validate download URLs and filenames and require confirmation before opening files.",
    },
    {
        "indicator": "webRequest",
        "permissions": ("webrequest", "webrequestblocking", "declarativenetrequest"),
        "static": ("webrequest", "web_request"),
        "explanation": "The extension requests request-observation access and static analysis observed a related listener.",
        "permission_only": "The extension requests request-observation access; no matching static call was observed.",
        "recommendation": "Scope request observation to specific origins and prefer declarativeNetRequest where possible.",
    },
]


def _add(findings, rule_id, category, severity, title, message, explanation, evidence, recommendation, **extra):
    findings.append(
        make_finding(
            rule_id=rule_id,
            category=category,
            severity=severity,
            title=title,
            message=message,
            explanation=explanation,
            evidence=evidence,
            recommendation=recommendation,
            source="privacy",
            **extra,
        )
    )


def _read_text(path):
    try:
        if path.stat().st_size > MAX_SCAN_BYTES:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _collect_urls(root, extracted, manifest_result):
    urls = {}
    for archive_file in extracted.files:
        if archive_file.kind not in {"javascript", "html"}:
            continue
        text = _read_text(root / archive_file.path)
        for match in URL_PATTERN.findall(text):
            url = match.rstrip(".,;:)]}'\"")
            if url not in urls:
                urls[url] = archive_file.path
    manifest_text = json.dumps(manifest_result.data, ensure_ascii=False, default=str)
    for match in URL_PATTERN.findall(manifest_text):
        url = match.rstrip(".,;:)]}'\"")
        if url not in urls:
            urls[url] = "manifest.json"
    return urls


def _permission_values(permission_findings):
    values = []
    for finding in permission_findings:
        value = str(finding.get("permission") or finding.get("evidence") or "")
        if value:
            values.append(value)
    return values


def _matches_permission(values, names):
    return [value for value in values if any(name == value.strip().lower() or name in value.strip().lower() for name in names)]


def _matches_static(findings, needles):
    matches = []
    for finding in findings:
        haystack = " ".join(
            str(finding.get(key) or "")
            for key in ("rule_id", "title", "message", "evidence", "path")
        ).lower()
        if any(needle in haystack for needle in needles):
            matches.append(finding)
    return matches


def _category_counts(findings):
    rows = [{"category": finding.get("category", "other"), "indicator": finding.get("rule_id", "unknown")} for finding in findings]
    try:
        import pandas as pd

        frame = pd.DataFrame(rows)
        if frame.empty:
            return {}
        return frame.groupby("category")["indicator"].count().to_dict()
    except Exception:
        counts = Counter()
        for row in rows:
            counts[row["category"]] += 1
        return dict(counts)


def _weighted_score(findings):
    weights = [CATEGORY_WEIGHTS.get(finding.get("severity", "info"), 0.25) for finding in findings]
    try:
        import numpy as np

        return float(np.dot(np.asarray(weights, dtype=float), np.ones(len(weights), dtype=float)))
    except Exception:
        return float(sum(weights))


def analyze_privacy(
    root: Path,
    extracted: ExtractedArchive,
    manifest_result: ManifestResult,
    static_findings: list[dict],
    permission_findings: list[dict],
) -> list[dict]:
    findings = []
    urls = _collect_urls(root, extracted, manifest_result)

    tracker_hits = {}
    for url, source_path in urls.items():
        lowered = url.lower()
        host = urlparse(url).hostname or ""
        for token, (category, description) in TRACKERS.items():
            if token in lowered or token in host.lower():
                tracker_hits.setdefault(token, {"category": category, "description": description, "evidence": []})
                tracker_hits[token]["evidence"].append(f"{source_path}: {url}")

    for token, hit in tracker_hits.items():
        evidence = "; ".join(hit["evidence"][:4])
        _add(
            findings,
            rule_id=f"privacy.tracker.{token.replace('.', '_').replace('-', '_')}",
            category=hit["category"],
            severity="medium" if hit["category"] in {"advertising", "social"} else "low",
            title=f"Privacy indicator: {token}",
            message=hit["description"],
            explanation="Static analysis observed a remote reference associated with this service. This is an indicator only and is not proof of data collection or malicious behavior.",
            evidence=evidence,
            recommendation="Confirm why this endpoint is contacted, disclose it in the privacy policy, and minimize transmitted data.",
            indicator=token,
            remote_url=hit["evidence"][0] if hit["evidence"] else "",
        )

    permission_values = _permission_values(permission_findings)
    for correlation in CORRELATIONS:
        matched_permissions = _matches_permission(permission_values, correlation["permissions"])
        matched_static = _matches_static(static_findings, correlation["static"])
        if not matched_permissions and not matched_static:
            continue
        evidence_parts = []
        if matched_permissions:
            evidence_parts.append("permissions: " + ", ".join(matched_permissions[:4]))
        if matched_static:
            evidence_parts.append(
                "static: " + ", ".join(
                    f"{item.get('rule_id', 'rule')} @ {item.get('path', '')}:{item.get('line', '')}"
                    for item in matched_static[:3]
                )
            )
        if matched_permissions and matched_static:
            severity = "high"
            explanation = correlation["explanation"] + " These are static indicators, not proof of behavior."
        else:
            severity = "medium" if matched_permissions else "low"
            explanation = correlation["permission_only"] + " This is a static indicator, not proof of behavior."
        _add(
            findings,
            rule_id=f"privacy.indicator.{correlation['indicator'].replace(' ', '_')}",
            category="data-access",
            severity=severity,
            title=f"Privacy indicator: {correlation['indicator']}",
            message=f"Static analysis identified a possible {correlation['indicator']} data-access surface.",
            explanation=explanation,
            evidence="; ".join(evidence_parts),
            recommendation=correlation["recommendation"],
            indicator=correlation["indicator"],
        )

    broad_matches = [
        finding
        for finding in permission_findings
        if str(finding.get("category", "")).lower() == "host_permissions"
        and finding.get("severity") in {"high", "critical"}
    ]
    broad_manifest = [
        finding for finding in manifest_result.findings if "broad" in str(finding.get("rule_id", "")).lower()
    ]
    if broad_matches or broad_manifest:
        evidence_values = [
            str(finding.get("evidence") or finding.get("permission") or "")
            for finding in broad_matches + broad_manifest
        ]
        evidence_values = [value for value in evidence_values if value]
        _add(
            findings,
            rule_id="privacy.indicator.broad_host_access",
            category="host-access",
            severity="high",
            title="Privacy indicator: broad host access",
            message="The extension declares broad access to many websites.",
            explanation="Broad host access can expose browsing-related data to extension code. This is a static indicator, not proof of behavior.",
            evidence="; ".join(evidence_values[:4]),
            recommendation="Replace broad match patterns with explicit origins and document why each origin is required.",
            indicator="broad host access",
        )

    if findings:
        counts = _category_counts(findings)
        score = _weighted_score(findings)
        category_summary = ", ".join(f"{name}: {count}" for name, count in sorted(counts.items()))
        _add(
            findings,
            rule_id="privacy.indicator_summary",
            category="summary",
            severity="info",
            title="Privacy indicator summary",
            message=f"Static analysis collected {len(findings)} privacy indicators with weighted score {score:.2f}.",
            explanation="Privacy indicators are derived from static patterns and permission metadata; they are not proof of malicious behavior.",
            evidence=category_summary,
            recommendation="Review each indicator in context and validate actual runtime behavior before drawing conclusions.",
            indicator="summary",
        )

    return findings
