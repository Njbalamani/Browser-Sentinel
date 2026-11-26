from ..models import ManifestAnalysis
from .suppressions import filter_suppressed, fingerprint_for


def _attribute(value, *names, default=""):
    for name in names:
        if isinstance(value, dict):
            found = value.get(name)
        else:
            found = getattr(value, name, None)
        if found is not None and str(found) != "":
            return found
    return default


def findings_for_version(version, organization=None, include_suppressed=False):
    findings = []
    try:
        manifest = version.manifest_analysis
    except (ManifestAnalysis.DoesNotExist, AttributeError):
        manifest = None

    if manifest is not None:
        for item in filter_suppressed(
            manifest.findings or [], organization, "manifest", include_suppressed
        ):
            findings.append((fingerprint_for(item, "manifest"), "manifest", item))
        for item in filter_suppressed(
            manifest.permission_findings.all(), organization, "permission", include_suppressed
        ):
            findings.append((fingerprint_for(item, "permission"), "permission", item))

    for item in filter_suppressed(
        version.static_findings.all(), organization, "static", include_suppressed
    ):
        findings.append((fingerprint_for(item, "static"), "static", item))
    for item in filter_suppressed(
        version.privacy_findings.all(), organization, "privacy", include_suppressed
    ):
        findings.append((fingerprint_for(item, "privacy"), "privacy", item))
    return findings


def _describe(fingerprint, kind, finding):
    return {
        "fingerprint": fingerprint,
        "kind": kind,
        "severity": str(_attribute(finding, "severity", default="info")),
        "title": str(_attribute(finding, "title", "message", "rule_id", "permission", "indicator", default="Finding")),
        "path": str(_attribute(finding, "path", default="")),
        "line": _attribute(finding, "line", default=None),
    }


def _score_data(version):
    try:
        assessment = version.risk_assessment
    except AttributeError:
        return {"score": None, "level": ""}
    if assessment is None:
        return {"score": None, "level": ""}
    return {"score": assessment.score, "level": assessment.level}


def compare_versions(previous, current, organization=None, include_suppressed=False):
    if previous is None:
        return {
            "previous": None,
            "current": str(current.pk) if current is not None else None,
            "new": [],
            "resolved": [],
            "unchanged": [],
            "score_delta": None,
            "level_delta": "",
            "rule_pack_versions": {
                "previous": "",
                "current": str(getattr(current, "rule_pack_version", "") or "") if current else "",
            },
        }

    previous_map = {
        key: (kind, item)
        for key, kind, item in findings_for_version(
            previous, organization, include_suppressed
        )
    }
    current_map = {
        key: (kind, item)
        for key, kind, item in findings_for_version(
            current, organization, include_suppressed
        )
    }
    new_keys = sorted(set(current_map) - set(previous_map))
    resolved_keys = sorted(set(previous_map) - set(current_map))
    unchanged_keys = sorted(set(current_map) & set(previous_map))

    previous_score = _score_data(previous)["score"]
    current_score = _score_data(current)["score"]
    score_delta = (
        current_score - previous_score
        if previous_score is not None and current_score is not None
        else None
    )

    return {
        "previous": str(previous.pk),
        "current": str(current.pk) if current is not None else None,
        "new": [_describe(key, current_map[key][0], current_map[key][1]) for key in new_keys],
        "resolved": [
            _describe(key, previous_map[key][0], previous_map[key][1])
            for key in resolved_keys
        ],
        "unchanged": [
            _describe(key, current_map[key][0], current_map[key][1])
            for key in unchanged_keys
        ],
        "score_delta": score_delta,
        "level_delta": " -> ".join(
            filter(
                None,
                [
                    _score_data(previous)["level"],
                    _score_data(current)["level"],
                ],
            )
        ),
        "rule_pack_versions": {
            "previous": str(getattr(previous, "rule_pack_version", "") or ""),
            "current": str(getattr(current, "rule_pack_version", "") or ""),
        },
    }
