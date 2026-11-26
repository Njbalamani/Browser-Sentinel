import shutil
import time

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from ..models import (
    AuditLog,
    ExtensionPackage,
    ExtensionVersion,
    JavaScriptFile,
    ManifestAnalysis,
    PermissionFinding,
    PrivacyFinding,
    RiskAssessment,
    ScanHistory,
    SecurityRecommendation,
    StaticScanResult,
)
from .ai import RiskExplainer
from .archive import extract_archive
from .findings import mask_evidence
from .javascript import scan_javascript_files
from .manifest import analyze_manifest
from .pdf import generate_pdf_report
from .permissions import analyze_permissions
from .privacy import analyze_privacy
from .python_ast import scan_python_files
from .rules import javascript_rules_from_pack, resolve_profile
from .semgrep import scan_with_semgrep
from .suppressions import filter_suppressed

SEVERITIES = {"critical", "high", "medium", "low", "info"}
LEVELS = {"critical", "high", "medium", "low"}


class ScanTimeoutError(Exception):
    pass


def _check_timeout(started, limit, stage):
    if limit > 0 and time.monotonic() - started > limit:
        raise ScanTimeoutError(f"Analysis timed out during {stage}.")


def _truncate(value, length):
    return ("" if value is None else str(value))[:length]


def _positive_int(value, default=None):
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return number if number > 0 else default


def _severity(value):
    severity = str(value or "info").lower()
    return severity if severity in SEVERITIES else "info"


def _level(value, score):
    level = str(value or "").lower()
    if level in LEVELS:
        return level
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


def _mask_findings(findings):
    masked = []
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        item = dict(finding)
        item["evidence"] = mask_evidence(item.get("evidence"))
        masked.append(item)
    return masked


def _value(finding, *keys, default=""):
    for key in keys:
        value = finding.get(key)
        if value is not None and str(value) != "":
            return value
    return default


def _limit_findings(findings, maximum):
    hard_limit = max(1, int(getattr(settings, "BS_HARD_FINDING_LIMIT", 1000)))
    limit = _positive_int(maximum, default=hard_limit) or hard_limit
    limit = min(limit, hard_limit)
    if len(findings) <= limit:
        return findings
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    ordered = sorted(
        findings,
        key=lambda item: (rank.get(str(item.get("severity") or "info").lower(), 5), str(item.get("rule_id") or "")),
    )
    return ordered[:limit]


def _create_version(package, metadata, rule_pack_version=""):
    manifest_version = _positive_int(metadata.get("manifest_version"), default=1)
    return ExtensionVersion.objects.create(
        package=package,
        name=_truncate(metadata.get("name") or package.original_name or "Unknown extension", 255) or "Unknown extension",
        version=_truncate(metadata.get("version") or "0.0.0", 100) or "0.0.0",
        manifest_version=min(manifest_version, 32767),
        description=str(metadata.get("description") or ""),
        rule_pack_version=_truncate(rule_pack_version, 100),
    )


def _create_manifest_analysis(version, manifest_result):
    metadata = manifest_result.metadata
    return ManifestAnalysis.objects.create(
        version=version,
        raw_manifest=manifest_result.data,
        manifest_version=version.manifest_version,
        name=version.name,
        version_label=version.version,
        description=version.description,
        permissions=metadata.get("permissions") or [],
        host_permissions=metadata.get("host_permissions") or [],
        configuration=metadata.get("configuration") or {},
        findings=_mask_findings(manifest_result.findings),
    )


def _create_permission_findings(manifest_analysis, findings):
    for finding in findings:
        PermissionFinding.objects.create(
            analysis=manifest_analysis,
            permission=_truncate(_value(finding, "permission", "evidence", "rule_id", default="unknown"), 255) or "unknown",
            category=_truncate(finding.get("category") or "permissions", 100),
            severity=_severity(finding.get("severity")),
            title=_truncate(_value(finding, "title", "rule_id", default="Permission finding"), 255),
            explanation=str(finding.get("explanation") or finding.get("message") or ""),
            evidence=mask_evidence(finding.get("evidence")),
            recommendation=str(finding.get("recommendation") or ""),
        )


def _create_javascript_files(version, extracted):
    file_map = {}
    for archive_file in extracted.files:
        if archive_file.kind not in {"javascript", "html"}:
            continue
        file_map[archive_file.path] = JavaScriptFile.objects.create(
            version=version,
            path=_truncate(archive_file.path, 1024),
            size_bytes=max(0, _positive_int(archive_file.size, default=0)),
            sha256=_truncate(archive_file.sha256, 64),
            is_javascript=archive_file.kind == "javascript",
            is_html=archive_file.kind == "html",
        )
    return file_map


def _create_static_findings(version, findings, file_map):
    for finding in findings:
        path = _truncate(finding.get("path") or "", 1024)
        StaticScanResult.objects.create(
            version=version,
            file=file_map.get(finding.get("path")),
            rule_id=_truncate(_value(finding, "rule_id", default="static.finding"), 100),
            category=_truncate(finding.get("category") or "static", 100),
            severity=_severity(finding.get("severity")),
            title=_truncate(_value(finding, "title", "rule_id", default="Static finding"), 255),
            message=str(finding.get("message") or ""),
            explanation=str(finding.get("explanation") or ""),
            path=path,
            line=_positive_int(finding.get("line")),
            column=_positive_int(finding.get("column")),
            evidence=mask_evidence(finding.get("evidence")),
            recommendation=str(finding.get("recommendation") or ""),
            source=_truncate(finding.get("source") or "custom", 50),
        )


def _create_privacy_findings(version, findings):
    for finding in findings:
        PrivacyFinding.objects.create(
            version=version,
            indicator=_truncate(_value(finding, "indicator", "rule_id", default="privacy.indicator"), 255),
            category=_truncate(finding.get("category") or "privacy", 100),
            severity=_severity(finding.get("severity")),
            title=_truncate(_value(finding, "title", "rule_id", default="Privacy finding"), 255),
            explanation=str(finding.get("explanation") or finding.get("message") or ""),
            evidence=mask_evidence(finding.get("evidence")),
            recommendation=str(finding.get("recommendation") or ""),
        )


def _create_assessment(version, assessment):
    score = _positive_int(assessment.get("score"), default=0) or 0
    score = min(100, score)
    risk = RiskAssessment.objects.create(
        version=version,
        score=score,
        level=_level(assessment.get("level"), score),
        summary=str(assessment.get("summary") or ""),
        model_version=_truncate(assessment.get("model_version") or "local-tfidf-logreg-v1", 100),
        factors=assessment.get("factors") or {},
    )
    for recommendation in assessment.get("recommendations") or []:
        if not isinstance(recommendation, dict):
            continue
        priority = _positive_int(recommendation.get("priority"), default=3) or 3
        SecurityRecommendation.objects.create(
            assessment=risk,
            title=_truncate(_value(recommendation, "title", default="Recommendation"), 255),
            detail=str(recommendation.get("detail") or ""),
            priority=min(priority, 99),
            category=_truncate(recommendation.get("category") or "general", 100),
        )
    return risk


def analyze_package(package_id, history_id=None, progress_callback=None) -> ExtensionVersion:
    package = None
    history = None
    root = None
    started = time.monotonic()
    timeout = max(0, int(getattr(settings, "BS_SCAN_TIMEOUT_SECONDS", 120)))

    def report(value, stage):
        if history is not None:
            history.progress = value
            history.stage = stage
            history.save(update_fields=["progress", "stage"])
        if progress_callback is not None:
            progress_callback(value, stage)

    try:
        with transaction.atomic():
            package = ExtensionPackage.objects.select_related(
                "organization", "uploaded_by", "profile"
            ).get(id=package_id)
            profile, rule_pack = resolve_profile(package)
            javascript_rules = javascript_rules_from_pack(rule_pack)
            rule_pack_version = str(getattr(rule_pack, "version", "") or "")
            enable_javascript = bool(getattr(profile, "enable_javascript", True)) if profile else True
            enable_python_ast = bool(getattr(profile, "enable_python_ast", True)) if profile else True
            enable_semgrep = bool(getattr(profile, "enable_semgrep", False)) if profile else False
            enable_privacy = bool(getattr(profile, "enable_privacy", True)) if profile else True
            max_findings = _positive_int(getattr(profile, "max_findings", 0), default=0) if profile else 0
            package.status = ExtensionPackage.Status.ANALYZING
            package.error = ""
            package.save(update_fields=["status", "error"])
            if history_id:
                history = ScanHistory.objects.filter(package=package, pk=history_id).first()
            if history is None:
                history = ScanHistory.objects.create(
                    package=package,
                    status=ScanHistory.Status.ANALYZING,
                    triggered_by=package.uploaded_by,
                )
            history.status = ScanHistory.Status.ANALYZING
            history.error = ""
            history.progress = 5
            history.stage = "starting"
            history.save(update_fields=["status", "error", "progress", "stage"])
            report(5, "starting")

            with package.file.open("rb") as uploaded_file:
                extracted = extract_archive(uploaded_file)
            root = extracted.root
            _check_timeout(started, timeout, "archive extraction")
            report(20, "archive")

            manifest_result = analyze_manifest(root, extracted)
            _check_timeout(started, timeout, "manifest analysis")
            report(35, "manifest")
            metadata = manifest_result.metadata
            permission_findings = analyze_permissions(
                metadata.get("permissions"),
                metadata.get("host_permissions"),
                metadata.get("manifest_version"),
            )
            javascript_findings = (
                scan_javascript_files(root, extracted, rules=javascript_rules)
                if enable_javascript
                else []
            )
            python_findings = scan_python_files(root, extracted) if enable_python_ast else []
            semgrep_findings = scan_with_semgrep(root) if enable_semgrep else []
            static_findings = _limit_findings(
                javascript_findings + python_findings + semgrep_findings, max_findings
            )
            privacy_findings = (
                _limit_findings(
                    analyze_privacy(
                        root,
                        extracted,
                        manifest_result,
                        static_findings,
                        permission_findings,
                    ),
                    max_findings,
                )
                if enable_privacy
                else []
            )
            _check_timeout(started, timeout, "static analysis")
            report(55, "static")
            organization = package.organization
            scored_manifest = filter_suppressed(
                manifest_result.findings, organization, "manifest"
            )
            scored_permissions = filter_suppressed(
                permission_findings, organization, "permission"
            )
            scored_static = filter_suppressed(static_findings, organization, "static")
            scored_privacy = filter_suppressed(privacy_findings, organization, "privacy")
            _check_timeout(started, timeout, "privacy analysis")
            report(70, "privacy")
            assessment = RiskExplainer().assess(
                scored_manifest,
                scored_permissions,
                scored_static,
                scored_privacy,
                metadata,
            )
            report(85, "scoring")

            version = _create_version(package, metadata, rule_pack_version)
            manifest_analysis = _create_manifest_analysis(version, manifest_result)
            _create_permission_findings(manifest_analysis, permission_findings)
            file_map = _create_javascript_files(version, extracted)
            _create_static_findings(version, static_findings, file_map)
            _create_privacy_findings(version, privacy_findings)
            risk = _create_assessment(version, assessment)
            generate_pdf_report(version, generated_by=package.uploaded_by)

            finished_at = timezone.now()
            package.status = ExtensionPackage.Status.COMPLETED
            package.save(update_fields=["status"])
            history.status = ScanHistory.Status.COMPLETED
            history.version = version
            history.finished_at = finished_at
            history.error = ""
            history.progress = 100
            history.stage = "completed"
            history.save(
                update_fields=[
                    "status",
                    "version",
                    "finished_at",
                    "error",
                    "progress",
                    "stage",
                ]
            )
            report(100, "completed")

            AuditLog.objects.create(
                organization=package.organization,
                user=package.uploaded_by,
                action="analysis.completed",
                target_type="ExtensionPackage",
                target_id=str(package.id),
                metadata={
                    "score": risk.score,
                    "level": risk.level,
                    "profile": str(getattr(profile, "name", "") or ""),
                    "rule_pack": rule_pack_version,
                    "counts": {
                        "manifest": len(manifest_result.findings),
                        "permissions": len(permission_findings),
                        "static": len(static_findings),
                        "privacy": len(privacy_findings),
                        "files": len(extracted.files),
                    },
                    "suppressed": (
                        len(manifest_result.findings)
                        - len(scored_manifest)
                        + len(permission_findings)
                        - len(scored_permissions)
                        + len(static_findings)
                        - len(scored_static)
                        + len(privacy_findings)
                        - len(scored_privacy)
                    ),
                },
            )
            return version
    except Exception as exc:
        try:
            error_text = str(exc)[:2000]
            if package is not None:
                package.status = ExtensionPackage.Status.FAILED
                package.error = error_text
                package.save(update_fields=["status", "error"])
            if history is not None:
                history.status = ScanHistory.Status.FAILED
                history.version = None
                history.error = error_text
                history.finished_at = timezone.now()
                history.stage = "failed"
                history.save()
            AuditLog.objects.create(
                organization=getattr(package, "organization", None),
                user=getattr(package, "uploaded_by", None),
                action="analysis.failed",
                target_type="ExtensionPackage",
                target_id=str(package_id),
                metadata={"error": error_text[:500]},
            )
        except Exception:
            pass
        raise
    finally:
        if root is not None:
            shutil.rmtree(root, ignore_errors=True)
