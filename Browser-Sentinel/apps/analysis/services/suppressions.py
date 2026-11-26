
from django.core.exceptions import ObjectDoesNotExist
from django.db.models import Q
from django.utils import timezone

from ..models import (
    ExtensionVersion,
    FindingSuppression,
    PermissionFinding,
    PrivacyFinding,
    StaticScanResult,
)

KIND_MODELS = {
    "permission": PermissionFinding,
    "static": StaticScanResult,
    "privacy": PrivacyFinding,
}


def kind_for(value):
    if isinstance(value, PermissionFinding):
        return "permission"
    if isinstance(value, StaticScanResult):
        return "static"
    if isinstance(value, PrivacyFinding):
        return "privacy"
    if isinstance(value, dict):
        return "manifest"
    return ""


def kind_from_content_type(content_type):
    if content_type is None:
        return ""
    model_name = getattr(content_type, "model", "") or ""
    for kind, model in KIND_MODELS.items():
        if model._meta.model_name == model_name:
            return kind
    return model_name


def _attribute(value, *names, default=""):
    for name in names:
        if isinstance(value, dict):
            found = value.get(name)
        else:
            found = getattr(value, name, None)
        if found is not None and str(found) != "":
            return found
    return default


def fingerprint_for(value, kind=None):
    resolved_kind = kind or kind_for(value)
    identifier = _attribute(
        value,
        "permission",
        "rule_id",
        "indicator",
        "identifier",
        default="finding",
    )
    path = _attribute(value, "path", default="")
    line = _attribute(value, "line", default="")
    return "|".join([resolved_kind or "finding", str(identifier), str(path), str(line)])


def active_fingerprints(organization=None, now=None):
    now = now or timezone.now()
    queryset = FindingSuppression.objects.filter(
        Q(expires_at__isnull=True) | Q(expires_at__gt=now)
    )
    if organization is None:
        queryset = queryset.filter(organization__isnull=True)
    else:
        queryset = queryset.filter(
            Q(organization=organization) | Q(organization__isnull=True)
        )
    return set(queryset.values_list("fingerprint", flat=True))


def is_suppressed(value, organization=None, kind=None, now=None):
    return fingerprint_for(value, kind) in active_fingerprints(organization, now=now)


def filter_suppressed(values, organization=None, kind=None, include_suppressed=False):
    items = list(values or [])
    if include_suppressed:
        return items
    active = active_fingerprints(organization)
    return [item for item in items if fingerprint_for(item, kind) not in active]


def organization_for(version):
    package = getattr(version, "package", None)
    return getattr(package, "organization", None)


def rescore_version(version, organization=None):
    from ..models import RiskAssessment, SecurityRecommendation
    from .ai import RiskExplainer
    from .pdf import generate_pdf_report

    organization = organization if organization is not None else organization_for(version)
    manifest = getattr(version, "manifest_analysis", None)
    manifest_findings = list(getattr(manifest, "findings", None) or [])
    permission_findings = list(
        getattr(manifest, "permission_findings", None).all()
        if manifest is not None and hasattr(manifest, "permission_findings")
        else []
    )
    static_findings = list(version.static_findings.all())
    privacy_findings = list(version.privacy_findings.all())

    scored_manifest = filter_suppressed(manifest_findings, organization, "manifest")
    scored_permissions = filter_suppressed(permission_findings, organization, "permission")
    scored_static = filter_suppressed(static_findings, organization, "static")
    scored_privacy = filter_suppressed(privacy_findings, organization, "privacy")
    metadata = {
        "name": version.name,
        "version": version.version,
        "manifest_version": version.manifest_version,
    }
    result = RiskExplainer().assess(
        scored_manifest,
        scored_permissions,
        scored_static,
        scored_privacy,
        metadata,
    )

    assessment = getattr(version, "risk_assessment", None)
    if assessment is None:
        assessment = RiskAssessment.objects.create(
            version=version,
            score=result["score"],
            level=result["level"],
            summary=result["summary"],
            model_version=result["model_version"],
            factors=result["factors"],
        )
    else:
        assessment.score = result["score"]
        assessment.level = result["level"]
        assessment.summary = result["summary"]
        assessment.model_version = result["model_version"]
        assessment.factors = result["factors"]
        assessment.save()
        assessment.recommendations.all().delete()

    for recommendation in result.get("recommendations") or []:
        SecurityRecommendation.objects.create(
            assessment=assessment,
            title=str(recommendation.get("title") or "Recommendation")[:255],
            detail=str(recommendation.get("detail") or ""),
            priority=int(recommendation.get("priority") or 3),
            category=str(recommendation.get("category") or "general")[:100],
        )

    generate_pdf_report(version, generated_by=None)
    return assessment


def _version_has_fingerprint(version, fingerprint):
    try:
        manifest = version.manifest_analysis
    except (AttributeError, ObjectDoesNotExist):
        manifest = None

    if manifest is not None:
        for item in manifest.findings or []:
            if fingerprint_for(item, "manifest") == fingerprint:
                return True
        for item in manifest.permission_findings.all():
            if fingerprint_for(item, "permission") == fingerprint:
                return True

    for kind, relation in (("static", "static_findings"), ("privacy", "privacy_findings")):
        for item in getattr(version, relation).all():
            if fingerprint_for(item, kind) == fingerprint:
                return True
    return False


def versions_for_fingerprint(fingerprint, organization=None):
    queryset = ExtensionVersion.objects.select_related("package").all()
    if organization is not None:
        queryset = queryset.filter(package__organization=organization)
    return [
        version
        for version in queryset
        if _version_has_fingerprint(version, fingerprint)
    ]


def rescore_fingerprint(fingerprint, organization=None):
    versions = versions_for_fingerprint(fingerprint, organization)
    for version in versions:
        rescore_version(version, organization)
    return versions
