import hashlib
import shutil
from datetime import timedelta
from pathlib import Path

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.views import LoginView
from django.core.exceptions import PermissionDenied, ValidationError
from django.db.models import Count, Q, QuerySet
from django.http import FileResponse, Http404
from django.shortcuts import redirect, render
from django.utils import timezone

from apps.analysis import audits
from apps.analysis.models import (
    AnalysisProfile,
    AuditLog,
    ExtensionPackage,
    ManifestAnalysis,
    PermissionFinding,
    PrivacyFinding,
    Report,
    RiskAssessment,
    ScanHistory,
    StaticScanResult,
)
from apps.analysis.services.archive import ArchiveValidationError, extract_archive
from apps.analysis.services.comparison import compare_versions
from apps.analysis.services.engine import analyze_package
from apps.analysis.services.suppressions import active_fingerprints, fingerprint_for
from apps.analysis.tasks import analyze_package_task
from apps.analysis.views import build_dashboard_context, record_queue_failure

login_view = LoginView.as_view(
    template_name="dashboard/login.html",
    redirect_authenticated_user=True,
)


ORG_PATHS = {
    AnalysisProfile: "organization",
    AuditLog: "organization",
    ExtensionPackage: "organization",
    ManifestAnalysis: "version__package__organization",
    PermissionFinding: "analysis__version__package__organization",
    PrivacyFinding: "version__package__organization",
    Report: "version__package__organization",
    RiskAssessment: "version__package__organization",
    ScanHistory: "package__organization",
    StaticScanResult: "version__package__organization",
}

OWNER_PATHS = {
    AnalysisProfile: "created_by",
    AuditLog: "user",
    ExtensionPackage: "uploaded_by",
    ManifestAnalysis: "version__package__uploaded_by",
    PermissionFinding: "analysis__version__package__uploaded_by",
    PrivacyFinding: "version__package__uploaded_by",
    Report: "version__package__uploaded_by",
    RiskAssessment: "version__package__uploaded_by",
    ScanHistory: "package__uploaded_by",
    StaticScanResult: "version__package__uploaded_by",
}

SAMPLES = (
    {"name": "safe_extension.zip", "label": "Safe extension", "description": "MV3 popup with inert logging."},
    {"name": "high_risk_sample.zip", "label": "High-risk sample", "description": "Broad permissions and placeholder endpoints."},
    {"name": "path_traversal_sample.zip", "label": "Path traversal sample", "description": "Rejected by archive validation."},
)

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
FINDING_TYPES = [
    ("permission", "Permission"),
    ("static", "Static"),
    ("privacy", "Privacy"),
]


def _field_path(model, mapping):
    path = mapping.get(model)
    if path:
        return path
    for field in model._meta.get_fields():
        if field.name in {"organization", "user"}:
            return field.name
    return None


def _scoped_queryset(source, user):
    queryset = source if isinstance(source, QuerySet) else source.objects.all()
    if not getattr(user, "is_authenticated", False):
        return queryset.none()
    if getattr(user, "is_superuser", False):
        return queryset

    model = queryset.model
    organization_path = _field_path(model, ORG_PATHS)
    if organization_path is None:
        return queryset.none()

    organization = getattr(user, "organization", None)
    if organization is not None:
        if model is AnalysisProfile:
            return queryset.filter(
                Q(organization=organization) | Q(organization__isnull=True)
            )
        return queryset.filter(**{organization_path: organization})

    condition = Q(**{f"{organization_path}__isnull": True})
    owner_path = _field_path(model, OWNER_PATHS)
    if owner_path:
        condition |= Q(**{owner_path: user})
    if model is ScanHistory:
        condition |= Q(triggered_by=user)
    return queryset.filter(condition)


def _scoped_packages(user):
    return _scoped_queryset(ExtensionPackage, user).select_related(
        "organization", "uploaded_by", "profile"
    )


def _get_scoped_object(source, user, **lookup):
    base = source if isinstance(source, QuerySet) else source.objects.all()
    obj = _scoped_queryset(base, user).filter(**lookup).first()
    if obj is not None:
        return obj
    if base.filter(**lookup).exists():
        raise PermissionDenied("You do not have access to this resource.")
    raise Http404("Resource not found.")


def _require_analyze(user):
    if not getattr(user, "is_superuser", False) and not getattr(user, "can_analyze", False):
        raise PermissionDenied("Your role cannot upload or analyze packages.")


def _require_admin(user):
    if not getattr(user, "is_superuser", False) and getattr(user, "role", None) not in {"owner", "admin"}:
        raise PermissionDenied("Your role cannot view audit logs.")


def _upload_context(request, profiles, profile_id=""):
    return {
        "profiles": profiles,
        "selected_profile_id": str(profile_id or ""),
        "max_upload_mb": int(getattr(settings, "BS_MAX_UPLOAD_MB", 25)),
        "samples": SAMPLES,
    }


def logout_view(request):
    logout(request)
    return redirect("dashboard:login")


@login_required(login_url="dashboard:login")
def dashboard_view(request):
    context = build_dashboard_context(request.user)
    summary = context["summary"]

    severities = {level: int(summary["risk_distribution"].get(level, 0)) for level in SEVERITY_ORDER}
    risk_levels = {
        level: _scoped_queryset(RiskAssessment, request.user).filter(level=level).count()
        for level in ("critical", "high", "medium", "low")
    }

    today = timezone.localdate()
    start_date = today - timedelta(days=13)
    activity_rows = (
        _scoped_queryset(ScanHistory, request.user)
        .filter(started_at__date__gte=start_date)
        .values("started_at__date")
        .annotate(total=Count("id"))
    )
    activity_counts = {row["started_at__date"]: row["total"] for row in activity_rows}
    activity = []
    for offset in range(14):
        day = start_date + timedelta(days=offset)
        activity.append(
            {
                "date": day.isoformat(),
                "label": day.strftime("%b %d"),
                "count": activity_counts.get(day, 0),
            }
        )

    permission_rows = (
        _scoped_queryset(PermissionFinding, request.user)
        .values("permission")
        .annotate(total=Count("id"))
        .order_by("-total")[:12]
    )
    permission_network = [
        {"permission": row["permission"], "count": row["total"]} for row in permission_rows
    ]

    chart_payload = {
        "riskLevels": risk_levels,
        "severities": severities,
        "activity": activity,
        "permissionNetwork": permission_network,
    }
    context.update(
        {
            "severity_distribution": severities,
            "risk_levels": risk_levels,
            "activity_series": activity,
            "chart_payload": chart_payload,
            "max_upload_mb": int(getattr(settings, "BS_MAX_UPLOAD_MB", 25)),
        }
    )
    return render(request, "dashboard/index.html", context)


@login_required(login_url="dashboard:login")
def upload_view(request):
    _require_analyze(request.user)
    profiles = _scoped_queryset(AnalysisProfile, request.user).select_related(
        "rule_pack", "organization"
    )

    if request.method != "POST":
        return render(
            request,
            "dashboard/upload.html",
            _upload_context(request, profiles, request.GET.get("profile_id", "")),
        )

    uploaded = request.FILES.get("file")
    profile_id = (request.POST.get("profile_id") or "").strip()
    profile = None
    if profile_id:
        try:
            profile = profiles.filter(pk=profile_id).first()
        except (ValueError, ValidationError):
            profile = None
        if profile is None:
            messages.error(request, "Select an analysis profile available to your organization.")
            return render(
                request, "dashboard/upload.html", _upload_context(request, profiles, profile_id)
            )

    if uploaded is None:
        messages.error(request, "Choose a ZIP archive to upload.")
        return render(request, "dashboard/upload.html", _upload_context(request, profiles, profile_id))

    max_bytes = int(getattr(settings, "BS_MAX_UPLOAD_MB", 25)) * 1024 * 1024
    if Path(uploaded.name or "").suffix.lower() != ".zip":
        messages.error(request, "Only .zip extension packages are supported.")
        return render(request, "dashboard/upload.html", _upload_context(request, profiles, profile_id))
    if uploaded.size > max_bytes:
        messages.error(
            request,
            f"That archive is larger than the {getattr(settings, 'BS_MAX_UPLOAD_MB', 25)} MB upload limit.",
        )
        return render(request, "dashboard/upload.html", _upload_context(request, profiles, profile_id))

    root = None
    package = None
    try:
        digest = hashlib.sha256()
        uploaded.seek(0)
        for chunk in uploaded.chunks():
            digest.update(chunk)
        uploaded.seek(0)

        archive = extract_archive(uploaded)
        root = getattr(archive, "root", None)
        if root is None and isinstance(archive, (tuple, list)) and archive:
            root = archive[0]

        uploaded.seek(0)
        package = ExtensionPackage.objects.create(
            organization=getattr(request.user, "organization", None),
            uploaded_by=request.user,
            profile=profile,
            original_name=Path(uploaded.name).name,
            file=uploaded,
            sha256=digest.hexdigest(),
            size_bytes=uploaded.size,
        )
        audits.log_audit(
            request,
            "package.uploaded.web",
            target_type="extensionpackage",
            target_id=str(package.pk),
            metadata={
                "original_name": package.original_name,
                "sha256": package.sha256,
                "size_bytes": package.size_bytes,
                "profile": profile.name if profile else "",
            },
        )
    except ArchiveValidationError:
        messages.error(request, "That file is not a supported ZIP archive. Check its contents and try again.")
        return render(request, "dashboard/upload.html", _upload_context(request, profiles, profile_id))
    except Exception:
        messages.error(request, "The upload could not be processed. Please try again.")
        return render(request, "dashboard/upload.html", _upload_context(request, profiles, profile_id))
    finally:
        if root is not None:
            shutil.rmtree(root, ignore_errors=True)

    history = None
    try:
        if getattr(settings, "BS_ANALYZE_SYNC", False):
            analyze_package(str(package.pk))
        else:
            history = ScanHistory.objects.create(
                package=package,
                status=ScanHistory.Status.QUEUED,
                triggered_by=request.user,
                stage="queued",
            )
            analyze_package_task.delay(str(package.pk), str(history.pk))
    except Exception as exc:
        record_queue_failure(request, package, history, exc)
        messages.error(
            request,
            "The package was uploaded, but analysis could not be started. The failure is recorded on the package.",
        )
    else:
        messages.success(request, "Package uploaded. Analysis is now in progress.")

    return redirect("dashboard:package-detail", pk=package.pk)


@login_required(login_url="dashboard:login")
def sample_download_view(request, name):
    _require_analyze(request.user)
    allowed = {item["name"] for item in SAMPLES}
    if name not in allowed:
        raise Http404("Sample not found.")
    path = Path(settings.BASE_DIR) / "sample_extensions" / name
    if not path.is_file():
        raise Http404("Sample not found.")
    return FileResponse(path.open("rb"), as_attachment=True, filename=name)


@login_required(login_url="dashboard:login")
def packages_view(request):
    query = request.GET.get("q", "").strip()
    status = request.GET.get("status", "").strip()
    packages = _scoped_packages(request.user)

    if query:
        packages = packages.filter(
            Q(original_name__icontains=query)
            | Q(sha256__icontains=query)
            | Q(profile__name__icontains=query)
        )
    if status:
        packages = packages.filter(status=status)

    return render(
        request,
        "dashboard/packages.html",
        {
            "packages": packages,
            "query": query,
            "status_filter": status,
            "status_choices": ExtensionPackage.Status.choices,
        },
    )


@login_required(login_url="dashboard:login")
def package_detail_view(request, pk):
    package = _get_scoped_object(ExtensionPackage, request.user, pk=pk)
    version = (
        package.versions.select_related("package")
        .prefetch_related(
            "manifest_analysis__permission_findings",
            "static_findings__file",
            "privacy_findings",
            "risk_assessment__recommendations",
            "reports",
        )
        .order_by("-created_at")
        .first()
    )

    manifest = getattr(version, "manifest_analysis", None) if version else None
    assessment = getattr(version, "risk_assessment", None) if version else None
    recommendations = list(assessment.recommendations.all()) if assessment else []
    reports = list(version.reports.all()) if version else []
    history = list(package.history.select_related("version", "triggered_by").all())
    versions = list(package.versions.order_by("-created_at"))
    previous_version = versions[1] if len(versions) > 1 else None
    organization = getattr(request.user, "organization", None)
    comparison = compare_versions(previous_version, version, organization)
    suppressed = active_fingerprints(organization)

    finding_groups = []
    if version:
        permission_rows = [
            {
                "severity": item.severity,
                "severity_label": item.get_severity_display(),
                "title": item.title,
                "detail": item.explanation,
                "evidence": item.evidence,
                "location": item.permission,
                "recommendation": item.recommendation,
                "kind": "permission",
                "finding_id": str(item.pk),
                "suppressed": fingerprint_for(item, "permission") in suppressed,
            }
            for item in (manifest.permission_findings.all() if manifest else [])
        ]
        static_rows = [
            {
                "severity": item.severity,
                "severity_label": item.get_severity_display(),
                "title": item.title,
                "detail": item.message or item.explanation,
                "evidence": item.evidence,
                "location": f"{item.path}:{item.line}" if item.line else item.path,
                "recommendation": item.recommendation,
                "kind": "static",
                "finding_id": str(item.pk),
                "suppressed": fingerprint_for(item, "static") in suppressed,
            }
            for item in version.static_findings.all()
        ]
        privacy_rows = [
            {
                "severity": item.severity,
                "severity_label": item.get_severity_display(),
                "title": item.title,
                "detail": item.explanation,
                "evidence": item.evidence,
                "location": item.indicator,
                "recommendation": item.recommendation,
                "kind": "privacy",
                "finding_id": str(item.pk),
                "suppressed": fingerprint_for(item, "privacy") in suppressed,
            }
            for item in version.privacy_findings.all()
        ]
        finding_groups = [
            {"key": "permission", "label": "Permission findings", "rows": permission_rows},
            {"key": "static", "label": "Static findings", "rows": static_rows},
            {"key": "privacy", "label": "Privacy findings", "rows": privacy_rows},
        ]

    factors = []
    if assessment is not None and isinstance(assessment.factors, dict):
        factors = list(assessment.factors.items())

    return render(
        request,
        "dashboard/package_detail.html",
        {
            "package": package,
            "version": version,
            "manifest": manifest,
            "assessment": assessment,
            "factors": factors,
            "finding_groups": finding_groups,
            "recommendations": recommendations,
            "history": history,
            "reports": reports,
            "comparison": comparison,
            "latest_scan": history[0] if history else None,
            "can_suppress": (
                getattr(request.user, "is_superuser", False)
                or getattr(request.user, "role", None) in {"owner", "admin"}
            ),
            "permissions": manifest.permissions if manifest else [],
            "host_permissions": manifest.host_permissions if manifest else [],
            "manifest_findings": manifest.findings if manifest else [],
        },
    )


@login_required(login_url="dashboard:login")
def findings_view(request):
    severity = request.GET.get("severity", "").strip()
    finding_type = request.GET.get("type", "").strip()
    unified = []
    suppressed = active_fingerprints(getattr(request.user, "organization", None))

    permission_qs = _scoped_queryset(PermissionFinding, request.user).select_related(
        "analysis__version__package"
    )
    static_qs = _scoped_queryset(StaticScanResult, request.user).select_related(
        "version__package"
    )
    privacy_qs = _scoped_queryset(PrivacyFinding, request.user).select_related(
        "version__package"
    )

    if severity:
        permission_qs = permission_qs.filter(severity=severity)
        static_qs = static_qs.filter(severity=severity)
        privacy_qs = privacy_qs.filter(severity=severity)

    if finding_type in {"", "permission"}:
        for item in permission_qs:
            package = item.analysis.version.package
            unified.append(
                {
                    "type": "Permission",
                    "type_key": "permission",
                    "finding_id": str(item.pk),
                    "severity": item.severity,
                    "severity_label": item.get_severity_display(),
                    "title": item.title,
                    "package_name": package.original_name,
                    "package_id": package.pk,
                    "location": item.permission,
                    "evidence": item.evidence,
                    "recommendation": item.recommendation,
                    "suppressed": fingerprint_for(item, "permission") in suppressed,
                }
            )
    if finding_type in {"", "static"}:
        for item in static_qs:
            package = item.version.package
            unified.append(
                {
                    "type": "Static",
                    "type_key": "static",
                    "finding_id": str(item.pk),
                    "severity": item.severity,
                    "severity_label": item.get_severity_display(),
                    "title": item.title,
                    "package_name": package.original_name,
                    "package_id": package.pk,
                    "location": f"{item.path}:{item.line}" if item.line else item.path,
                    "evidence": item.evidence,
                    "recommendation": item.recommendation,
                    "suppressed": fingerprint_for(item, "static") in suppressed,
                }
            )
    if finding_type in {"", "privacy"}:
        for item in privacy_qs:
            package = item.version.package
            unified.append(
                {
                    "type": "Privacy",
                    "type_key": "privacy",
                    "finding_id": str(item.pk),
                    "severity": item.severity,
                    "severity_label": item.get_severity_display(),
                    "title": item.title,
                    "package_name": package.original_name,
                    "package_id": package.pk,
                    "location": item.indicator,
                    "evidence": item.evidence,
                    "recommendation": item.recommendation,
                    "suppressed": fingerprint_for(item, "privacy") in suppressed,
                }
            )

    rank = {name: index for index, name in enumerate(SEVERITY_ORDER)}
    unified.sort(key=lambda item: (rank.get(item["severity"], 99), item["type"], item["title"]))

    return render(
        request,
        "dashboard/findings.html",
        {
            "findings": unified,
            "can_suppress": (
                getattr(request.user, "is_superuser", False)
                or getattr(request.user, "role", None) in {"owner", "admin"}
            ),
            "severity_filter": severity,
            "type_filter": finding_type,
            "severity_choices": [(value, label) for value, label in (
                ("critical", "Critical"),
                ("high", "High"),
                ("medium", "Medium"),
                ("low", "Low"),
                ("info", "Informational"),
            )],
            "type_choices": FINDING_TYPES,
        },
    )


@login_required(login_url="dashboard:login")
def reports_view(request):
    query = request.GET.get("q", "").strip()
    reports = _scoped_queryset(Report, request.user).select_related(
        "version__package", "generated_by"
    )
    if query:
        reports = reports.filter(
            Q(version__package__original_name__icontains=query)
            | Q(format__icontains=query)
            | Q(generated_by__username__icontains=query)
        )
    return render(
        request,
        "dashboard/reports.html",
        {"reports": reports, "query": query},
    )


@login_required(login_url="dashboard:login")
def report_download_view(request, pk):
    report = _get_scoped_object(
        Report.objects.select_related("version__package"), request.user, pk=pk
    )
    audits.log_audit(
        request,
        "report.downloaded.web",
        target_type="report",
        target_id=str(report.pk),
        metadata={"format": report.format},
    )
    filename = Path(report.file.name).name or "report"
    return FileResponse(report.file.open("rb"), as_attachment=True, filename=filename)


@login_required(login_url="dashboard:login")
def audit_view(request):
    _require_admin(request.user)
    query = request.GET.get("q", "").strip()
    logs = _scoped_queryset(AuditLog, request.user).select_related("user", "organization")
    if query:
        logs = logs.filter(
            Q(action__icontains=query)
            | Q(target_type__icontains=query)
            | Q(user__username__icontains=query)
        )
    return render(request, "dashboard/audit.html", {"logs": logs, "query": query})


@login_required(login_url="dashboard:login")
def profiles_view(request):
    query = request.GET.get("q", "").strip()
    profiles = _scoped_queryset(AnalysisProfile, request.user).select_related(
        "rule_pack", "organization", "created_by"
    )
    if query:
        profiles = profiles.filter(
            Q(name__icontains=query)
            | Q(slug__icontains=query)
            | Q(rule_pack__name__icontains=query)
        )
    return render(
        request,
        "dashboard/profiles.html",
        {"profiles": profiles, "query": query},
    )
