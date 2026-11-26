import hashlib
import shutil
from pathlib import Path

from django.conf import settings
from django.db import transaction
from django.http import FileResponse, Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework import generics, status
from rest_framework.exceptions import ValidationError
from rest_framework.parsers import FormParser, MultiPartParser
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.analysis import audits
from apps.analysis.models import (
    ExtensionPackage,
    PermissionFinding,
    PrivacyFinding,
    Report,
    RiskAssessment,
    ScanHistory,
    StaticScanResult,
)
from apps.analysis.permissions import (
    CanAnalyzePermission,
    OrganizationScopedMixin,
    scope_queryset,
)
from apps.analysis.serializers import (
    AnalysisDetailSerializer,
    DashboardSummarySerializer,
    PackageSerializer,
    PackageUploadSerializer,
    RiskAssessmentSerializer,
    ScanHistorySummarySerializer,
)
from apps.analysis.services.suppressions import filter_suppressed
from apps.analysis.tasks import analyze_package_task

try:
    from apps.analysis.services.engine import analyze_package
except Exception:
    analyze_package = None

try:
    from apps.analysis.services.archive import ArchiveValidationError, extract_archive
except Exception:
    class ArchiveValidationError(Exception):
        pass

    extract_archive = None


def _resolve_analyzer():
    analyzer = analyze_package
    if analyzer is None:
        from apps.analysis.services.engine import analyze_package as analyzer
    return analyzer


def begin_analysis(request, package, synchronous=False):
    with transaction.atomic():
        locked = ExtensionPackage.objects.select_for_update().get(pk=package.pk)
        active = (
            ScanHistory.objects.select_for_update()
            .filter(
                package=locked,
                status__in=(ScanHistory.Status.QUEUED, ScanHistory.Status.ANALYZING),
            )
            .order_by("-started_at")
            .first()
        )
        if active is not None:
            return locked, active, False, ""

        locked.status = (
            ExtensionPackage.Status.ANALYZING
            if synchronous
            else ExtensionPackage.Status.QUEUED
        )
        locked.error = ""
        locked.save(update_fields=["status", "error"])
        history = ScanHistory.objects.create(
            package=locked,
            status=ScanHistory.Status.QUEUED,
            triggered_by=request.user,
            stage="queued",
        )

    queue_error = ""
    if synchronous:
        _resolve_analyzer()(str(locked.pk), history_id=str(history.pk))
    else:
        try:
            analyze_package_task.delay(str(locked.pk), str(history.pk))
        except Exception as exc:
            queue_error = record_queue_failure(request, locked, history, exc)

    locked.refresh_from_db()
    history.refresh_from_db()
    return locked, history, True, queue_error


def record_queue_failure(request, package, history, exc):
    error_text = f"Analysis could not be queued: {exc}"[:2000]
    package.status = ExtensionPackage.Status.FAILED
    package.error = error_text
    package.save(update_fields=["status", "error"])
    if history is not None:
        history.status = ScanHistory.Status.FAILED
        history.error = error_text
        history.finished_at = timezone.now()
        history.stage = "failed"
        history.save()
    if request is not None:
        audits.log_audit(
            request,
            "analysis.queue_failed",
            target_type="extensionpackage",
            target_id=str(package.pk),
            metadata={"error": error_text[:500]},
        )
    return error_text


def build_summary(user):
    packages = scope_queryset(ExtensionPackage.objects.all(), user)
    organization = getattr(user, "organization", None)
    static = filter_suppressed(
        scope_queryset(StaticScanResult.objects.all(), user), organization, "static"
    )
    permissions = filter_suppressed(
        scope_queryset(PermissionFinding.objects.all(), user), organization, "permission"
    )
    privacy = filter_suppressed(
        scope_queryset(PrivacyFinding.objects.all(), user), organization, "privacy"
    )

    distribution = dict.fromkeys(("critical", "high", "medium", "low", "info"), 0)
    for group in (static, permissions, privacy):
        for item in group:
            if item.severity in distribution:
                distribution[item.severity] += 1

    recent = scope_queryset(ScanHistory.objects.select_related("package"), user)[:10]

    return {
        "total_extensions": packages.count(),
        "critical_findings": distribution["critical"],
        "high_risk_permissions": sum(
            1 for item in permissions if item.severity in {"high", "critical"}
        ),
        "privacy_indicators": len(privacy),
        "vulnerable_patterns": len(static),
        "recent_activity": ScanHistorySummarySerializer(recent, many=True).data,
        "risk_distribution": distribution,
    }


def build_dashboard_context(user):
    summary = build_summary(user)
    packages = scope_queryset(ExtensionPackage.objects.all(), user)[:8]
    assessments = scope_queryset(
        RiskAssessment.objects.select_related("version__package"), user
    )[:8]

    context = dict(summary)
    context.update(
        {
            "summary": summary,
            "recent_packages": PackageSerializer(packages, many=True).data,
            "recent_assessments": [
                {
                    "id": str(item.pk),
                    "package_id": str(item.version.package_id),
                    "package_name": item.version.package.original_name,
                    "name": item.version.name,
                    "version": item.version.version,
                    "score": item.score,
                    "level": item.level,
                    "created_at": item.created_at,
                }
                for item in assessments
            ],
        }
    )
    return context


class PackageListView(OrganizationScopedMixin, generics.ListAPIView):
    serializer_class = PackageSerializer
    queryset = ExtensionPackage.objects.all()


class PackageDetailView(OrganizationScopedMixin, generics.RetrieveAPIView):
    serializer_class = PackageSerializer
    queryset = ExtensionPackage.objects.all()


class PackageUploadView(APIView):
    permission_classes = [CanAnalyzePermission]
    parser_classes = [MultiPartParser, FormParser]
    throttle_scope = "upload"

    def post(self, request, *args, **kwargs):
        serializer = PackageUploadSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        uploaded = serializer.validated_data["file"]

        self._validate_upload(uploaded)

        digest = hashlib.sha256()
        uploaded.seek(0)
        for chunk in uploaded.chunks():
            digest.update(chunk)
        uploaded.seek(0)

        sha256 = digest.hexdigest()
        size_bytes = uploaded.size
        self._validate_archive(uploaded)

        package = serializer.save(
            organization=getattr(request.user, "organization", None),
            uploaded_by=request.user,
            original_name=Path(uploaded.name).name,
            sha256=sha256,
            size_bytes=size_bytes,
        )

        audits.log_audit(
            request,
            "package.uploaded",
            target_type="extensionpackage",
            target_id=str(package.pk),
            metadata={
                "original_name": package.original_name,
                "sha256": sha256,
                "size_bytes": size_bytes,
            },
        )
        return Response(
            PackageSerializer(package, context={"request": request}).data,
            status=status.HTTP_201_CREATED,
        )

    def _validate_upload(self, uploaded):
        suffix = Path(uploaded.name or "").suffix.lower()
        if suffix != ".zip":
            raise ValidationError({"file": "Only .zip extension packages are supported."})

        limit_mb = int(getattr(settings, "BS_MAX_UPLOAD_MB", 25))
        if uploaded.size > limit_mb * 1024 * 1024:
            raise ValidationError(
                {"file": f"File exceeds the {limit_mb} MB upload limit."}
            )

    def _validate_archive(self, uploaded):
        if extract_archive is None:
            return

        root = None
        try:
            uploaded.seek(0)
            result = extract_archive(uploaded)
            uploaded.seek(0)
            root = getattr(result, "root", None)
            if root is None and isinstance(result, (tuple, list)) and result:
                root = result[0]
        except ArchiveValidationError as exc:
            raise ValidationError(
                {"file": "The uploaded file is not a supported ZIP archive."}
            ) from exc
        except Exception as exc:
            raise ValidationError(
                {"file": "The uploaded file could not be validated."}
            ) from exc
        finally:
            if root is not None:
                shutil.rmtree(root, ignore_errors=True)


class PackageAnalyzeView(APIView):
    permission_classes = [CanAnalyzePermission]
    throttle_scope = "analysis"

    def post(self, request, pk, *args, **kwargs):
        package = get_object_or_404(
            scope_queryset(ExtensionPackage.objects.all(), request.user), pk=pk
        )
        synchronous = bool(getattr(settings, "BS_ANALYZE_SYNC", False))
        package, history, created, queue_error = begin_analysis(
            request, package, synchronous
        )
        version = (
            package.versions.select_related("risk_assessment").order_by("-created_at").first()
            if synchronous
            else None
        )
        audits.log_audit(
            request,
            "analysis.requested",
            target_type="extensionpackage",
            target_id=str(package.pk),
            metadata={
                "status": package.status,
                "synchronous": synchronous,
                "deduplicated": not created,
            },
        )
        recent = ScanHistorySummarySerializer(
            package.history.select_related("package").all()[:10],
            many=True,
            context={"request": request},
        ).data
        return Response(
            {
                "id": str(package.pk),
                "package_id": str(package.pk),
                "status": package.status,
                "error": queue_error or package.error,
                "history_id": str(history.pk),
                "version_id": str(version.pk) if version is not None else None,
                "risk_level": (
                    str(version.risk_assessment.level)
                    if version is not None and version.risk_assessment is not None
                    else None
                ),
                "deduplicated": not created,
                "history": recent,
                "latest_scan": ScanHistorySummarySerializer(
                    history, context={"request": request}
                ).data,
                "package": PackageSerializer(package, context={"request": request}).data,
            },
            status=status.HTTP_202_ACCEPTED,
        )


class AnalysisDetailView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request, pk, *args, **kwargs):
        package = get_object_or_404(
            scope_queryset(ExtensionPackage.objects.all(), request.user), pk=pk
        )
        version = (
            package.versions.select_related("package")
            .prefetch_related(
                "manifest_analysis",
                "manifest_analysis__permission_findings",
                "static_findings__file",
                "privacy_findings",
                "risk_assessment__recommendations",
                "reports",
            )
            .first()
        )
        if version is None:
            raise Http404("No analysis is available for this package.")
        return Response(
            AnalysisDetailSerializer(version, context={"request": request}).data
        )


class AssessmentDetailView(OrganizationScopedMixin, generics.RetrieveAPIView):
    serializer_class = RiskAssessmentSerializer
    queryset = RiskAssessment.objects.select_related("version__package").all()


class ReportDownloadView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request, pk, *args, **kwargs):
        report = get_object_or_404(
            scope_queryset(
                Report.objects.select_related("version__package"), request.user
            ),
            pk=pk,
        )
        audits.log_audit(
            request,
            "report.downloaded",
            target_type="report",
            target_id=str(report.pk),
            metadata={"format": report.format},
        )
        filename = Path(report.file.name).name or "report"
        return FileResponse(report.file.open("rb"), as_attachment=True, filename=filename)


class DashboardSummaryView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request, *args, **kwargs):
        return Response(
            DashboardSummarySerializer(
                build_summary(request.user), context={"request": request}
            ).data
        )


def api_schema(request):
    parameter = [
        {
            "name": "pk",
            "in": "path",
            "required": True,
            "schema": {"type": "string", "format": "uuid"},
        }
    ]
    schema = {
        "openapi": "3.0.3",
        "info": {
            "title": "BrowserSentinel API",
            "version": "1.0.0",
            "description": "Upload, analyze, and review browser extension security findings.",
        },
        "paths": {
            "/api/packages/": {
                "get": {
                    "summary": "List extension packages in the caller's organization.",
                    "responses": {"200": {"description": "List of packages."}},
                }
            },
            "/api/packages/upload/": {
                "post": {
                    "summary": "Upload a ZIP extension package for analysis.",
                    "responses": {"201": {"description": "Package created."}},
                }
            },
            "/api/packages/{pk}/": {
                "get": {
                    "summary": "Retrieve one extension package.",
                    "parameters": parameter,
                    "responses": {"200": {"description": "Package details."}},
                }
            },
            "/api/packages/{pk}/analyze/": {
                "post": {
                    "summary": "Request analysis of an uploaded package.",
                    "parameters": parameter,
                    "responses": {"202": {"description": "Analysis accepted."}},
                }
            },
            "/api/packages/{pk}/analysis/": {
                "get": {
                    "summary": "Retrieve the latest analysis for a package.",
                    "parameters": parameter,
                    "responses": {"200": {"description": "Nested analysis detail."}},
                }
            },
            "/api/assessments/{pk}/": {
                "get": {
                    "summary": "Retrieve a risk assessment.",
                    "parameters": parameter,
                    "responses": {"200": {"description": "Risk assessment."}},
                }
            },
            "/api/reports/{pk}/download/": {
                "get": {
                    "summary": "Download a generated report.",
                    "parameters": parameter,
                    "responses": {"200": {"description": "Report file."}},
                }
            },
            "/api/dashboard/summary/": {
                "get": {
                    "summary": "Get real-time security counts and recent activity.",
                    "responses": {"200": {"description": "Dashboard summary."}},
                }
            },
            "/api/schema/": {
                "get": {
                    "summary": "Return this OpenAPI-like schema.",
                    "responses": {"200": {"description": "API schema."}},
                }
            },
            "/api/docs/": {
                "get": {
                    "summary": "Open the lightweight API documentation page.",
                    "responses": {"200": {"description": "HTML documentation."}},
                }
            },
        },
        "components": {
            "securitySchemes": {
                "basic": {"type": "http", "scheme": "basic"},
                "session": {"type": "apiKey", "in": "cookie", "name": "sessionid"},
            }
        },
        "security": [{"basic": []}, {"session": []}],
    }
    return JsonResponse(schema)


def api_docs(request):
    html = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BrowserSentinel API Docs</title>
<style>
body{margin:0;background:#050912;color:#e8eaf0;font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif;}
main{max-width:760px;margin:0 auto;padding:64px 24px;}
h1{font-size:2.4rem;margin:0 0 12px;color:#e8c877;}
p{line-height:1.7;color:#a9b2c9;}
a{display:inline-block;margin:18px 12px 0 0;padding:12px 18px;border:1px solid #c9a94f;border-radius:10px;color:#f2d98a;text-decoration:none;}
a:hover{background:#c9a94f;color:#050912;}
</style>
</head>
<body>
<main>
<h1>BrowserSentinel API</h1>
<p>Authenticated JSON API for extension package upload, static analysis, risk assessment, and reporting. Use HTTP Basic authentication or an authenticated Django session.</p>
<a href="/api/schema/">Open API schema</a>
<a href="/api/">Open browsable API</a>
</main>
</body>
</html>"""
    return HttpResponse(html, content_type="text/html; charset=utf-8")
