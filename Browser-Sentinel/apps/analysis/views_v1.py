import csv
import hashlib
import io
import uuid
from datetime import timedelta
from pathlib import Path

from django.conf import settings
from django.contrib.auth import authenticate
from django.contrib.contenttypes.models import ContentType
from django.db import connection
from django.db.models import Count, Q
from django.db.models.functions import TruncDate
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from rest_framework import generics, status
from rest_framework.authtoken.models import Token
from rest_framework.decorators import api_view, permission_classes, throttle_scope
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.permissions import AllowAny, BasePermission, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.analysis import audits, views
from apps.analysis.models import (
    SEVERITY_CHOICES,
    AnalysisProfile,
    AuditLog,
    ExtensionPackage,
    FindingReview,
    FindingSuppression,
    PermissionFinding,
    PrivacyFinding,
    RiskAssessment,
    RulePack,
    ScanHistory,
    StaticScanResult,
)
from apps.analysis.permissions import (
    CanAnalyzePermission,
    OrganizationScopedMixin,
    scope_queryset,
)
from apps.analysis.serializers import (
    AnalysisProfileSerializer,
    AuditLogSerializer,
    FindingReviewSerializer,
    FindingSuppressionSerializer,
    PackageSerializer,
    PackageUploadSerializer,
    RulePackSerializer,
    ScanHistorySummarySerializer,
)
from apps.analysis.services.comparison import compare_versions
from apps.analysis.services.findings import mask_evidence
from apps.analysis.services.suppressions import (
    active_fingerprints,
    filter_suppressed,
    fingerprint_for,
    rescore_fingerprint,
)


@api_view(["POST"])
@permission_classes([AllowAny])
@throttle_scope("auth")
def token_auth(request):
    username = request.data.get("username")
    password = request.data.get("password")
    user = (
        authenticate(request=request, username=username, password=password)
        if username and password
        else None
    )
    if user is None or not user.is_active:
        return Response(
            {"detail": "Invalid username or password."},
            status=status.HTTP_400_BAD_REQUEST,
        )
    token, _ = Token.objects.get_or_create(user=user)
    organization = getattr(user, "organization", None)
    return Response(
        {
            "token": token.key,
            "user": {
                "id": str(user.pk),
                "username": user.username,
                "role": user.role,
                "organization": str(organization.pk) if organization else None,
                "organization_name": organization.name if organization else None,
            },
        }
    )


def broker_health():
    broker_url = str(getattr(settings, "CELERY_BROKER_URL", "") or "")
    if not broker_url.startswith("redis"):
        return "unavailable"
    try:
        import redis

        client = redis.Redis.from_url(
            broker_url,
            socket_connect_timeout=0.3,
            socket_timeout=0.3,
        )
        client.ping()
    except Exception:
        return "error"
    return "ok"


class HealthView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def get(self, request, *args, **kwargs):
        try:
            connection.ensure_connection()
            database = "ok"
        except Exception:
            database = "error"
        broker = broker_health()
        require_broker = bool(getattr(settings, "BS_HEALTH_REQUIRE_BROKER", False))
        degraded = database != "ok" or (require_broker and broker != "ok")
        return Response(
            {
                "status": "degraded" if degraded else "ok",
                "components": {"database": database, "broker": broker},
                "version": "4.0.0",
            },
            status=status.HTTP_503_SERVICE_UNAVAILABLE if degraded else status.HTTP_200_OK,
        )


class PackageListV1View(OrganizationScopedMixin, generics.ListAPIView):
    serializer_class = PackageSerializer
    queryset = ExtensionPackage.objects.all()

    def get_queryset(self):
        queryset = super().get_queryset()
        params = self.request.query_params

        search = (params.get("search") or "").strip()
        if search:
            queryset = queryset.filter(
                Q(original_name__icontains=search) | Q(versions__name__icontains=search)
            ).distinct()

        package_status = (params.get("status") or "").strip()
        if package_status:
            queryset = queryset.filter(status=package_status)

        profile = (params.get("profile") or "").strip()
        if profile:
            try:
                profile_id = uuid.UUID(profile)
            except (TypeError, ValueError, AttributeError):
                return queryset.none()
            queryset = queryset.filter(profile_id=profile_id)

        ordering = (params.get("ordering") or "").strip()
        allowed = {
            "uploaded_at",
            "-uploaded_at",
            "original_name",
            "size_bytes",
            "-size_bytes",
        }
        if ordering in allowed:
            queryset = queryset.order_by(ordering)
        return queryset


class PackageDetailV1View(views.PackageDetailView):
    pass


class PackageUploadV1View(views.PackageUploadView):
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
        uploaded.seek(0)

        profile = self._resolve_profile(request)
        package = serializer.save(
            organization=getattr(request.user, "organization", None),
            uploaded_by=request.user,
            profile=profile,
            original_name=Path(uploaded.name).name,
            sha256=sha256,
            size_bytes=size_bytes,
        )

        metadata = {
            "original_name": package.original_name,
            "sha256": sha256,
            "size_bytes": size_bytes,
        }
        if profile is not None:
            metadata["profile"] = str(profile.pk)
        audits.log_audit(
            request,
            "package.uploaded",
            target_type="extensionpackage",
            target_id=str(package.pk),
            metadata=metadata,
        )
        return Response(
            PackageSerializer(package, context={"request": request}).data,
            status=status.HTTP_201_CREATED,
        )

    def _resolve_profile(self, request):
        raw_profile = request.data.get("profile")
        if raw_profile in (None, "", "null"):
            return None
        try:
            profile_id = uuid.UUID(str(raw_profile))
        except (TypeError, ValueError, AttributeError) as exc:
            raise ValidationError({"profile": "Invalid profile id."}) from exc

        queryset = AnalysisProfile.objects.filter(pk=profile_id)
        if not getattr(request.user, "is_superuser", False):
            organization = getattr(request.user, "organization", None)
            if organization is None:
                queryset = queryset.filter(organization__isnull=True)
            else:
                queryset = queryset.filter(
                    Q(organization=organization) | Q(organization__isnull=True)
                )
        profile = queryset.first()
        if profile is None:
            raise ValidationError({"profile": "Profile is not available."})
        return profile


class PackageAnalyzeV1View(APIView):
    permission_classes = [CanAnalyzePermission]
    throttle_scope = "analysis"

    def post(self, request, pk, *args, **kwargs):
        package = get_object_or_404(
            scope_queryset(ExtensionPackage.objects.all(), request.user), pk=pk
        )
        synchronous = bool(getattr(settings, "BS_ANALYZE_SYNC", False))
        package, history, created, queue_error = views.begin_analysis(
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
                "history_id": str(history.pk),
                "deduplicated": not created,
            },
        )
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
                "history": ScanHistorySummarySerializer(
                    history, context={"request": request}
                ).data,
                "package": PackageSerializer(
                    package, context={"request": request}
                ).data,
            },
            status=status.HTTP_202_ACCEPTED,
        )


class PackageStatusV1View(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request, pk, *args, **kwargs):
        package = get_object_or_404(
            scope_queryset(ExtensionPackage.objects.all(), request.user), pk=pk
        )
        latest = package.history.select_related("version", "triggered_by").first()
        return Response(
            {
                "id": str(package.pk),
                "status": package.status,
                "error": package.error,
                "latest_scan": (
                    ScanHistorySummarySerializer(latest, context={"request": request}).data
                    if latest is not None
                    else None
                ),
                "package": PackageSerializer(package, context={"request": request}).data,
            }
        )


class PackageComparisonV1View(APIView):
    permission_classes = [IsAuthenticated]

    def _resolve_version(self, queryset, raw, default):
        if not raw:
            return default
        try:
            version_id = uuid.UUID(str(raw))
        except (TypeError, ValueError, AttributeError) as exc:
            raise ValidationError({"previous": "Invalid version id."}) from exc
        version = queryset.filter(pk=version_id).first()
        if version is None:
            raise Http404("Version not found.")
        return version

    def get(self, request, pk, *args, **kwargs):
        package = get_object_or_404(
            scope_queryset(ExtensionPackage.objects.all(), request.user), pk=pk
        )
        queryset = package.versions.select_related("risk_assessment").order_by("-created_at")
        current = self._resolve_version(queryset, request.query_params.get("current"), queryset.first())
        if current is None:
            raise Http404("No analysis is available for this package.")
        remaining = queryset.exclude(pk=current.pk)
        previous = self._resolve_version(
            remaining, request.query_params.get("previous"), remaining.first()
        )
        include_suppressed = _truthy(request.query_params.get("include_suppressed"))
        result = compare_versions(
            previous,
            current,
            getattr(request.user, "organization", None),
            include_suppressed,
        )
        result["package_id"] = str(package.pk)
        result["available_versions"] = [str(item.pk) for item in queryset]
        return Response(result)


class AnalysisDetailV1View(views.AnalysisDetailView):
    pass


class AssessmentDetailV1View(views.AssessmentDetailView):
    pass


class ReportDownloadV1View(views.ReportDownloadView):
    throttle_scope = "reports"


class DashboardSummaryV1View(views.DashboardSummaryView):
    pass


def _csv_cell(value):
    text = "" if value is None else str(value)
    if text[:1] in {"=", "+", "-", "@"}:
        return "'" + text
    return text


class FindingsCsvView(APIView):
    permission_classes = [IsAuthenticated]
    throttle_scope = "reports"

    def get(self, request, pk, *args, **kwargs):
        package = get_object_or_404(
            scope_queryset(ExtensionPackage.objects.all(), request.user), pk=pk
        )
        version = (
            package.versions.select_related("manifest_analysis")
            .order_by("-created_at")
            .first()
        )

        permissions = []
        static_findings = []
        privacy_findings = []
        if version is not None:
            if hasattr(version, "manifest_analysis"):
                permissions = list(
                    version.manifest_analysis.permission_findings.all()
                )
            static_findings = list(version.static_findings.all())
            privacy_findings = list(version.privacy_findings.all())

        organization = getattr(request.user, "organization", None)
        include_suppressed = str(
            request.query_params.get("include_suppressed", "")
        ).lower() in {"1", "true", "yes", "on"}
        active = active_fingerprints(organization)

        def is_suppressed_row(kind, finding):
            return fingerprint_for(finding, kind) in active

        permissions = [
            item
            for item in permissions
            if include_suppressed or not is_suppressed_row("permission", item)
        ]
        static_findings = [
            item
            for item in static_findings
            if include_suppressed or not is_suppressed_row("static", item)
        ]
        privacy_findings = [
            item
            for item in privacy_findings
            if include_suppressed or not is_suppressed_row("privacy", item)
        ]
        targets = permissions + static_findings + privacy_findings
        review_map = {}
        content_types = {
            "permission": ContentType.objects.get_for_model(PermissionFinding),
            "static": ContentType.objects.get_for_model(StaticScanResult),
            "privacy": ContentType.objects.get_for_model(PrivacyFinding),
        }
        if targets:
            reviews = (
                FindingReview.objects.filter(
                    object_id__in=[str(target.pk) for target in targets]
                )
                .select_related("content_type")
                .order_by("-updated_at")
            )
            for review in reviews:
                key = (review.content_type_id, str(review.object_id))
                review_map.setdefault(key, review.status)

        def status_for(kind, finding):
            return review_map.get(
                (content_types[kind].pk, str(finding.pk)), FindingReview.Status.OPEN
            )

        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(
            [
                "type",
                "severity",
                "rule_or_indicator",
                "title",
                "path",
                "line",
                "evidence",
                "recommendation",
                "review_status",
                "suppressed",
            ]
        )
        for finding in permissions:
            writer.writerow(
                [
                    _csv_cell("permission"),
                    _csv_cell(finding.severity),
                    _csv_cell(finding.permission),
                    _csv_cell(finding.title),
                    _csv_cell(""),
                    _csv_cell(""),
                    _csv_cell(mask_evidence(finding.evidence)),
                    _csv_cell(finding.recommendation),
                    _csv_cell(status_for("permission", finding)),
                    _csv_cell("true" if is_suppressed_row("permission", finding) else "false"),
                ]
            )
        for finding in static_findings:
            writer.writerow(
                [
                    _csv_cell("static"),
                    _csv_cell(finding.severity),
                    _csv_cell(finding.rule_id),
                    _csv_cell(finding.title),
                    _csv_cell(finding.path),
                    _csv_cell(finding.line if finding.line is not None else ""),
                    _csv_cell(mask_evidence(finding.evidence)),
                    _csv_cell(finding.recommendation),
                    _csv_cell(status_for("static", finding)),
                    _csv_cell("true" if is_suppressed_row("static", finding) else "false"),
                ]
            )
        for finding in privacy_findings:
            writer.writerow(
                [
                    _csv_cell("privacy"),
                    _csv_cell(finding.severity),
                    _csv_cell(finding.indicator),
                    _csv_cell(finding.title),
                    _csv_cell(""),
                    _csv_cell(""),
                    _csv_cell(mask_evidence(finding.evidence)),
                    _csv_cell(finding.recommendation),
                    _csv_cell(status_for("privacy", finding)),
                    _csv_cell("true" if is_suppressed_row("privacy", finding) else "false"),
                ]
            )

        audits.log_audit(
            request,
            "findings.exported",
            target_type="extensionpackage",
            target_id=str(package.pk),
            metadata={"findings": len(targets)},
        )
        response = HttpResponse(buffer.getvalue(), content_type="text/csv; charset=utf-8")
        response["Content-Disposition"] = f'attachment; filename="findings-{package.pk}.csv"'
        return response


class AnalyticsView(APIView):
    def get(self, request, *args, **kwargs):
        user = request.user
        packages = scope_queryset(ExtensionPackage.objects.all(), user)
        organization = getattr(user, "organization", None)
        permissions = filter_suppressed(
            scope_queryset(PermissionFinding.objects.all(), user), organization, "permission"
        )
        static_findings = filter_suppressed(
            scope_queryset(StaticScanResult.objects.all(), user), organization, "static"
        )
        privacy_findings = filter_suppressed(
            scope_queryset(PrivacyFinding.objects.all(), user), organization, "privacy"
        )
        assessments = scope_queryset(RiskAssessment.objects.all(), user)
        history = scope_queryset(ScanHistory.objects.all(), user)

        severity_distribution = {
            choice[0]: 0 for choice in SEVERITY_CHOICES
        }
        for group in (permissions, static_findings, privacy_findings):
            for row in group:
                severity_distribution[row.severity] = (
                    severity_distribution.get(row.severity, 0) + 1
                )

        risk_levels = {
            row["level"]: row["total"]
            for row in assessments.values("level").annotate(total=Count("id"))
        }

        today = timezone.localdate()
        first_day = today - timedelta(days=13)
        daily_counts = {
            first_day + timedelta(days=offset): 0 for offset in range(14)
        }
        activity = (
            history.filter(started_at__date__gte=first_day)
            .annotate(day=TruncDate("started_at"))
            .values("day")
            .annotate(total=Count("id"))
        )
        for row in activity:
            if row["day"] in daily_counts:
                daily_counts[row["day"]] = row["total"]
        activity_14d = [
            {"date": day.isoformat(), "count": daily_counts[day]}
            for day in sorted(daily_counts)
        ]

        permission_counts = {}
        for row in permissions:
            permission_counts[row.permission] = permission_counts.get(row.permission, 0) + 1
        top_permissions = [
            {"permission": name, "name": name, "count": count}
            for name, count in sorted(
                permission_counts.items(), key=lambda item: (-item[1], item[0])
            )[:10]
        ]

        return Response(
            {
                "severity_distribution": severity_distribution,
                "risk_levels": risk_levels,
                "activity_14d": activity_14d,
                "top_permissions": top_permissions,
                "total_extensions": packages.count(),
                "total_findings": sum(severity_distribution.values()),
            }
        )


class ProfileQuerysetMixin:
    def get_queryset(self):
        queryset = AnalysisProfile.objects.select_related("rule_pack").all()
        user = getattr(self, "request", None).user if getattr(self, "request", None) else None
        if user is None or not getattr(user, "is_authenticated", False):
            return queryset.none()
        if getattr(user, "is_superuser", False):
            return queryset
        organization = getattr(user, "organization", None)
        if organization is None:
            return queryset.filter(organization__isnull=True)
        return queryset.filter(Q(organization=organization) | Q(organization__isnull=True))


class ProfileListView(ProfileQuerysetMixin, generics.ListAPIView):
    serializer_class = AnalysisProfileSerializer
    pagination_class = None


class ProfileDetailView(ProfileQuerysetMixin, generics.RetrieveAPIView):
    serializer_class = AnalysisProfileSerializer
    pagination_class = None


class RulePackListView(generics.ListAPIView):
    serializer_class = RulePackSerializer
    queryset = RulePack.objects.filter(is_active=True)
    pagination_class = None


class RulePackDetailView(generics.RetrieveAPIView):
    serializer_class = RulePackSerializer
    queryset = RulePack.objects.filter(is_active=True)
    pagination_class = None


FINDING_MODELS = {
    "permission": PermissionFinding,
    "static": StaticScanResult,
    "privacy": PrivacyFinding,
}


class FindingReviewView(APIView):
    def _get_finding(self, request, kind, pk):
        model = FINDING_MODELS.get(kind)
        if model is None:
            raise Http404("Unknown finding kind.")
        return get_object_or_404(scope_queryset(model.objects.all(), request.user), pk=pk)

    def _review_data(self, review, target, kind):
        if review is None:
            return {
                "id": None,
                "reviewer": None,
                "reviewer_id": None,
                "status": FindingReview.Status.OPEN,
                "note": "",
                "object_id": str(target.pk),
                "kind": kind,
                "created_at": None,
                "updated_at": None,
                "review_status": FindingReview.Status.OPEN,
            }
        data = dict(
            FindingReviewSerializer(review, context={"request": getattr(self, "request", None)}).data
        )
        data["review_status"] = data.get("status")
        return data

    def get(self, request, kind, pk, *args, **kwargs):
        target = self._get_finding(request, kind, pk)
        review = (
            FindingReview.objects.filter(
                content_type=ContentType.objects.get_for_model(target.__class__),
                object_id=target.pk,
            )
            .select_related("reviewer", "content_type")
            .order_by("-updated_at")
            .first()
        )
        return Response(self._review_data(review, target, kind))

    def _write(self, request, kind, pk):
        if not (
            getattr(request.user, "is_superuser", False)
            or getattr(request.user, "can_analyze", False)
        ):
            raise PermissionDenied("You do not have permission to review findings.")

        target = self._get_finding(request, kind, pk)
        status_value = request.data.get("status", FindingReview.Status.OPEN)
        if status_value not in FindingReview.Status.values:
            raise ValidationError({"status": "Invalid review status."})
        content_type = ContentType.objects.get_for_model(target.__class__)
        existing = FindingReview.objects.filter(
            content_type=content_type,
            object_id=target.pk,
            reviewer=request.user,
        ).first()
        if "status" not in request.data:
            status_value = existing.status if existing is not None else status_value
        note = request.data.get("note", existing.note if existing is not None else "")
        review, created = FindingReview.objects.update_or_create(
            content_type=content_type,
            object_id=target.pk,
            reviewer=request.user,
            defaults={"status": status_value, "note": note},
        )
        audits.log_audit(
            request,
            "finding.reviewed",
            target_type=f"{kind}finding",
            target_id=str(target.pk),
            metadata={"status": status_value},
        )
        return Response(
            self._review_data(review, target, kind),
            status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
        )

    def post(self, request, kind, pk, *args, **kwargs):
        return self._write(request, kind, pk)

    def put(self, request, kind, pk, *args, **kwargs):
        return self._write(request, kind, pk)

    def patch(self, request, kind, pk, *args, **kwargs):
        return self._write(request, kind, pk)


class OwnerAdminPermission(BasePermission):
    def has_permission(self, request, view):
        user = getattr(request, "user", None)
        if user is None or not getattr(user, "is_authenticated", False):
            return False
        if getattr(user, "is_superuser", False):
            return True
        return getattr(user, "role", None) in {"owner", "admin"}


def _parse_expires_at(value):
    if value in (None, ""):
        return None
    parsed = parse_datetime(str(value))
    if parsed is None:
        raise ValidationError({"expires_at": "Use an ISO 8601 date or datetime."})
    if timezone.is_naive(parsed):
        parsed = timezone.make_aware(parsed)
    return parsed


def _truthy(value):
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


class SuppressionQuerysetMixin:
    def get_queryset(self):
        queryset = FindingSuppression.objects.select_related(
            "organization", "content_type", "created_by"
        ).all()
        user = self.request.user
        if not getattr(user, "is_superuser", False):
            organization = getattr(user, "organization", None)
            if organization is None:
                queryset = queryset.filter(organization__isnull=True)
            else:
                queryset = queryset.filter(
                    Q(organization=organization) | Q(organization__isnull=True)
                )
        kind = (self.request.query_params.get("kind") or "").strip()
        if kind:
            model = FINDING_MODELS.get(kind)
            model_name = model._meta.model_name if model is not None else kind
            queryset = queryset.filter(content_type__model=model_name)
        fingerprint = (self.request.query_params.get("fingerprint") or "").strip()
        if fingerprint:
            queryset = queryset.filter(fingerprint__icontains=fingerprint)
        return queryset


class SuppressionListV1View(SuppressionQuerysetMixin, generics.ListAPIView):
    serializer_class = FindingSuppressionSerializer
    permission_classes = [IsAuthenticated, OwnerAdminPermission]
    pagination_class = None

    def post(self, request, *args, **kwargs):
        kind = (request.data.get("kind") or "").strip()
        model = FINDING_MODELS.get(kind)
        if model is None:
            raise ValidationError(
                {"kind": "Use permission, static, or privacy as the finding kind."}
            )
        try:
            object_id = uuid.UUID(str(request.data.get("object_id") or ""))
        except (TypeError, ValueError, AttributeError) as exc:
            raise ValidationError({"object_id": "Invalid finding id."}) from exc
        target = get_object_or_404(
            scope_queryset(model.objects.all(), request.user), pk=object_id
        )
        organization = getattr(request.user, "organization", None)
        if getattr(request.user, "is_superuser", False) and _truthy(
            request.data.get("global")
        ):
            organization = None
        fingerprint = fingerprint_for(target, kind)
        expires_at = _parse_expires_at(request.data.get("expires_at"))
        suppression, created = FindingSuppression.objects.update_or_create(
            organization=organization,
            fingerprint=fingerprint,
            defaults={
                "content_type": ContentType.objects.get_for_model(model),
                "object_id": target.pk,
                "reason": str(request.data.get("reason") or "")[:4000],
                "expires_at": expires_at,
                "created_by": request.user,
            },
        )
        rescore_fingerprint(fingerprint, organization)
        audits.log_audit(
            request,
            "finding.suppressed",
            target_type=f"{kind}finding",
            target_id=str(target.pk),
            metadata={"fingerprint": fingerprint, "created": created},
        )
        return Response(
            FindingSuppressionSerializer(suppression, context={"request": request}).data,
            status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
        )


class SuppressionDetailV1View(SuppressionQuerysetMixin, generics.RetrieveAPIView):
    serializer_class = FindingSuppressionSerializer
    permission_classes = [IsAuthenticated, OwnerAdminPermission]
    pagination_class = None

    def get_queryset(self):
        queryset = super().get_queryset()
        if not getattr(self.request.user, "is_superuser", False):
            queryset = queryset.exclude(organization__isnull=True)
        return queryset

    def _rescore(self, suppression):
        return rescore_fingerprint(
            suppression.fingerprint, suppression.organization
        )

    def patch(self, request, pk, *args, **kwargs):
        suppression = get_object_or_404(self.get_queryset(), pk=pk)
        if "reason" in request.data:
            suppression.reason = str(request.data.get("reason") or "")[:4000]
        if "expires_at" in request.data:
            suppression.expires_at = _parse_expires_at(request.data.get("expires_at"))
        suppression.save()
        self._rescore(suppression)
        audits.log_audit(
            request,
            "finding.suppression_updated",
            target_type="findingsuppression",
            target_id=str(suppression.pk),
            metadata={"fingerprint": suppression.fingerprint},
        )
        return Response(
            FindingSuppressionSerializer(suppression, context={"request": request}).data
        )

    def put(self, request, pk, *args, **kwargs):
        return self.patch(request, pk, *args, **kwargs)

    def delete(self, request, pk, *args, **kwargs):
        suppression = get_object_or_404(self.get_queryset(), pk=pk)
        organization = suppression.organization
        fingerprint = suppression.fingerprint
        suppression.delete()
        rescore_fingerprint(fingerprint, organization)
        audits.log_audit(
            request,
            "finding.unsuppressed",
            target_type="findingsuppression",
            target_id=str(pk),
            metadata={"fingerprint": fingerprint},
        )
        return Response(status=status.HTTP_204_NO_CONTENT)


class AuditLogListView(generics.ListAPIView):
    serializer_class = AuditLogSerializer
    permission_classes = [IsAuthenticated, OwnerAdminPermission]

    def get_queryset(self):
        user = self.request.user
        queryset = AuditLog.objects.select_related("organization", "user").all()
        if not getattr(user, "is_superuser", False):
            organization = getattr(user, "organization", None)
            if organization is None:
                return queryset.none()
            queryset = queryset.filter(organization=organization)

        action = (self.request.query_params.get("action") or "").strip()
        if action:
            queryset = queryset.filter(action__icontains=action)
        search = (self.request.query_params.get("search") or "").strip()
        if search:
            queryset = queryset.filter(
                Q(action__icontains=search)
                | Q(target_type__icontains=search)
                | Q(target_id__icontains=search)
            )
        return queryset


V1_PATHS = {
    "/api/v1/auth/token/": {
        "post": {
            "summary": "Exchange username and password for an auth token.",
            "security": [],
            "responses": {"200": {"description": "Token issued."}, "400": {"description": "Invalid credentials."}},
        }
    },
    "/api/v1/health/": {
        "get": {
            "summary": "Report API and database health.",
            "security": [],
            "responses": {"200": {"description": "Healthy."}, "503": {"description": "Degraded."}},
        }
    },
    "/api/v1/packages/": {
        "get": {
            "summary": "List packages with search, status, profile, and ordering filters.",
            "responses": {"200": {"description": "Paginated package list."}},
        }
    },
    "/api/v1/packages/upload/": {
        "post": {
            "summary": "Upload a ZIP extension package.",
            "responses": {"201": {"description": "Package created."}, "400": {"description": "Invalid upload."}},
        }
    },
    "/api/v1/packages/{pk}/": {
        "get": {
            "summary": "Retrieve one package.",
            "parameters": [
                {"name": "pk", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}}
            ],
            "responses": {"200": {"description": "Package detail."}},
        }
    },
    "/api/v1/packages/{pk}/analyze/": {
        "post": {
            "summary": "Run or queue analysis for a package.",
            "parameters": [
                {"name": "pk", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}}
            ],
            "responses": {"202": {"description": "Analysis accepted."}},
        }
    },
    "/api/v1/packages/{pk}/status/": {
        "get": {
            "summary": "Poll package status and the latest scan lifecycle record.",
            "parameters": [
                {"name": "pk", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}}
            ],
            "responses": {"200": {"description": "Current scan status."}},
        }
    },
    "/api/v1/packages/{pk}/compare/": {
        "get": {
            "summary": "Compare the latest two analyses or selected versions of a package.",
            "parameters": [
                {"name": "pk", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}}
            ],
            "responses": {"200": {"description": "Finding and risk deltas."}},
        }
    },
    "/api/v1/packages/{pk}/analysis/": {
        "get": {
            "summary": "Retrieve the latest nested analysis for a package.",
            "parameters": [
                {"name": "pk", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}}
            ],
            "responses": {"200": {"description": "Analysis detail."}},
        }
    },
    "/api/v1/packages/{pk}/findings.csv/": {
        "get": {
            "summary": "Download all findings as CSV.",
            "parameters": [
                {"name": "pk", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}}
            ],
            "responses": {"200": {"description": "CSV file."}},
        }
    },
    "/api/v1/assessments/{pk}/": {
        "get": {
            "summary": "Retrieve a risk assessment.",
            "parameters": [
                {"name": "pk", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}}
            ],
            "responses": {"200": {"description": "Risk assessment."}},
        }
    },
    "/api/v1/reports/{pk}/download/": {
        "get": {
            "summary": "Download a generated report.",
            "parameters": [
                {"name": "pk", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}}
            ],
            "responses": {"200": {"description": "Report file."}},
        }
    },
    "/api/v1/dashboard/summary/": {
        "get": {
            "summary": "Get dashboard counts and recent activity.",
            "responses": {"200": {"description": "Dashboard summary."}},
        }
    },
    "/api/v1/analytics/": {
        "get": {
            "summary": "Get database-derived severity, risk, and activity analytics.",
            "responses": {"200": {"description": "Analytics summary."}},
        }
    },
    "/api/v1/profiles/": {
        "get": {
            "summary": "List profiles available to the caller.",
            "responses": {"200": {"description": "Profile list."}},
        }
    },
    "/api/v1/profiles/{pk}/": {
        "get": {
            "summary": "Retrieve one profile.",
            "parameters": [
                {"name": "pk", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}}
            ],
            "responses": {"200": {"description": "Profile detail."}},
        }
    },
    "/api/v1/rule-packs/": {
        "get": {
            "summary": "List active rule packs.",
            "responses": {"200": {"description": "Rule pack list."}},
        }
    },
    "/api/v1/rule-packs/{pk}/": {
        "get": {
            "summary": "Retrieve one active rule pack.",
            "parameters": [
                {"name": "pk", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}}
            ],
            "responses": {"200": {"description": "Rule pack detail."}},
        }
    },
    "/api/v1/findings/{kind}/{pk}/review/": {
        "get": {
            "summary": "Retrieve the current finding review.",
            "parameters": [
                {"name": "kind", "in": "path", "required": True, "schema": {"type": "string", "enum": ["permission", "static", "privacy"]}},
                {"name": "pk", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}},
            ],
            "responses": {"200": {"description": "Review state."}},
        },
        "post": {
            "summary": "Create a finding review.",
            "parameters": [
                {"name": "kind", "in": "path", "required": True, "schema": {"type": "string", "enum": ["permission", "static", "privacy"]}},
                {"name": "pk", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}},
            ],
            "responses": {"201": {"description": "Review created."}, "400": {"description": "Invalid status."}},
        },
        "put": {
            "summary": "Create or replace a finding review.",
            "parameters": [
                {"name": "kind", "in": "path", "required": True, "schema": {"type": "string", "enum": ["permission", "static", "privacy"]}},
                {"name": "pk", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}},
            ],
            "responses": {"200": {"description": "Review updated."}},
        },
        "patch": {
            "summary": "Partially update a finding review.",
            "parameters": [
                {"name": "kind", "in": "path", "required": True, "schema": {"type": "string", "enum": ["permission", "static", "privacy"]}},
                {"name": "pk", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}},
            ],
            "responses": {"200": {"description": "Review updated."}},
        },
    },
    "/api/v1/suppressions/": {
        "get": {
            "summary": "List active and expired finding suppressions for the caller's organization.",
            "responses": {"200": {"description": "Suppression list."}},
        },
        "post": {
            "summary": "Suppress a finding by kind and id, rescoring its analysis.",
            "responses": {"201": {"description": "Suppression created."}, "400": {"description": "Invalid input."}},
        },
    },
    "/api/v1/suppressions/{pk}/": {
        "get": {
            "summary": "Retrieve one finding suppression.",
            "parameters": [
                {"name": "pk", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}}
            ],
            "responses": {"200": {"description": "Suppression detail."}},
        },
        "patch": {
            "summary": "Update a suppression reason or expiry and rescore the analysis.",
            "parameters": [
                {"name": "pk", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}}
            ],
            "responses": {"200": {"description": "Suppression updated."}},
        },
        "delete": {
            "summary": "Remove a suppression and rescore the analysis.",
            "parameters": [
                {"name": "pk", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}}
            ],
            "responses": {"204": {"description": "Suppression removed."}},
        },
    },
    "/api/v1/audit-logs/": {
        "get": {
            "summary": "List organization audit logs for owners and admins.",
            "responses": {"200": {"description": "Paginated audit log list."}},
        }
    },
    "/api/v1/schema/": {
        "get": {
            "summary": "Return this OpenAPI-like schema.",
            "security": [],
            "responses": {"200": {"description": "Schema document."}},
        }
    },
    "/api/v1/docs/": {
        "get": {
            "summary": "Open the lightweight API documentation page.",
            "security": [],
            "responses": {"200": {"description": "HTML documentation."}},
        }
    },
}


def api_schema_v1(request):
    schema = {
        "openapi": "3.0.3",
        "info": {
            "title": "BrowserSentinel API v1",
            "version": "4.0.0",
            "description": "Upload, analyze, review, and report on browser extensions.",
        },
        "paths": V1_PATHS,
        "components": {
            "securitySchemes": {
                "token": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "Authorization",
                    "description": "Token <key>",
                },
                "basic": {"type": "http", "scheme": "basic"},
                "session": {"type": "apiKey", "in": "cookie", "name": "sessionid"},
            }
        },
        "security": [{"token": []}, {"basic": []}, {"session": []}],
    }
    return JsonResponse(schema)


def api_docs_v1(request):
    html = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BrowserSentinel API v1</title>
<style>
body{margin:0;background:#070b14;color:#e9ecf5;font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif;}
main{max-width:820px;margin:0 auto;padding:56px 24px;}
h1{margin:0 0 12px;color:#e7c470;font-size:2.2rem;}
p{line-height:1.7;color:#aab4cb;}
ul{padding-left:20px;line-height:1.9;color:#cdd4e5;}
code{background:#121a2b;padding:2px 6px;border-radius:4px;color:#f2d98a;}
a{display:inline-block;margin:20px 12px 0 0;padding:12px 18px;border:1px solid #c9a94f;border-radius:10px;color:#f2d98a;text-decoration:none;}
a:hover{background:#c9a94f;color:#070b14;}
</style>
</head>
<body>
<main>
<h1>BrowserSentinel API v1</h1>
<p>Authenticated JSON API for extension upload, static analysis, findings review, analytics, and reporting. Authenticate with a token from <code>POST /api/v1/auth/token/</code>, HTTP Basic, or a Django session.</p>
<ul>
<li><a href="/api/v1/schema/">OpenAPI-style schema</a></li>
<li><a href="/api/v1/packages/">Packages endpoint</a></li>
<li><a href="/api/v1/health/">Health check</a></li>
</ul>
</main>
</body>
</html>"""
    return HttpResponse(html, content_type="text/html; charset=utf-8")
