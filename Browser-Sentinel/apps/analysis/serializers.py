from django.core.exceptions import ObjectDoesNotExist
from django.urls import NoReverseMatch, reverse
from rest_framework import serializers

from apps.analysis.models import (
    AnalysisProfile,
    AuditLog,
    ExtensionPackage,
    ExtensionVersion,
    FindingReview,
    FindingSuppression,
    ManifestAnalysis,
    PermissionFinding,
    PrivacyFinding,
    Report,
    RiskAssessment,
    RulePack,
    ScanHistory,
    SecurityRecommendation,
    StaticScanResult,
)
from apps.analysis.services.suppressions import kind_from_content_type


def _count_rules(rules):
    if isinstance(rules, list):
        return len(rules)
    if not isinstance(rules, dict):
        return 0
    for key in ("javascript_rules", "rules", "findings", "checks"):
        value = rules.get(key)
        if isinstance(value, list):
            return len(value)
    return sum(len(value) for value in rules.values() if isinstance(value, list))


class RulePackSerializer(serializers.ModelSerializer):
    rule_count = serializers.SerializerMethodField()

    class Meta:
        model = RulePack
        fields = [
            "id",
            "name",
            "version",
            "description",
            "is_active",
            "rule_count",
            "created_at",
        ]
        read_only_fields = fields

    def get_rule_count(self, obj):
        return _count_rules(obj.rules)


class AnalysisProfileSerializer(serializers.ModelSerializer):
    rule_pack = RulePackSerializer(read_only=True)
    rule_pack_name = serializers.SerializerMethodField()
    rule_pack_version = serializers.SerializerMethodField()

    class Meta:
        model = AnalysisProfile
        fields = [
            "id",
            "organization",
            "name",
            "slug",
            "description",
            "rule_pack",
            "rule_pack_name",
            "rule_pack_version",
            "enable_javascript",
            "enable_python_ast",
            "enable_semgrep",
            "enable_privacy",
            "max_findings",
            "is_default",
            "created_by",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields

    def get_rule_pack_name(self, obj):
        return obj.rule_pack.name if obj.rule_pack_id else ""

    def get_rule_pack_version(self, obj):
        return obj.rule_pack.version if obj.rule_pack_id else ""


class PackageSerializer(serializers.ModelSerializer):
    profile = AnalysisProfileSerializer(read_only=True)
    latest_scan = serializers.SerializerMethodField()

    class Meta:
        model = ExtensionPackage
        fields = [
            "id",
            "original_name",
            "sha256",
            "size_bytes",
            "status",
            "error",
            "uploaded_at",
            "profile",
            "latest_scan",
        ]
        read_only_fields = fields

    def get_latest_scan(self, obj):
        scan = obj.history.select_related("package").first()
        if scan is None:
            return None
        return ScanHistorySummarySerializer(scan, context=self.context).data


class PackageUploadSerializer(serializers.ModelSerializer):
    class Meta:
        model = ExtensionPackage
        fields = ["file"]


class ManifestAnalysisSerializer(serializers.ModelSerializer):
    version = serializers.CharField(source="version_label", read_only=True)

    class Meta:
        model = ManifestAnalysis
        fields = [
            "id",
            "name",
            "version",
            "version_label",
            "manifest_version",
            "description",
            "permissions",
            "host_permissions",
            "configuration",
            "findings",
            "created_at",
        ]
        read_only_fields = fields


class PermissionFindingSerializer(serializers.ModelSerializer):
    class Meta:
        model = PermissionFinding
        fields = [
            "id",
            "permission",
            "category",
            "severity",
            "title",
            "explanation",
            "evidence",
            "recommendation",
        ]
        read_only_fields = fields


class StaticScanResultSerializer(serializers.ModelSerializer):
    file_path = serializers.SerializerMethodField()

    class Meta:
        model = StaticScanResult
        fields = [
            "id",
            "rule_id",
            "category",
            "severity",
            "title",
            "message",
            "explanation",
            "path",
            "line",
            "column",
            "evidence",
            "recommendation",
            "source",
            "file_path",
        ]
        read_only_fields = fields

    def get_file_path(self, obj):
        return obj.file.path if obj.file_id else ""


class PrivacyFindingSerializer(serializers.ModelSerializer):
    class Meta:
        model = PrivacyFinding
        fields = [
            "id",
            "indicator",
            "category",
            "severity",
            "title",
            "explanation",
            "evidence",
            "recommendation",
        ]
        read_only_fields = fields


class RiskAssessmentSerializer(serializers.ModelSerializer):
    class Meta:
        model = RiskAssessment
        fields = [
            "id",
            "score",
            "level",
            "summary",
            "model_version",
            "factors",
            "created_at",
        ]
        read_only_fields = fields


class SecurityRecommendationSerializer(serializers.ModelSerializer):
    class Meta:
        model = SecurityRecommendation
        fields = ["id", "title", "detail", "priority", "category"]
        read_only_fields = fields


class ReportSerializer(serializers.ModelSerializer):
    download_url = serializers.SerializerMethodField()

    class Meta:
        model = Report
        fields = ["id", "format", "created_at", "download_url"]
        read_only_fields = fields

    def get_download_url(self, obj):
        request = self.context.get("request")
        namespace = ""
        if request is not None:
            match = getattr(request, "resolver_match", None)
            namespace = getattr(match, "namespace", "") if match is not None else ""
        routes = ["api_v1:report-download", "api:report-download"]
        if namespace != "api_v1":
            routes.reverse()
        url = None
        for route in routes:
            try:
                url = reverse(route, kwargs={"pk": obj.pk})
                break
            except NoReverseMatch:
                continue
        if url is None:
            return None
        return request.build_absolute_uri(url) if request is not None else url


class AnalysisDetailSerializer(serializers.ModelSerializer):
    package = PackageSerializer(read_only=True)
    profile = AnalysisProfileSerializer(source="package.profile", read_only=True)
    manifest = serializers.SerializerMethodField()
    permission_findings = serializers.SerializerMethodField()
    static_findings = StaticScanResultSerializer(many=True, read_only=True)
    privacy_findings = PrivacyFindingSerializer(many=True, read_only=True)
    risk_assessment = RiskAssessmentSerializer(read_only=True)
    recommendations = serializers.SerializerMethodField()
    reports = ReportSerializer(many=True, read_only=True)

    class Meta:
        model = ExtensionVersion
        fields = [
            "id",
            "package",
            "profile",
            "name",
            "version",
            "manifest_version",
            "rule_pack_version",
            "description",
            "created_at",
            "manifest",
            "permission_findings",
            "static_findings",
            "privacy_findings",
            "risk_assessment",
            "recommendations",
            "reports",
        ]
        read_only_fields = fields

    def get_manifest(self, obj):
        try:
            manifest = obj.manifest_analysis
        except (ObjectDoesNotExist, AttributeError):
            return None
        return ManifestAnalysisSerializer(manifest, context=self.context).data

    def get_permission_findings(self, obj):
        try:
            manifest = obj.manifest_analysis
        except (ObjectDoesNotExist, AttributeError):
            return []
        return PermissionFindingSerializer(
            manifest.permission_findings.all(), many=True, context=self.context
        ).data

    def get_recommendations(self, obj):
        try:
            assessment = obj.risk_assessment
        except (ObjectDoesNotExist, AttributeError):
            return []
        return SecurityRecommendationSerializer(
            assessment.recommendations.all(), many=True, context=self.context
        ).data


class ScanHistorySummarySerializer(serializers.ModelSerializer):
    package_name = serializers.CharField(source="package.original_name", read_only=True)
    version = serializers.CharField(source="version_id", read_only=True, allow_null=True)

    class Meta:
        model = ScanHistory
        fields = [
            "id",
            "package_name",
            "status",
            "started_at",
            "finished_at",
            "error",
            "task_id",
            "progress",
            "stage",
            "version",
        ]
        read_only_fields = fields


class FindingReviewSerializer(serializers.ModelSerializer):
    reviewer = serializers.SerializerMethodField()
    reviewer_id = serializers.SerializerMethodField()
    object_id = serializers.CharField(read_only=True)
    kind = serializers.SerializerMethodField()

    class Meta:
        model = FindingReview
        fields = [
            "id",
            "reviewer",
            "reviewer_id",
            "status",
            "note",
            "object_id",
            "kind",
            "created_at",
            "updated_at",
        ]
        read_only_fields = fields

    def get_reviewer(self, obj):
        return obj.reviewer.username if obj.reviewer_id else None

    def get_reviewer_id(self, obj):
        return str(obj.reviewer_id) if obj.reviewer_id else None

    def get_kind(self, obj):
        return kind_from_content_type(obj.content_type) if obj.content_type_id else ""


class FindingSuppressionSerializer(serializers.ModelSerializer):
    kind = serializers.SerializerMethodField()
    created_by = serializers.SerializerMethodField()

    class Meta:
        model = FindingSuppression
        fields = [
            "id",
            "organization",
            "kind",
            "object_id",
            "fingerprint",
            "reason",
            "expires_at",
            "created_by",
            "created_at",
        ]
        read_only_fields = [
            "id",
            "organization",
            "kind",
            "object_id",
            "fingerprint",
            "created_by",
            "created_at",
        ]

    def get_kind(self, obj):
        return kind_from_content_type(obj.content_type) if obj.content_type_id else ""

    def get_created_by(self, obj):
        return obj.created_by.username if obj.created_by_id else None


class DashboardSummarySerializer(serializers.Serializer):
    total_extensions = serializers.IntegerField()
    critical_findings = serializers.IntegerField()
    high_risk_permissions = serializers.IntegerField()
    privacy_indicators = serializers.IntegerField()
    vulnerable_patterns = serializers.IntegerField()
    recent_activity = ScanHistorySummarySerializer(many=True)
    risk_distribution = serializers.DictField(child=serializers.IntegerField())


class AnalyticsSerializer(serializers.Serializer):
    severity_distribution = serializers.DictField(child=serializers.IntegerField())
    risk_levels = serializers.DictField(child=serializers.IntegerField())
    activity_14d = serializers.ListField(child=serializers.DictField())
    top_permissions = serializers.ListField(child=serializers.DictField())
    total_extensions = serializers.IntegerField()
    total_findings = serializers.IntegerField()


class AuditLogSerializer(serializers.ModelSerializer):
    user = serializers.SerializerMethodField()
    user_id = serializers.SerializerMethodField()

    class Meta:
        model = AuditLog
        fields = [
            "id",
            "organization",
            "user",
            "user_id",
            "action",
            "target_type",
            "target_id",
            "metadata",
            "ip_address",
            "created_at",
        ]
        read_only_fields = fields

    def get_user(self, obj):
        return obj.user.username if obj.user_id else None

    def get_user_id(self, obj):
        return str(obj.user_id) if obj.user_id else None
