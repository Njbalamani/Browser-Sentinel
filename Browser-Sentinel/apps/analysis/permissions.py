from django.db.models import Q
from rest_framework.permissions import SAFE_METHODS, BasePermission

from apps.analysis.models import (
    ExtensionPackage,
    ExtensionVersion,
    ManifestAnalysis,
    PermissionFinding,
    PrivacyFinding,
    Report,
    RiskAssessment,
    ScanHistory,
    StaticScanResult,
)

SCOPE_PATHS = {
    ExtensionPackage: "organization",
    ExtensionVersion: "package__organization",
    ManifestAnalysis: "version__package__organization",
    PermissionFinding: "analysis__version__package__organization",
    StaticScanResult: "version__package__organization",
    PrivacyFinding: "version__package__organization",
    RiskAssessment: "version__package__organization",
    Report: "version__package__organization",
    ScanHistory: "package__organization",
}


def scope_queryset(queryset, user):
    if user is None or not getattr(user, "is_authenticated", False):
        return queryset.none()
    if getattr(user, "is_superuser", False):
        return queryset
    organization = getattr(user, "organization", None)
    if organization is None:
        return queryset.none()
    path = SCOPE_PATHS.get(queryset.model)
    if path is None:
        for field in queryset.model._meta.get_fields():
            if field.name == "organization":
                path = "organization"
                break
    if path is None:
        return queryset.none()
    return queryset.filter(Q(**{path: organization}))


class OrganizationScopedMixin:
    def get_queryset(self):
        queryset = super().get_queryset()
        request = getattr(self, "request", None)
        return scope_queryset(queryset, getattr(request, "user", None))

    def scope_queryset(self, queryset, user=None):
        if user is None:
            request = getattr(self, "request", None)
            user = getattr(request, "user", None)
        return scope_queryset(queryset, user)


class CanAnalyzePermission(BasePermission):
    def has_permission(self, request, view):
        user = getattr(request, "user", None)
        if user is None or not getattr(user, "is_authenticated", False):
            return False
        if request.method in SAFE_METHODS:
            return True
        return bool(getattr(user, "is_superuser", False) or getattr(user, "can_analyze", False))

    def has_object_permission(self, request, view, obj):
        return self.has_permission(request, view)
