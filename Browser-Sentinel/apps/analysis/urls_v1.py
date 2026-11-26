from django.urls import path

from apps.analysis import views_v1

app_name = "api_v1"

urlpatterns = [
    path("auth/token/", views_v1.token_auth, name="token-auth"),
    path("health/", views_v1.HealthView.as_view(), name="health"),
    path("packages/", views_v1.PackageListV1View.as_view(), name="package-list"),
    path("packages/upload/", views_v1.PackageUploadV1View.as_view(), name="package-upload"),
    path(
        "packages/<uuid:pk>/",
        views_v1.PackageDetailV1View.as_view(),
        name="package-detail",
    ),
    path(
        "packages/<uuid:pk>/analyze/",
        views_v1.PackageAnalyzeV1View.as_view(),
        name="package-analyze",
    ),
    path(
        "packages/<uuid:pk>/status/",
        views_v1.PackageStatusV1View.as_view(),
        name="package-status",
    ),
    path(
        "packages/<uuid:pk>/compare/",
        views_v1.PackageComparisonV1View.as_view(),
        name="package-compare",
    ),
    path(
        "packages/<uuid:pk>/analysis/",
        views_v1.AnalysisDetailV1View.as_view(),
        name="analysis-detail",
    ),
    path(
        "packages/<uuid:pk>/findings.csv/",
        views_v1.FindingsCsvView.as_view(),
        name="findings-csv",
    ),
    path(
        "assessments/<uuid:pk>/",
        views_v1.AssessmentDetailV1View.as_view(),
        name="assessment-detail",
    ),
    path(
        "reports/<uuid:pk>/download/",
        views_v1.ReportDownloadV1View.as_view(),
        name="report-download",
    ),
    path(
        "dashboard/summary/",
        views_v1.DashboardSummaryV1View.as_view(),
        name="dashboard-summary",
    ),
    path("analytics/", views_v1.AnalyticsView.as_view(), name="analytics"),
    path("profiles/", views_v1.ProfileListView.as_view(), name="profile-list"),
    path(
        "profiles/<uuid:pk>/",
        views_v1.ProfileDetailView.as_view(),
        name="profile-detail",
    ),
    path("rule-packs/", views_v1.RulePackListView.as_view(), name="rulepack-list"),
    path(
        "rule-packs/<uuid:pk>/",
        views_v1.RulePackDetailView.as_view(),
        name="rulepack-detail",
    ),
    path(
        "findings/<str:kind>/<uuid:pk>/review/",
        views_v1.FindingReviewView.as_view(),
        name="finding-review",
    ),
    path(
        "suppressions/",
        views_v1.SuppressionListV1View.as_view(),
        name="suppression-list",
    ),
    path(
        "suppressions/<uuid:pk>/",
        views_v1.SuppressionDetailV1View.as_view(),
        name="suppression-detail",
    ),
    path("audit-logs/", views_v1.AuditLogListView.as_view(), name="audit-log-list"),
    path("schema/", views_v1.api_schema_v1, name="schema"),
    path("docs/", views_v1.api_docs_v1, name="docs"),
]
