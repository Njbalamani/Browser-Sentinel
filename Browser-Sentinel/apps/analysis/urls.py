from django.urls import path

from apps.analysis import views

app_name = "api"

urlpatterns = [
    path("packages/", views.PackageListView.as_view(), name="package-list"),
    path("packages/upload/", views.PackageUploadView.as_view(), name="package-upload"),
    path("packages/<uuid:pk>/", views.PackageDetailView.as_view(), name="package-detail"),
    path(
        "packages/<uuid:pk>/analyze/",
        views.PackageAnalyzeView.as_view(),
        name="package-analyze",
    ),
    path(
        "packages/<uuid:pk>/analysis/",
        views.AnalysisDetailView.as_view(),
        name="analysis-detail",
    ),
    path(
        "assessments/<uuid:pk>/",
        views.AssessmentDetailView.as_view(),
        name="assessment-detail",
    ),
    path(
        "reports/<uuid:pk>/download/",
        views.ReportDownloadView.as_view(),
        name="report-download",
    ),
    path(
        "dashboard/summary/",
        views.DashboardSummaryView.as_view(),
        name="dashboard-summary",
    ),
    path("schema/", views.api_schema, name="api-schema"),
    path("docs/", views.api_docs, name="api-docs"),
]
