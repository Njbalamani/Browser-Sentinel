from django.urls import path

from apps.dashboard import views

app_name = "dashboard"

urlpatterns = [
    path("", views.dashboard_view, name="dashboard"),
    path("login/", views.login_view, name="login"),
    path("logout/", views.logout_view, name="logout"),
    path("upload/", views.upload_view, name="upload"),
    path("samples/<str:name>/", views.sample_download_view, name="sample-download"),
    path("packages/", views.packages_view, name="packages"),
    path("packages/<uuid:pk>/", views.package_detail_view, name="package-detail"),
    path("findings/", views.findings_view, name="findings"),
    path("reports/", views.reports_view, name="reports"),
    path("reports/<uuid:pk>/download/", views.report_download_view, name="report-download"),
    path("audit/", views.audit_view, name="audit"),
    path("profiles/", views.profiles_view, name="profiles"),
]
