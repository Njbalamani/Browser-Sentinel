import tempfile
from pathlib import Path
from unittest.mock import patch

from django.conf import settings
from django.contrib.contenttypes.models import ContentType
from django.test import TestCase, override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from apps.analysis.models import (
    FindingSuppression,
    RiskAssessment,
    ScanHistory,
    StaticScanResult,
)
from apps.analysis.serializers import StaticScanResultSerializer
from apps.analysis.services.comparison import compare_versions
from apps.analysis.services.engine import analyze_package
from apps.analysis.services.semgrep import SemgrepError, scan_with_semgrep
from apps.analysis.services.suppressions import filter_suppressed, fingerprint_for
from apps.analysis.tests.factories import create_package, create_user
from apps.analysis.views import PackageAnalyzeView, PackageUploadView

RISK_MANIFEST = {
    "manifest_version": 3,
    "name": "Phase Four Demo",
    "version": "4.0.0",
    "description": "Harmless package used by Phase 4 tests.",
    "permissions": ["cookies", "tabs", "storage"],
    "host_permissions": ["<all_urls>"],
}

RISK_FILES = {
    "app.js": "const value = eval('1+1');\nfetch('https://example.invalid/collect');\n"
}


class Phase4TestBase(TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.settings_override = override_settings(
            MEDIA_ROOT=self.tempdir.name, BS_ANALYZE_SYNC=True
        )
        self.settings_override.enable()
        self.addCleanup(self.settings_override.disable)
        self.client = APIClient()


class AnalysisIdempotencyTests(Phase4TestBase):
    def test_duplicate_requests_reuse_active_scan(self):
        analyst = create_user("phase4-idempotency", role="analyst")
        package = create_package(analyst, files=RISK_FILES, manifest=RISK_MANIFEST)
        url = reverse("api_v1:package-analyze", args=[package.id])
        self.client.force_authenticate(analyst)

        with override_settings(BS_ANALYZE_SYNC=False):
            with patch(
                "apps.analysis.views.analyze_package_task.delay"
            ) as delay:
                first = self.client.post(url)
                second = self.client.post(url)

        self.assertEqual(first.status_code, 202, first.content[:500])
        self.assertEqual(second.status_code, 202, second.content[:500])
        self.assertFalse(first.json()["deduplicated"])
        self.assertTrue(second.json()["deduplicated"])
        self.assertEqual(first.json()["history_id"], second.json()["history_id"])
        self.assertEqual(delay.call_count, 1)
        self.assertEqual(ScanHistory.objects.filter(package=package).count(), 1)

        history = ScanHistory.objects.get(package=package)
        history.status = ScanHistory.Status.FAILED
        history.save(update_fields=["status"])

        with override_settings(BS_ANALYZE_SYNC=False):
            with patch(
                "apps.analysis.views.analyze_package_task.delay"
            ) as retry:
                third = self.client.post(url)

        self.assertFalse(third.json()["deduplicated"])
        self.assertNotEqual(third.json()["history_id"], first.json()["history_id"])
        self.assertEqual(retry.call_count, 1)
        self.assertEqual(ScanHistory.objects.filter(package=package).count(), 2)


class SuppressionSecurityTests(Phase4TestBase):
    def test_global_suppression_is_not_writable_by_tenant_admin(self):
        analyst = create_user("phase4-suppression", role="analyst")
        owner = create_user(
            "phase4-suppression-owner", role="owner", organization=analyst.organization
        )
        root = create_user(
            "phase4-root", role="owner", organization=analyst.organization
        )
        root.is_superuser = True
        root.is_staff = True
        root.save(update_fields=["is_superuser", "is_staff"])

        package = create_package(analyst, files=RISK_FILES, manifest=RISK_MANIFEST)
        version = analyze_package(package.id)
        finding = version.static_findings.first()
        self.assertIsNotNone(finding)
        fingerprint = fingerprint_for(finding, "static")
        suppression = FindingSuppression.objects.create(
            organization=None,
            content_type=ContentType.objects.get_for_model(StaticScanResult),
            object_id=finding.id,
            fingerprint=fingerprint,
            reason="Global false positive.",
            created_by=root,
        )
        detail_url = reverse("api_v1:suppression-detail", args=[suppression.id])

        self.client.force_authenticate(owner)
        patch_response = self.client.patch(
            detail_url, {"reason": "Tenant override"}, format="json"
        )
        self.assertEqual(patch_response.status_code, 404, patch_response.content[:500])
        delete_response = self.client.delete(detail_url)
        self.assertEqual(delete_response.status_code, 404, delete_response.content[:500])

        self.client.force_authenticate(root)
        allowed = self.client.patch(
            detail_url, {"reason": "Root override"}, format="json"
        )
        self.assertEqual(allowed.status_code, 200, allowed.content[:500])

    def test_suppression_rescores_all_matching_versions(self):
        analyst = create_user("phase4-rescore", role="analyst")
        owner = create_user(
            "phase4-rescore-owner", role="owner", organization=analyst.organization
        )
        package = create_package(analyst, files=RISK_FILES, manifest=RISK_MANIFEST)
        first_version = analyze_package(package.id)
        analyze_package(package.id)
        finding = first_version.static_findings.first()
        self.assertIsNotNone(finding)

        self.client.force_authenticate(owner)
        response = self.client.post(
            reverse("api_v1:suppression-list"),
            {"kind": "static", "object_id": str(finding.id), "reason": "Fixture"},
            format="json",
        )
        self.assertEqual(response.status_code, 201, response.content[:500])

        assessments = RiskAssessment.objects.filter(version__package=package)
        self.assertEqual(assessments.count(), 2)
        for assessment in assessments:
            version = assessment.version
            expected = len(
                filter_suppressed(
                    version.static_findings.all(), analyst.organization, "static"
                )
            )
            self.assertLess(expected, version.static_findings.count())
            self.assertEqual(assessment.factors["source_counts"]["static"], expected)


class ComparisonSuppressionTests(Phase4TestBase):
    def test_comparison_excludes_suppressed_findings_unless_requested(self):
        analyst = create_user("phase4-compare", role="analyst")
        package = create_package(analyst, files=RISK_FILES, manifest=RISK_MANIFEST)
        first_version = analyze_package(package.id)
        current_version = analyze_package(package.id)
        finding = current_version.static_findings.first()
        fingerprint = fingerprint_for(finding, "static")

        FindingSuppression.objects.create(
            organization=analyst.organization,
            content_type=ContentType.objects.get_for_model(StaticScanResult),
            object_id=finding.id,
            fingerprint=fingerprint,
            reason="Fixture",
            created_by=analyst,
        )

        hidden = compare_versions(
            first_version, current_version, analyst.organization
        )
        visible = compare_versions(
            first_version, current_version, analyst.organization, True
        )
        hidden_fingerprints = {item["fingerprint"] for item in hidden["unchanged"]}
        visible_fingerprints = {item["fingerprint"] for item in visible["unchanged"]}
        self.assertNotIn(fingerprint, hidden_fingerprints)
        self.assertIn(fingerprint, visible_fingerprints)

        self.client.force_authenticate(analyst)
        response = self.client.get(
            reverse("api_v1:package-compare", args=[package.id]),
            {"include_suppressed": "true"},
        )
        self.assertEqual(response.status_code, 200, response.content[:500])
        endpoint_fingerprints = {
            item["fingerprint"] for item in response.json()["unchanged"]
        }
        self.assertIn(fingerprint, endpoint_fingerprints)


class ContractAndOperationalTests(Phase4TestBase):
    def test_static_finding_serializer_does_not_leak_media_root(self):
        analyst = create_user("phase4-paths", role="analyst")
        package = create_package(analyst, files=RISK_FILES, manifest=RISK_MANIFEST)
        version = analyze_package(package.id)
        finding = version.static_findings.first()

        data = StaticScanResultSerializer(finding).data
        self.assertNotIn(settings.MEDIA_ROOT, data["file_path"])
        self.assertEqual(data["file_path"], finding.file.path)

    def test_dashboard_summary_includes_risk_distribution(self):
        analyst = create_user("phase4-summary", role="analyst")
        self.client.force_authenticate(analyst)
        response = self.client.get(reverse("api_v1:dashboard-summary"))
        self.assertEqual(response.status_code, 200, response.content[:500])
        distribution = response.json()["risk_distribution"]
        for level in ("critical", "high", "medium", "low", "info"):
            self.assertIn(level, distribution)

    def test_legacy_views_have_throttle_scopes(self):
        self.assertEqual(PackageUploadView.throttle_scope, "upload")
        self.assertEqual(PackageAnalyzeView.throttle_scope, "analysis")

    def test_semgrep_failure_is_surfaced_when_enabled(self):
        with override_settings(BS_ENABLE_SEMGREP=True):
            with patch(
                "apps.analysis.services.semgrep.shutil.which", return_value=None
            ):
                with self.assertRaises(SemgrepError):
                    scan_with_semgrep(Path(self.tempdir.name))

    def test_csp_allows_dashboard_chart_origin(self):
        directive = settings.CONTENT_SECURITY_POLICY["DIRECTIVES"]["script-src"]
        self.assertIn("https://unpkg.com", directive)
