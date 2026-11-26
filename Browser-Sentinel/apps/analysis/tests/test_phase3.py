import csv
import io
import tempfile
from unittest.mock import patch

from django.contrib.contenttypes.models import ContentType
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from apps.analysis.models import RiskAssessment, ScanHistory
from apps.analysis.services.comparison import compare_versions
from apps.analysis.services.engine import analyze_package
from apps.analysis.services.suppressions import (
    active_fingerprints,
    filter_suppressed,
    fingerprint_for,
)
from apps.analysis.tests.factories import (
    create_package,
    create_user,
    make_zip_bytes,
)
from apps.dashboard.views import _scoped_queryset

RISK_MANIFEST = {
    "manifest_version": 3,
    "name": "Phase Three Demo",
    "version": "3.0.0",
    "description": "Harmless package used by Phase 3 tests.",
    "permissions": ["cookies", "tabs", "storage"],
    "host_permissions": ["<all_urls>"],
}

RISK_FILES = {
    "app.js": "const value = eval('1+1');\nfetch('https://example.invalid/collect');\n"
}

SAFE_FILES = {
    "app.js": "console.log('safe phase three package');\n"
}


class Phase3TestBase(TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.settings_override = override_settings(
            MEDIA_ROOT=self.tempdir.name, BS_ANALYZE_SYNC=True
        )
        self.settings_override.enable()
        self.addCleanup(self.settings_override.disable)
        self.client = APIClient()


class ScanLifecycleTests(Phase3TestBase):
    def test_engine_records_history_progress_and_v1_report_url(self):
        analyst = create_user("phase3-lifecycle", role="analyst")
        package = create_package(analyst, files=RISK_FILES, manifest=RISK_MANIFEST)
        history = ScanHistory.objects.create(
            package=package,
            status=ScanHistory.Status.QUEUED,
            triggered_by=analyst,
            stage="queued",
        )
        progress = []

        version = analyze_package(
            package.id,
            history_id=history.id,
            progress_callback=lambda value, stage: progress.append((value, stage)),
        )

        history.refresh_from_db()
        package.refresh_from_db()
        self.assertEqual(history.status, ScanHistory.Status.COMPLETED)
        self.assertEqual(history.progress, 100)
        self.assertEqual(history.stage, "completed")
        self.assertEqual(str(history.version_id), str(version.id))
        self.assertEqual(package.status, package.Status.COMPLETED)
        self.assertIn((100, "completed"), progress)

        self.client.force_authenticate(analyst)
        response = self.client.get(reverse("api_v1:analysis-detail", args=[package.id]))
        self.assertEqual(response.status_code, 200, response.content[:500])
        urls = [item["download_url"] for item in response.json().get("reports", [])]
        self.assertTrue(urls)
        self.assertTrue(any("/api/v1/reports/" in url for url in urls))

    def test_status_endpoint_reports_queue_failure(self):
        analyst = create_user("phase3-queue", role="analyst")
        package = create_package(analyst, files=RISK_FILES, manifest=RISK_MANIFEST)
        self.client.force_authenticate(analyst)

        with override_settings(BS_ANALYZE_SYNC=False):
            with patch(
                "apps.analysis.views.analyze_package_task.delay",
                side_effect=RuntimeError("broker down"),
            ):
                response = self.client.post(
                    reverse("api_v1:package-analyze", args=[package.id])
                )

        self.assertEqual(response.status_code, 202, response.content[:500])
        body = response.json()
        self.assertEqual(body["status"], ScanHistory.Status.FAILED)
        self.assertIn("broker down", body["error"])
        history = ScanHistory.objects.get(pk=body["history_id"])
        self.assertEqual(history.status, ScanHistory.Status.FAILED)
        self.assertEqual(history.stage, "failed")

        status_response = self.client.get(
            reverse("api_v1:package-status", args=[package.id])
        )
        self.assertEqual(status_response.status_code, 200, status_response.content[:500])
        status_body = status_response.json()
        self.assertEqual(status_body["status"], ScanHistory.Status.FAILED)
        self.assertEqual(
            status_body["latest_scan"]["status"], ScanHistory.Status.FAILED
        )


class SuppressionTests(Phase3TestBase):
    def test_suppression_filters_rescore_export_and_delete(self):
        analyst = create_user("phase3-suppression", role="analyst")
        owner = create_user(
            "phase3-suppression-owner", role="owner", organization=analyst.organization
        )
        package = create_package(analyst, files=RISK_FILES, manifest=RISK_MANIFEST)
        version = analyze_package(package.id)
        finding = version.static_findings.first()
        self.assertIsNotNone(finding)
        original_score = RiskAssessment.objects.get(version=version).score

        self.client.force_authenticate(owner)
        response = self.client.post(
            reverse("api_v1:suppression-list"),
            {
                "kind": "static",
                "object_id": str(finding.id),
                "reason": "Benign test fixture.",
            },
            format="json",
        )
        self.assertEqual(response.status_code, 201, response.content[:500])
        suppression_body = response.json()
        self.assertEqual(suppression_body["kind"], "static")
        suppression_id = suppression_body["id"]

        fingerprint = fingerprint_for(finding, "static")
        self.assertIn(fingerprint, active_fingerprints(analyst.organization))

        remaining = filter_suppressed(
            version.static_findings.all(), analyst.organization, "static"
        )
        self.assertLess(len(remaining), version.static_findings.count())
        assessment = RiskAssessment.objects.get(version=version)
        self.assertLessEqual(assessment.score, original_score)
        self.assertEqual(
            assessment.factors["source_counts"]["static"], len(remaining)
        )

        listed = self.client.get(
            reverse("api_v1:suppression-list"), {"kind": "static"}
        )
        self.assertEqual(listed.status_code, 200, listed.content[:500])
        self.assertIn(
            suppression_id, [item["id"] for item in listed.json()]
        )

        csv_path = reverse("api_v1:findings-csv", args=[package.id])
        visible_csv = self.client.get(csv_path).content.decode("utf-8")
        included_csv = self.client.get(
            csv_path, {"include_suppressed": "true"}
        ).content.decode("utf-8")
        visible_rows = list(csv.reader(io.StringIO(visible_csv)))
        included_rows = list(csv.reader(io.StringIO(included_csv)))
        self.assertEqual(len(included_rows), len(visible_rows) + 1)
        self.assertTrue(any(row[-1] == "true" for row in included_rows[1:]))

        viewer = create_user(
            "phase3-suppression-viewer", role="viewer", organization=analyst.organization
        )
        self.client.force_authenticate(viewer)
        forbidden = self.client.get(reverse("api_v1:suppression-list"))
        self.assertEqual(forbidden.status_code, 403, forbidden.content[:500])

        self.client.force_authenticate(owner)
        deleted = self.client.delete(
            reverse("api_v1:suppression-detail", args=[suppression_id])
        )
        self.assertEqual(deleted.status_code, 204, deleted.content[:500])
        self.assertNotIn(fingerprint, active_fingerprints(analyst.organization))


class ComparisonTests(Phase3TestBase):
    def test_compare_endpoint_reports_resolved_findings(self):
        analyst = create_user("phase3-compare", role="analyst")
        package = create_package(analyst, files=RISK_FILES, manifest=RISK_MANIFEST)
        previous = analyze_package(package.id)

        package.file.save(
            "safe-phase-three.zip",
            SimpleUploadedFile(
                "safe-phase-three.zip",
                make_zip_bytes(SAFE_FILES, RISK_MANIFEST),
                content_type="application/zip",
            ),
            save=True,
        )
        current = analyze_package(package.id)

        comparison = compare_versions(previous, current)
        self.assertTrue(comparison["resolved"])
        self.assertIsInstance(comparison["score_delta"], int)
        self.assertTrue(comparison["rule_pack_versions"]["current"])

        self.client.force_authenticate(analyst)
        response = self.client.get(reverse("api_v1:package-compare", args=[package.id]))
        self.assertEqual(response.status_code, 200, response.content[:500])
        body = response.json()
        self.assertEqual(body["package_id"], str(package.id))
        self.assertEqual(len(body["available_versions"]), 2)
        self.assertEqual(body["current"], str(current.id))
        self.assertEqual(body["previous"], str(previous.id))


class HealthAndScopeTests(Phase3TestBase):
    def test_health_reports_broker_and_csp_header(self):
        response = self.client.get(reverse("api_v1:health"))
        self.assertEqual(response.status_code, 200, response.content[:500])
        body = response.json()
        self.assertEqual(body["version"], "4.0.0")
        self.assertIn("broker", body["components"])
        self.assertIn("Content-Security-Policy", response)

        with override_settings(BS_HEALTH_REQUIRE_BROKER=True):
            with patch(
                "apps.analysis.views_v1.broker_health", return_value="error"
            ):
                degraded = self.client.get(reverse("api_v1:health"))
        self.assertEqual(degraded.status_code, 503, degraded.content[:500])
        self.assertEqual(degraded.json()["status"], "degraded")

    def test_dashboard_scoping_fails_closed_for_unknown_models(self):
        analyst = create_user("phase3-scope", role="analyst")
        queryset = _scoped_queryset(ContentType, analyst)
        self.assertEqual(queryset.count(), 0)
