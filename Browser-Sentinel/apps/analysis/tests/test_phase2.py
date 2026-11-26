import re
import tempfile

from django.contrib.contenttypes.models import ContentType
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from apps.analysis.models import (
    AnalysisProfile,
    AuditLog,
    FindingReview,
    PermissionFinding,
    RulePack,
    StaticScanResult,
)
from apps.analysis.services.engine import analyze_package
from apps.analysis.services.rules import load_default_rulepack
from apps.analysis.tests.factories import create_package, create_user, uploaded_zip

RISK_MANIFEST = {
    "manifest_version": 3,
    "name": "Phase Two Demo",
    "version": "2.0.0",
    "description": "Harmless package used by Phase 2 tests.",
    "permissions": ["cookies", "tabs", "storage"],
    "host_permissions": ["<all_urls>"],
}

RISK_FILES = {
    "app.js": "const value = eval('1+1');\nfetch('https://example.invalid/collect');\n",
}


class RuleCatalogTests(TestCase):
    def test_seeded_rulepack_and_default_profile_exist(self):
        pack = RulePack.objects.get(name="BrowserSentinel Built-in")
        profile = AnalysisProfile.objects.get(slug="default-professional")
        self.assertTrue(pack.is_active)
        self.assertEqual(profile.rule_pack_id, pack.pk)
        self.assertTrue(profile.is_default)

    def test_rule_catalog_patterns_compile(self):
        catalog = load_default_rulepack()
        self.assertTrue(catalog["javascript_rules"])
        for rule in catalog["javascript_rules"]:
            re.compile(rule["pattern"])
            self.assertTrue(rule["id"])
            self.assertTrue(rule["recommendation"])

    def test_engine_records_rulepack_version(self):
        user = create_user("rule-version-user", role="analyst")
        with tempfile.TemporaryDirectory() as tempdir, override_settings(
            MEDIA_ROOT=tempdir, BS_ANALYZE_SYNC=True
        ):
            package = create_package(user, files=RISK_FILES, manifest=RISK_MANIFEST)
            version = analyze_package(package.id)
            pack = RulePack.objects.get(name="BrowserSentinel Built-in")
            self.assertEqual(version.rule_pack_version, pack.version)
            self.assertTrue(StaticScanResult.objects.filter(version=version).exists())

    def test_profile_can_disable_static_and_privacy_scanners(self):
        user = create_user("profile-flags-user", role="analyst")
        pack = RulePack.objects.get(name="BrowserSentinel Built-in")
        profile = AnalysisProfile.objects.create(
            name="No Static Scanners",
            slug="no-static-scanners",
            organization=user.organization,
            rule_pack=pack,
            enable_javascript=False,
            enable_python_ast=False,
            enable_semgrep=False,
            enable_privacy=False,
            max_findings=25,
        )
        with tempfile.TemporaryDirectory() as tempdir, override_settings(
            MEDIA_ROOT=tempdir, BS_ANALYZE_SYNC=True
        ):
            package = create_package(user, files=RISK_FILES, manifest=RISK_MANIFEST)
            package.profile = profile
            package.save(update_fields=["profile"])
            version = analyze_package(package.id)
            self.assertEqual(version.static_findings.count(), 0)
            self.assertEqual(version.privacy_findings.count(), 0)
            self.assertTrue(
                PermissionFinding.objects.filter(
                    analysis__version=version, permission="cookies"
                ).exists()
            )


class ApiV1Tests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.override = override_settings(
            MEDIA_ROOT=self.tempdir.name, BS_ANALYZE_SYNC=True
        )
        self.override.enable()
        self.addCleanup(self.override.disable)

    def test_token_auth_health_and_protected_route(self):
        create_user("v1-token-user", role="analyst")
        response = self.client.post(
            reverse("api_v1:token-auth"),
            {"username": "v1-token-user", "password": "TestPass123!"},
            format="json",
        )
        self.assertEqual(response.status_code, 200, response.content[:500])
        token = response.json()["token"]
        self.client.credentials(HTTP_AUTHORIZATION=f"Token {token}")
        response = self.client.get(reverse("api_v1:package-list"))
        self.assertEqual(response.status_code, 200, response.content[:500])

        self.client.credentials()
        response = self.client.get(reverse("api_v1:health"))
        self.assertEqual(response.status_code, 200, response.content[:500])
        self.assertEqual(response.json()["status"], "ok")

    def test_upload_analyze_analytics_csv_and_review(self):
        analyst = create_user("v1-analyst", role="analyst")
        owner = create_user("v1-owner", role="owner", organization=analyst.organization)
        self.client.force_authenticate(user=analyst)

        response = self.client.post(
            reverse("api_v1:package-upload"),
            {"file": uploaded_zip("v1-upload.zip", RISK_FILES, RISK_MANIFEST)},
            format="multipart",
        )
        self.assertEqual(response.status_code, 201, response.content[:500])

        package = create_package(analyst, files=RISK_FILES, manifest=RISK_MANIFEST)
        response = self.client.post(reverse("api_v1:package-analyze", args=[package.id]))
        self.assertEqual(response.status_code, 202, response.content[:500])
        version = package.versions.first()
        self.assertIsNotNone(version)
        self.assertIsNotNone(version.risk_assessment)

        response = self.client.get(reverse("api_v1:analytics"))
        self.assertEqual(response.status_code, 200, response.content[:500])
        analytics = response.json()
        self.assertIn("severity_distribution", analytics)
        self.assertGreaterEqual(analytics["total_extensions"], 1)
        self.assertEqual(len(analytics["activity_14d"]), 14)

        finding = version.static_findings.first()
        response = self.client.post(
            reverse("api_v1:finding-review", args=["static", finding.id]),
            {"status": FindingReview.Status.ACCEPTED, "note": "Reviewed by test."},
            format="json",
        )
        self.assertIn(response.status_code, (200, 201), response.content[:500])
        self.assertTrue(
            FindingReview.objects.filter(
                content_type=ContentType.objects.get_for_model(StaticScanResult),
                object_id=finding.id,
                reviewer=analyst,
            ).exists()
        )

        response = self.client.get(reverse("api_v1:findings-csv", args=[package.id]))
        self.assertEqual(response.status_code, 200, response.content[:500])
        body = response.content.decode("utf-8")
        self.assertIn("type,severity,rule_or_indicator", body)
        self.assertIn("accepted", body)
        self.assertIn("attachment", response["Content-Disposition"])

        profiles = self.client.get(reverse("api_v1:profile-list"))
        self.assertEqual(profiles.status_code, 200, profiles.content[:500])
        packs = self.client.get(reverse("api_v1:rulepack-list"))
        self.assertEqual(packs.status_code, 200, packs.content[:500])

        self.client.force_authenticate(user=owner)
        audit = self.client.get(reverse("api_v1:audit-log-list"))
        self.assertEqual(audit.status_code, 200, audit.content[:500])
        self.assertGreaterEqual(len(audit.json().get("results", [])), 1)

    def test_viewer_cannot_write_reviews_or_read_audit(self):
        org_user = create_user("v1-shared-org-user", role="analyst")
        viewer = create_user("v1-viewer", role="viewer", organization=org_user.organization)
        package = create_package(org_user, files=RISK_FILES, manifest=RISK_MANIFEST)
        version = analyze_package(package.id)
        finding = version.static_findings.first()

        self.client.force_authenticate(user=viewer)
        response = self.client.post(
            reverse("api_v1:finding-review", args=["static", finding.id]),
            {"status": FindingReview.Status.ACCEPTED},
            format="json",
        )
        self.assertEqual(response.status_code, 403, response.content[:500])
        response = self.client.get(reverse("api_v1:audit-log-list"))
        self.assertEqual(response.status_code, 403, response.content[:500])


class DashboardPagesTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.override = override_settings(
            MEDIA_ROOT=self.tempdir.name, BS_ANALYZE_SYNC=True
        )
        self.override.enable()
        self.addCleanup(self.override.disable)

    def test_all_console_pages_render_with_real_data(self):
        analyst = create_user("ui-analyst", role="analyst")
        create_user("ui-owner", role="owner", organization=analyst.organization)
        package = create_package(analyst, files=RISK_FILES, manifest=RISK_MANIFEST)
        version = analyze_package(package.id)

        self.assertTrue(self.client.login(username="ui-analyst", password="TestPass123!"))
        for name in ("dashboard", "packages", "upload", "findings", "reports", "profiles"):
            response = self.client.get(reverse(f"dashboard:{name}"))
            self.assertEqual(response.status_code, 200, f"{name}: {response.content[:300]}")

        response = self.client.get(reverse("dashboard:package-detail", args=[package.id]))
        self.assertEqual(response.status_code, 200, response.content[:500])
        self.assertContains(response, version.name)

        response = self.client.get(reverse("dashboard:audit"))
        self.assertEqual(response.status_code, 403)

        self.client.logout()
        self.assertTrue(self.client.login(username="ui-owner", password="TestPass123!"))
        response = self.client.get(reverse("dashboard:audit"))
        self.assertEqual(response.status_code, 200, response.content[:500])
        self.assertTrue(AuditLog.objects.exists())

    def test_upload_page_rejects_viewers(self):
        create_user("ui-viewer", role="viewer")
        self.assertTrue(self.client.login(username="ui-viewer", password="TestPass123!"))
        response = self.client.get(reverse("dashboard:upload"))
        self.assertEqual(response.status_code, 403)
