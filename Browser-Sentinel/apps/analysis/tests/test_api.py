import tempfile

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.urls import NoReverseMatch, reverse
from rest_framework.test import APIClient

from apps.analysis.models import ExtensionPackage, ExtensionVersion, RiskAssessment
from apps.analysis.tests.factories import SAFE_MANIFEST, create_package, create_user, uploaded_zip


def reverse_analyze(package_id):
    attempts = [
        {"args": [str(package_id)]},
        {"kwargs": {"pk": str(package_id)}},
        {"kwargs": {"package_id": str(package_id)}},
    ]
    for attempt in attempts:
        try:
            return reverse("api:package-analyze", **attempt)
        except NoReverseMatch:
            continue
    raise AssertionError("api:package-analyze is not registered")


def summary_count(summary, *names):
    for name in names:
        value = summary.get(name)
        if isinstance(value, int):
            return value
    values = [value for value in summary.values() if isinstance(value, int)]
    return max(values, default=0)


class PackageApiTests(TestCase):
    def setUp(self):
        self.client = APIClient()

    def test_unauthenticated_requests_are_rejected(self):
        response = self.client.get(reverse("api:package-list"))
        self.assertIn(response.status_code, (401, 403))

    def test_viewer_cannot_upload_or_analyze(self):
        viewer = create_user("viewer")
        self.client.force_authenticate(user=viewer)
        with tempfile.TemporaryDirectory() as tempdir, override_settings(
            MEDIA_ROOT=tempdir, BS_ANALYZE_SYNC=True
        ):
            response = self.client.post(
                reverse("api:package-upload"),
                {"file": uploaded_zip("viewer.zip", {}, SAFE_MANIFEST)},
                format="multipart",
            )
            self.assertEqual(response.status_code, 403, response.content[:500])
            package = create_package(viewer)
            response = self.client.post(reverse_analyze(package.id))
            self.assertEqual(response.status_code, 403, response.content[:500])

    def test_analyst_can_upload_analyze_and_read_dashboard(self):
        analyst = create_user("analyst", role="analyst")
        self.client.force_authenticate(user=analyst)
        files = {"app.js": "console.log('safe');\n"}
        with tempfile.TemporaryDirectory() as tempdir, override_settings(
            MEDIA_ROOT=tempdir, BS_ANALYZE_SYNC=True
        ):
            response = self.client.post(
                reverse("api:package-upload"),
                {"file": uploaded_zip("safe.zip", files, SAFE_MANIFEST)},
                format="multipart",
            )
            self.assertEqual(response.status_code, 201, response.content[:500])
            package = ExtensionPackage.objects.get(uploaded_by=analyst)
            self.assertEqual(len(package.sha256), 64)
            self.assertEqual(package.size_bytes, package.file.size)

            response = self.client.post(reverse_analyze(package.id))
            self.assertIn(response.status_code, (200, 201, 202), response.content[:500])
            version = ExtensionVersion.objects.filter(package=package).first()
            self.assertIsNotNone(version)
            self.assertTrue(RiskAssessment.objects.filter(version=version).exists())

            response = self.client.get(reverse("api:dashboard-summary"))
            self.assertEqual(response.status_code, 200, response.content[:500])
            summary = response.json()
            self.assertIsInstance(summary, dict)
            self.assertTrue(any(isinstance(value, int) for value in summary.values()))
            self.assertGreaterEqual(
                summary_count(summary, "total_extensions", "packages", "total_packages", "package_count"), 1
            )

    def test_malformed_upload_returns_400(self):
        analyst = create_user("malformed-analyst", role="analyst")
        self.client.force_authenticate(user=analyst)
        with tempfile.TemporaryDirectory() as tempdir, override_settings(
            MEDIA_ROOT=tempdir, BS_ANALYZE_SYNC=True
        ):
            bad_file = SimpleUploadedFile(
                "bad.zip", b"not a zip archive", content_type="application/zip"
            )
            response = self.client.post(
                reverse("api:package-upload"), {"file": bad_file}, format="multipart"
            )
            self.assertEqual(response.status_code, 400, response.content[:500])
