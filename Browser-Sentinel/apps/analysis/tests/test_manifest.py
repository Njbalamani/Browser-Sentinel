import tempfile
from contextlib import contextmanager
from pathlib import Path

from django.test import TestCase

from apps.analysis.services.archive import extract_archive
from apps.analysis.services.manifest import ManifestError, analyze_manifest
from apps.analysis.tests.factories import finding_text, uploaded_zip


@contextmanager
def analyzed_manifest(files, manifest=None):
    with tempfile.TemporaryDirectory() as tempdir:
        extracted = extract_archive(
            uploaded_zip("manifest.zip", files, manifest),
            destination=Path(tempdir),
        )
        yield analyze_manifest(extracted.root, extracted)


class ManifestAnalysisTests(TestCase):
    def test_valid_mv3_manifest_is_parsed(self):
        manifest = {
            "manifest_version": 3,
            "name": "Safe Tools",
            "version": "1.2.3",
            "description": "A minimal safe extension.",
            "permissions": ["storage"],
            "host_permissions": [],
        }
        with analyzed_manifest({"app.js": "console.log('ok');\n"}, manifest) as result:
            self.assertEqual(result.data["manifest_version"], 3)
            self.assertEqual(result.data["name"], "Safe Tools")
            self.assertEqual(result.data["version"], "1.2.3")
            self.assertIsInstance(result.metadata, dict)
            self.assertIsInstance(result.findings, list)

    def test_missing_manifest_raises_manifest_error(self):
        with self.assertRaises(ManifestError):
            with analyzed_manifest({"app.js": "console.log('ok');\n"}):
                pass

    def test_mv2_manifest_produces_a_finding(self):
        manifest = {
            "manifest_version": 2,
            "name": "Legacy Tools",
            "version": "1.0",
            "permissions": ["tabs"],
        }
        with analyzed_manifest({}, manifest) as result:
            self.assertTrue(result.findings)
            text = " ".join(finding_text(finding).lower() for finding in result.findings)
            self.assertTrue("v2" in text or "version 2" in text or "deprecated" in text)
            self.assertIn(result.findings[0]["severity"], {"critical", "high", "medium", "low", "info"})

    def test_broad_host_permission_with_cookies_is_flagged(self):
        manifest = {
            "manifest_version": 3,
            "name": "Curious Tools",
            "version": "1.0",
            "permissions": ["cookies"],
            "host_permissions": ["<all_urls>"],
        }
        with analyzed_manifest({}, manifest) as result:
            combinations = [
                finding_text(finding).lower()
                for finding in result.findings
                if "cookie" in finding_text(finding).lower()
                and (
                    "all_urls" in finding_text(finding).lower()
                    or "broad" in finding_text(finding).lower()
                )
            ]
            self.assertTrue(combinations)
