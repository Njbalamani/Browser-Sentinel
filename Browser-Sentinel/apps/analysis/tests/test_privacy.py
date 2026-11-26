import tempfile
from pathlib import Path

from django.test import TestCase

from apps.analysis.models import SEVERITY_CHOICES
from apps.analysis.services.archive import extract_archive
from apps.analysis.services.javascript import scan_javascript_files
from apps.analysis.services.manifest import analyze_manifest
from apps.analysis.services.permissions import analyze_permissions
from apps.analysis.services.privacy import analyze_privacy
from apps.analysis.tests.factories import REQUIRED_FINDING_KEYS, finding_text, uploaded_zip

VALID_SEVERITIES = {value for value, _ in SEVERITY_CHOICES}

PRIVACY_MANIFEST = {
    "manifest_version": 3,
    "name": "Privacy Demo",
    "version": "1.0",
    "permissions": ["cookies", "tabs"],
    "host_permissions": ["https://tracker.example.com/*"],
}

PRIVACY_FILES = {
    "app.js": "fetch('https://tracker.example.com/collect?user=test');\n",
}


class PrivacyAnalysisTests(TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.extracted = extract_archive(
            uploaded_zip("privacy.zip", PRIVACY_FILES, PRIVACY_MANIFEST),
            destination=Path(self.tempdir.name),
        )
        self.manifest_result = analyze_manifest(self.extracted.root, self.extracted)
        self.static_findings = scan_javascript_files(self.extracted.root, self.extracted)
        self.permission_findings = analyze_permissions(
            self.manifest_result.data.get("permissions", []),
            self.manifest_result.data.get("host_permissions", []),
            self.manifest_result.data.get("manifest_version", 3),
        )

    def test_remote_tracker_and_sensitive_permission_produce_privacy_findings(self):
        findings = analyze_privacy(
            self.extracted.root,
            self.extracted,
            self.manifest_result,
            self.static_findings,
            self.permission_findings,
        )
        self.assertTrue(findings)
        self.assertTrue(all(REQUIRED_FINDING_KEYS <= set(f) for f in findings))
        self.assertTrue(all(f["severity"] in VALID_SEVERITIES for f in findings))
        text = " ".join(finding_text(finding).lower() for finding in findings)
        self.assertTrue("tracker.example.com" in text or "cookies" in text)
        self.assertTrue(
            any(
                word in text
                for word in ("indicator", "static", "potential", "possible", "may", "review")
            )
        )
        self.assertNotIn("is malicious", text)
        self.assertNotIn("confirmed malicious", text)
