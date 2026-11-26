from django.test import TestCase

from apps.analysis.models import SEVERITY_CHOICES
from apps.analysis.services.permissions import analyze_permissions, explain_permission
from apps.analysis.tests.factories import REQUIRED_FINDING_KEYS, finding_text

VALID_SEVERITIES = {value for value, _ in SEVERITY_CHOICES}


class PermissionAnalysisTests(TestCase):
    def test_common_permissions_produce_findings_with_evidence(self):
        cases = [
            (["cookies"], [], 3),
            (["tabs"], [], 3),
            ([], ["<all_urls>"], 3),
            (["webRequest"], [], 2),
            (["storage"], [], 3),
        ]
        for permissions, host_permissions, manifest_version in cases:
            with self.subTest(permissions=permissions, host_permissions=host_permissions):
                findings = analyze_permissions(permissions, host_permissions, manifest_version)
                self.assertTrue(findings)
                self.assertTrue(all(REQUIRED_FINDING_KEYS <= set(f) for f in findings))
                self.assertTrue(all(f["severity"] in VALID_SEVERITIES for f in findings))
                self.assertTrue(all(isinstance(f["evidence"], str) for f in findings))
                self.assertTrue(any(f["evidence"].strip() for f in findings))

    def test_permission_findings_reference_the_permission(self):
        findings = analyze_permissions(["cookies"], ["<all_urls>"], 3)
        text = " ".join(finding_text(finding).lower() for finding in findings)
        self.assertIn("cookie", text)
        self.assertTrue("all_urls" in text or "broad" in text)

    def test_explain_permission_returns_text(self):
        for permission in ("cookies", "tabs", "storage"):
            with self.subTest(permission=permission):
                explanation = explain_permission(permission)
                self.assertIsInstance(explanation, str)
                self.assertTrue(explanation.strip())
