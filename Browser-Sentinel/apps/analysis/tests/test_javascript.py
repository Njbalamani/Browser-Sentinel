import json
import tempfile
from pathlib import Path

from django.test import TestCase

from apps.analysis.services.archive import extract_archive
from apps.analysis.services.javascript import scan_javascript_files
from apps.analysis.services.python_ast import scan_python_files
from apps.analysis.tests.factories import finding_text, uploaded_zip

SCAN_FILES = {
    "manifest.json": json.dumps(
        {
            "manifest_version": 3,
            "name": "Scan Demo",
            "version": "1.0",
            "permissions": ["storage"],
            "host_permissions": [],
        }
    ),
    "app.js": (
        "const value = eval('1+1');\n"
        "document.body.innerHTML = value;\n"
        "fetch('https://tracker.example.com/collect');\n"
    ),
    "payload.py": "eval('1+1')\nraise SystemExit('uploaded code was executed')\n",
}


class StaticScannerTests(TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.extracted = extract_archive(
            uploaded_zip("scan.zip", SCAN_FILES),
            destination=Path(self.tempdir.name),
        )

    def test_javascript_scan_flags_dynamic_code_dom_and_network(self):
        findings = scan_javascript_files(self.extracted.root, self.extracted)
        self.assertTrue(findings)
        for finding in findings:
            self.assertTrue(finding["path"])
            self.assertIsNotNone(finding["line"])
            self.assertGreaterEqual(finding["line"], 1)
        text = " ".join(finding_text(finding).lower() for finding in findings)
        self.assertTrue("eval" in text or "dynamic" in text)
        self.assertTrue("innerhtml" in text or "dom" in text or "html" in text)
        self.assertTrue("fetch" in text or "network" in text or "tracker" in text)
        self.assertTrue(any("app.js" in finding["path"] for finding in findings))

    def test_python_scan_flags_dynamic_code(self):
        findings = scan_python_files(self.extracted.root, self.extracted)
        self.assertTrue(findings)
        for finding in findings:
            self.assertTrue(finding["path"])
            self.assertIsNotNone(finding["line"])
            self.assertGreaterEqual(finding["line"], 1)
        text = " ".join(finding_text(finding).lower() for finding in findings)
        self.assertTrue("eval" in text or "dynamic" in text or "code" in text)
        self.assertTrue(any("payload.py" in finding["path"] for finding in findings))

    def test_scanners_do_not_execute_uploaded_code(self):
        javascript_findings = scan_javascript_files(self.extracted.root, self.extracted)
        python_findings = scan_python_files(self.extracted.root, self.extracted)
        self.assertTrue(javascript_findings)
        self.assertTrue(python_findings)
