import re
import tempfile
import zlib
from pathlib import Path

from django.test import TestCase, override_settings

from apps.analysis.models import ExtensionVersion, Report
from apps.analysis.services.engine import analyze_package
from apps.analysis.services.pdf import generate_pdf_report
from apps.analysis.tests.factories import create_package, create_user

REPORT_MANIFEST = {
    "manifest_version": 3,
    "name": "Report Demo",
    "version": "1.0",
    "description": "A safe extension used for PDF reporting.",
    "permissions": ["cookies", "storage"],
    "host_permissions": [],
}


def pdf_text(raw):
    chunks = [raw.decode("latin-1", errors="ignore")]
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw, re.DOTALL):
        data = match.group(1)
        try:
            data = zlib.decompress(data)
        except zlib.error:
            pass
        chunks.append(data.decode("latin-1", errors="ignore"))
    return "\n".join(chunks)


class PdfReportTests(TestCase):
    def test_report_is_created_after_analysis(self):
        with tempfile.TemporaryDirectory() as tempdir, override_settings(
            MEDIA_ROOT=tempdir, BS_ANALYZE_SYNC=True
        ):
            user = create_user("report-analyst", role="analyst")
            package = create_package(
                user,
                files={"app.js": "console.log('safe');\n"},
                manifest=REPORT_MANIFEST,
            )
            version = analyze_package(str(package.id))
            self.assertIsInstance(version, ExtensionVersion)

            report = Report.objects.filter(version=version).first()
            self.assertIsNotNone(report)
            self.assertTrue(report.file.name.lower().endswith(".pdf"))
            path = Path(report.file.path)
            self.assertTrue(path.exists())
            raw = path.read_bytes()
            self.assertTrue(raw.startswith(b"%PDF"))

            text = pdf_text(raw).lower()
            self.assertIn("cookies", text)
            self.assertTrue(b"/Producer" in raw or b"/Creator" in raw or "reportlab" in text)

    def test_generate_pdf_report_returns_saved_report(self):
        with tempfile.TemporaryDirectory() as tempdir, override_settings(
            MEDIA_ROOT=tempdir, BS_ANALYZE_SYNC=True
        ):
            user = create_user("report-generator", role="analyst")
            package = create_package(user, manifest=REPORT_MANIFEST)
            version = analyze_package(str(package.id))
            report = generate_pdf_report(version, generated_by=user)

            self.assertIsInstance(report, Report)
            self.assertEqual(report.generated_by, user)
            self.assertTrue(Path(report.file.path).read_bytes().startswith(b"%PDF"))
