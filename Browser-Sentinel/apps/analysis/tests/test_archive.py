import hashlib
import tempfile
from pathlib import Path

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings

from apps.analysis.services.archive import ArchiveValidationError, extract_archive
from apps.analysis.tests.factories import (
    extracted_paths,
    make_zip_bytes,
    read_extracted,
    uploaded_zip,
)


class ExtractArchiveTests(TestCase):
    def test_valid_archive_extracts_and_computes_sha256(self):
        files = {
            "manifest.json": '{"manifest_version": 3, "name": "Safe"}',
            "app.js": "console.log('ok');\n",
        }
        payload = make_zip_bytes(files)
        uploaded = uploaded_zip("safe.zip", files)

        with tempfile.TemporaryDirectory() as tempdir:
            extracted = extract_archive(uploaded, destination=Path(tempdir))
            self.assertEqual(extracted.sha256, hashlib.sha256(payload).hexdigest())
            self.assertEqual(len(extracted.sha256), 64)
            self.assertEqual(extracted.size_bytes, len(payload))
            self.assertTrue(extracted.root.exists())
            paths = extracted_paths(extracted)
            self.assertTrue(any(path.endswith("manifest.json") for path in paths))
            self.assertTrue(any(path.endswith("app.js") for path in paths))
            self.assertIn("console.log", read_extracted(extracted, "app.js"))

    def test_path_traversal_entry_is_rejected(self):
        with tempfile.TemporaryDirectory() as tempdir:
            with self.assertRaises(ArchiveValidationError):
                extract_archive(
                    uploaded_zip("evil.zip", {"../evil.js": "var x = 1;\n"}),
                    destination=Path(tempdir),
                )

    def test_absolute_path_entry_is_rejected(self):
        with tempfile.TemporaryDirectory() as tempdir:
            with self.assertRaises(ArchiveValidationError):
                extract_archive(
                    uploaded_zip("evil.zip", {"/etc/passwd": "root:x:0:0\n"}),
                    destination=Path(tempdir),
                )

    def test_malformed_archive_is_rejected(self):
        uploaded = SimpleUploadedFile(
            "broken.zip", b"this is not a zip archive", content_type="application/zip"
        )
        with tempfile.TemporaryDirectory() as tempdir:
            with self.assertRaises(ArchiveValidationError):
                extract_archive(uploaded, destination=Path(tempdir))

    def test_oversized_uncompressed_content_is_rejected(self):
        files = {"big.txt": "A" * 200_000}
        with override_settings(BS_MAX_UNCOMPRESSED_MB=0):
            with tempfile.TemporaryDirectory() as tempdir:
                with self.assertRaises(ArchiveValidationError):
                    extract_archive(
                        uploaded_zip("huge.zip", files),
                        destination=Path(tempdir),
                    )
