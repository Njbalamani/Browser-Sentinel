import hashlib
import io
import json
import zipfile
from pathlib import Path

from django.core.files.uploadedfile import SimpleUploadedFile

from apps.analysis.models import ExtensionPackage, Organization, User

FIXED_ZIP_TIME = (1980, 1, 1, 0, 0, 0)

SAFE_MANIFEST = {
    "manifest_version": 3,
    "name": "Safe Tools",
    "version": "1.0.0",
    "description": "A minimal extension used by tests.",
    "permissions": ["storage"],
    "host_permissions": [],
    "action": {"default_popup": "popup.html"},
}

SAFE_FILES = {
    "popup.html": "<!doctype html><html><body><p>Safe</p></body></html>",
    "app.js": "console.log('BrowserSentinel test extension');\n",
}

REQUIRED_FINDING_KEYS = {
    "rule_id",
    "category",
    "severity",
    "title",
    "message",
    "explanation",
    "evidence",
    "recommendation",
    "path",
    "line",
    "column",
    "source",
}


def make_zip_bytes(files: dict[str, str | bytes], manifest: dict | None = None) -> bytes:
    entries = dict(files or {})
    if manifest is not None:
        entries.pop("manifest.json", None)
        entries["manifest.json"] = json.dumps(manifest, indent=2)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in entries.items():
            if isinstance(content, str):
                content = content.encode("utf-8")
            info = zipfile.ZipInfo(name, date_time=FIXED_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, content)
    return buffer.getvalue()


def uploaded_zip(name, files, manifest=None) -> SimpleUploadedFile:
    return SimpleUploadedFile(
        name,
        make_zip_bytes(files, manifest),
        content_type="application/zip",
    )


def create_user(username, role="viewer", organization=None):
    org = organization
    if org is None:
        slug = f"{username}-org"
        org, _ = Organization.objects.get_or_create(name=slug, defaults={"slug": slug})
    return User.objects.create_user(
        username=username,
        password="TestPass123!",
        organization=org,
        role=role,
    )


def create_package(user, files=None, manifest=None):
    if files is None and manifest is None:
        files = SAFE_FILES
        manifest = SAFE_MANIFEST
    payload = make_zip_bytes(files or {}, manifest)
    return ExtensionPackage.objects.create(
        organization=user.organization,
        uploaded_by=user,
        original_name="sample.zip",
        file=SimpleUploadedFile("sample.zip", payload, content_type="application/zip"),
        sha256=hashlib.sha256(payload).hexdigest(),
        size_bytes=len(payload),
    )


def finding_text(finding):
    return " ".join(str(value) for value in finding.values() if value is not None)


def entry_path(entry):
    for attribute in ("path", "relative_path", "name", "filename"):
        value = getattr(entry, attribute, None)
        if value:
            return str(value)
    return ""


def extracted_paths(extracted):
    return [entry_path(entry) for entry in extracted.files]


def read_extracted(extracted, suffix):
    for entry in extracted.files:
        value = entry_path(entry)
        if value.endswith(suffix):
            candidate = Path(value)
            if not candidate.is_absolute():
                candidate = extracted.root / candidate
            return candidate.read_text(encoding="utf-8")
    raise AssertionError(f"No extracted file matches {suffix}")
