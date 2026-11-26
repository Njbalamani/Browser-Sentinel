import hashlib
import os
import re
import shutil
import stat
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from django.conf import settings


@dataclass
class ArchiveFile:
    path: str
    size: int
    sha256: str
    kind: str


@dataclass
class ExtractedArchive:
    root: Path
    files: list[ArchiveFile]
    sha256: str
    size_bytes: int


class ArchiveValidationError(Exception):
    pass


DANGEROUS_EXTENSIONS = {
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".msi",
    ".scr",
    ".com",
    ".pif",
    ".cpl",
    ".jar",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
}

DRIVE_PATTERN = re.compile(r"^[A-Za-z]:")
CHUNK_SIZE = 1024 * 1024


def _setting(name, default):
    return getattr(settings, name, default)


def _kind_for(path):
    normalized = path.replace("\\", "/").lower()
    suffix = PurePosixPath(normalized).suffix
    if normalized == "manifest.json":
        return "manifest"
    if suffix in {".js", ".mjs"}:
        return "javascript"
    if suffix in {".html", ".htm"}:
        return "html"
    if suffix == ".json":
        return "json"
    if suffix == ".py":
        return "python"
    return "other"


def _safe_relative_path(raw_name):
    if not raw_name or "\x00" in raw_name or "\\" in raw_name:
        raise ArchiveValidationError("Archive contains an unsafe path")
    if raw_name.startswith("/") or DRIVE_PATTERN.match(raw_name):
        raise ArchiveValidationError("Archive contains an absolute path")
    parts = PurePosixPath(raw_name).parts
    if not parts or any(part in {"..", ""} for part in parts):
        raise ArchiveValidationError("Archive contains an unsafe path")
    if any(":" in part for part in parts):
        raise ArchiveValidationError("Archive contains an unsafe path")
    return Path(*parts)


def _is_within(root, target):
    try:
        return os.path.commonpath([str(root), str(target)]) == str(root)
    except ValueError:
        return False


def _check_collisions(paths):
    normalized = {}
    for path in paths:
        key = path.as_posix().lower()
        if key in normalized:
            raise ArchiveValidationError("Archive contains duplicate paths")
        normalized[key] = path
    for path in paths:
        parts = path.parts
        for other in paths:
            if other != path and len(other.parts) > len(parts):
                if other.parts[: len(parts)] == parts:
                    raise ArchiveValidationError("Archive contains conflicting paths")


def _hash_stream(stream):
    digest = hashlib.sha256()
    total = 0
    while True:
        chunk = stream.read(CHUNK_SIZE)
        if not chunk:
            break
        if isinstance(chunk, str):
            chunk = chunk.encode("utf-8")
        digest.update(chunk)
        total += len(chunk)
    return digest.hexdigest(), total


def extract_archive(uploaded_file, destination=None):
    uploaded_name = str(getattr(uploaded_file, "name", "") or "")
    if Path(uploaded_name).suffix.lower() != ".zip":
        raise ArchiveValidationError("Only .zip archives are supported")

    if hasattr(uploaded_file, "seek"):
        uploaded_file.seek(0)
    archive_hash, archive_size = _hash_stream(uploaded_file)
    if hasattr(uploaded_file, "seek"):
        uploaded_file.seek(0)

    created_temp = destination is None
    root = Path(tempfile.mkdtemp(prefix="browsersentinel-")) if created_temp else Path(destination)
    try:
        root.mkdir(parents=True, exist_ok=True)
        resolved_root = root.resolve()

        max_files = int(_setting("BS_MAX_FILES", 500))
        max_bytes = int(_setting("BS_MAX_UNCOMPRESSED_MB", 100)) * 1024 * 1024
        max_ratio = int(_setting("BS_MAX_COMPRESSION_RATIO", 200))

        try:
            zip_file = zipfile.ZipFile(uploaded_file)
        except (zipfile.BadZipFile, OSError, ValueError) as exc:
            raise ArchiveValidationError("Invalid or corrupt zip archive") from exc

        with zip_file:
            members = [info for info in zip_file.infolist() if not info.is_dir()]
            if len(members) > max_files:
                raise ArchiveValidationError("Archive contains too many files")

            prepared = []
            for info in members:
                if info.flag_bits & 0x1:
                    raise ArchiveValidationError("Encrypted archive entries are not supported")
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode):
                    raise ArchiveValidationError("Symlinks are not allowed in archives")
                relative = _safe_relative_path(info.filename)
                if relative.suffix.lower() in DANGEROUS_EXTENSIONS:
                    raise ArchiveValidationError("Archive contains a disallowed file type")
                if info.file_size > max_bytes:
                    raise ArchiveValidationError("Archive member exceeds the size limit")
                if info.compress_size == 0 and info.file_size > 0:
                    raise ArchiveValidationError("Archive member has an invalid compressed size")
                if info.compress_size > 0:
                    ratio = info.file_size / info.compress_size
                    if ratio > max_ratio:
                        raise ArchiveValidationError("Archive member has an excessive compression ratio")
                target = (resolved_root / relative).resolve()
                if target == resolved_root or not _is_within(resolved_root, target):
                    raise ArchiveValidationError("Archive member escapes the extraction root")
                prepared.append((info, relative, target))

            _check_collisions([relative for _, relative, _ in prepared])

            files = []
            cumulative = 0
            for info, relative, target in prepared:
                cumulative += info.file_size
                if cumulative > max_bytes:
                    raise ArchiveValidationError("Archive exceeds the cumulative size limit")
                if target.exists() and target.is_dir():
                    raise ArchiveValidationError("Archive path conflicts with an existing directory")
                target.parent.mkdir(parents=True, exist_ok=True)
                try:
                    with zip_file.open(info) as source, target.open("wb") as destination_file:
                        shutil.copyfileobj(source, destination_file, CHUNK_SIZE)
                except (zipfile.BadZipFile, RuntimeError, OSError, EOFError) as exc:
                    raise ArchiveValidationError("Unable to extract archive member") from exc
                with target.open("rb") as extracted_file:
                    file_hash, _ = _hash_stream(extracted_file)
                files.append(
                    ArchiveFile(
                        path=relative.as_posix(),
                        size=target.stat().st_size,
                        sha256=file_hash,
                        kind=_kind_for(relative.as_posix()),
                    )
                )

        return ExtractedArchive(
            root=resolved_root,
            files=files,
            sha256=archive_hash,
            size_bytes=archive_size,
        )
    except Exception:
        if created_temp:
            shutil.rmtree(root, ignore_errors=True)
        raise


def validate_archive(uploaded_file) -> ExtractedArchive:
    return extract_archive(uploaded_file)
