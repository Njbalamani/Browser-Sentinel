import json
import re
from dataclasses import dataclass
from pathlib import Path

from .archive import ExtractedArchive
from .findings import make_finding


class ManifestError(Exception):
    pass


@dataclass
class ManifestResult:
    data: dict
    metadata: dict
    findings: list[dict]


URL_PATTERN = re.compile(r"(?i)https?://[^\s\"'<>)]+")
HOST_PATTERN = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://([^/]*)(/.*)?$")
BROAD_TLDS = {
    "com",
    "net",
    "org",
    "io",
    "co",
    "info",
    "biz",
    "dev",
    "app",
    "xyz",
}


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value]
    return [str(value)]


def _compact(value, limit=400):
    text = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _is_broad_pattern(pattern):
    value = str(pattern).strip().lower()
    if value in {"<all_urls>", "*://*/*", "*://*", "http://*/*", "https://*/*"}:
        return True
    match = HOST_PATTERN.match(value)
    if not match:
        return False
    host = match.group(2)
    if not host or host == "*":
        return True
    if host.startswith("*."):
        domain = host[2:]
        return "." not in domain or domain in BROAD_TLDS
    if host.endswith(".*"):
        return True
    return False


def _remote_value(value):
    return bool(URL_PATTERN.search(str(value or "")))


def _add(findings, rule_id, category, severity, title, message, evidence="", recommendation="", **extra):
    findings.append(
        make_finding(
            rule_id=rule_id,
            category=category,
            severity=severity,
            title=title,
            message=message,
            explanation=message,
            evidence=evidence,
            recommendation=recommendation,
            source="manifest",
            **extra,
        )
    )


def analyze_manifest(root: Path, extracted: ExtractedArchive) -> ManifestResult:
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file():
        raise ManifestError("Root-level manifest.json was not found")

    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError, UnicodeError) as exc:
        raise ManifestError("manifest.json is not valid JSON") from exc
    if not isinstance(data, dict):
        raise ManifestError("manifest.json must contain a JSON object")

    findings = []
    raw_version = data.get("manifest_version", 0)
    try:
        manifest_version = int(raw_version)
    except (TypeError, ValueError):
        manifest_version = 0

    permissions = _as_list(data.get("permissions"))
    host_permissions = _as_list(data.get("host_permissions"))
    if manifest_version == 2 and not host_permissions:
        host_permissions = _as_list(data.get("permissions"))

    configuration = {
        "content_security_policy": data.get("content_security_policy"),
        "background": data.get("background"),
        "web_accessible_resources": data.get("web_accessible_resources"),
        "externally_connectable": data.get("externally_connectable"),
        "content_scripts": data.get("content_scripts"),
    }

    if manifest_version == 2:
        _add(
            findings,
            "manifest.mv2_deprecated",
            "manifest",
            "high",
            "Manifest V2 extension",
            "Manifest V2 is deprecated by major browsers and may be rejected or removed.",
            evidence=f"manifest_version={manifest_version}",
            recommendation="Migrate the extension to Manifest V3 and replace blocking webRequest logic with declarativeNetRequest.",
        )
    elif manifest_version == 3:
        _add(
            findings,
            "manifest.mv3_detected",
            "manifest",
            "info",
            "Manifest V3 extension",
            "Manifest V3 is the current extension platform.",
            evidence=f"manifest_version={manifest_version}",
            recommendation="Keep the manifest aligned with the current Manifest V3 specification.",
        )
    else:
        _add(
            findings,
            "manifest.version_invalid",
            "manifest",
            "medium",
            "Unsupported manifest version",
            "The manifest version is missing or not recognized.",
            evidence=f"manifest_version={raw_version}",
            recommendation="Declare a supported manifest_version value in manifest.json.",
        )

    csp = configuration.get("content_security_policy")
    if isinstance(csp, dict):
        csp_text = " ".join(str(value) for value in csp.values())
    else:
        csp_text = str(csp or "")
    if csp_text:
        if _remote_value(csp_text):
            _add(
                findings,
                "manifest.csp_remote_script",
                "configuration",
                "high",
                "Remote sources in content security policy",
                "The content security policy allows remote script sources, which permits code to be loaded outside the packaged extension.",
                evidence=csp_text,
                recommendation="Remove remote script sources and bundle all executable code inside the extension package.",
            )
        if "unsafe-eval" in csp_text.lower():
            _add(
                findings,
                "manifest.csp_unsafe_eval",
                "configuration",
                "high",
                "unsafe-eval in content security policy",
                "The content security policy allows eval-style execution.",
                evidence=csp_text,
                recommendation="Remove unsafe-eval and refactor dynamic code into static packaged logic.",
            )
        if "unsafe-inline" in csp_text.lower():
            _add(
                findings,
                "manifest.csp_unsafe_inline",
                "configuration",
                "medium",
                "unsafe-inline in content security policy",
                "The content security policy allows inline script execution.",
                evidence=csp_text,
                recommendation="Move inline scripts into packaged files and remove unsafe-inline.",
            )

    background = configuration.get("background")
    if isinstance(background, dict):
        background_scripts = _as_list(background.get("scripts"))
        service_worker = background.get("service_worker")
        background_page = background.get("page")
    else:
        background_scripts = []
        service_worker = None
        background_page = None
    if background_scripts or service_worker or background_page:
        background_values = {
            "scripts": background_scripts,
            "service_worker": service_worker,
            "page": background_page,
        }
        background_evidence = _compact(background_values)
        if any(_remote_value(value) for value in background_scripts + [service_worker, background_page]):
            _add(
                findings,
                "manifest.background_remote",
                "configuration",
                "high",
                "Remote background entry point",
                "A background entry point references a remote http or https resource.",
                evidence=background_evidence,
                recommendation="Package background scripts locally and avoid loading executable code from remote URLs.",
            )
        else:
            _add(
                findings,
                "manifest.background_entry",
                "configuration",
                "info",
                "Background entry point declared",
                "The extension declares a background execution context.",
                evidence=background_evidence,
                recommendation="Review the background entry point for least-privilege behavior and minimal host access.",
            )

    web_accessible = configuration.get("web_accessible_resources")
    if web_accessible:
        web_accessible_text = _compact(web_accessible)
        resources = []
        entries = web_accessible if isinstance(web_accessible, list) else [web_accessible]
        for entry in entries:
            if isinstance(entry, dict):
                resources.extend(_as_list(entry.get("resources")))
            else:
                resources.append(str(entry))
        exposed = any(str(item).strip() in {"*", "**/*"} for item in resources)
        severity = "medium" if exposed else "info"
        _add(
            findings,
            "manifest.web_accessible_resources",
            "configuration",
            severity,
            "Web-accessible resources declared",
            "The extension exposes packaged resources to web pages or other extensions.",
            evidence=web_accessible_text,
            recommendation="Expose only the specific resources required by the extension and restrict matches to trusted origins."
            if exposed
            else "Keep web-accessible resources narrow and review them for sensitive data exposure.",
        )

    externally_connectable = configuration.get("externally_connectable")
    external_matches = []
    if externally_connectable:
        external_text = _compact(externally_connectable)
        if isinstance(externally_connectable, dict):
            external_matches = _as_list(externally_connectable.get("matches"))
        broad_external = any(_is_broad_pattern(pattern) for pattern in external_matches)
        _add(
            findings,
            "manifest.externally_connectable",
            "configuration",
            "medium" if broad_external else "info",
            "External connections declared",
            "The extension can accept messages from external web pages or extensions.",
            evidence=external_text,
            recommendation="Restrict externally_connectable matches to explicit trusted origins and extension IDs."
            if broad_external
            else "Review external messaging handlers and validate all incoming messages.",
        )

    content_scripts = configuration.get("content_scripts")
    content_matches = []
    content_scripts_text = ""
    if content_scripts:
        entries = content_scripts if isinstance(content_scripts, list) else [content_scripts]
        content_scripts_text = _compact(entries)
        scripts = []
        for entry in entries:
            if isinstance(entry, dict):
                content_matches.extend(_as_list(entry.get("matches")))
                scripts.extend(_as_list(entry.get("js")))
        if any(_remote_value(script) for script in scripts):
            _add(
                findings,
                "manifest.content_script_remote",
                "configuration",
                "high",
                "Remote content script reference",
                "A content script entry references a remote http or https resource.",
                evidence=content_scripts_text,
                recommendation="Bundle content scripts locally instead of loading them from remote URLs.",
            )
        else:
            _add(
                findings,
                "manifest.content_scripts",
                "configuration",
                "info",
                "Content scripts declared",
                "The extension injects scripts into matching web pages.",
                evidence=content_scripts_text,
                recommendation="Limit content script matches and injected files to the pages that require them.",
            )

    all_patterns = []
    for pattern in host_permissions + content_matches + external_matches:
        if pattern not in all_patterns:
            all_patterns.append(pattern)
    broad_patterns = [pattern for pattern in all_patterns if _is_broad_pattern(pattern)]
    if broad_patterns:
        _add(
            findings,
            "manifest.broad_matches",
            "host-access",
            "high",
            "Broad URL match patterns",
            "The manifest requests broad access to many websites.",
            evidence=", ".join(broad_patterns),
            recommendation="Replace broad match patterns with the narrowest specific origins required for each feature.",
        )

    sensitive_permissions = {
        "cookies",
        "webRequest",
        "webRequestBlocking",
        "tabs",
        "scripting",
        "history",
        "downloads",
        "downloads.open",
        "geolocation",
        "clipboardRead",
        "nativeMessaging",
    }
    matched_sensitive = sorted(
        str(item) for item in permissions if str(item) in sensitive_permissions
    )
    if broad_patterns and matched_sensitive:
        _add(
            findings,
            "manifest.broad_host_with_sensitive_permission",
            "risky-combination",
            "high",
            "Broad host access combined with sensitive permissions",
            "Broad host access combined with sensitive permissions such as cookies can expose browsing activity or site data across many origins.",
            evidence=f"permissions: {', '.join(matched_sensitive)}; host_permissions: {', '.join(broad_patterns)}",
            recommendation="Restrict host access to specific origins and confirm each sensitive permission is required for a documented feature.",
        )
    if broad_patterns and content_matches and matched_sensitive:
        _add(
            findings,
            "manifest.broad_content_script_with_sensitive_permission",
            "risky-combination",
            "medium",
            "Broad content script injection with sensitive permissions",
            "Content scripts on broad URL patterns combined with sensitive browser APIs increase the amount of page and browser data reachable by the extension.",
            evidence=f"content_scripts: {', '.join(sorted(set(content_matches))[:5])}; permissions: {', '.join(matched_sensitive)}",
            recommendation="Limit content script matches to the narrowest pages needed and review data sent back to the extension.",
        )

    if "webRequestBlocking" in permissions and manifest_version == 3:
        _add(
            findings,
            "manifest.webrequestblocking_mv3",
            "compatibility",
            "high",
            "webRequestBlocking is incompatible with Manifest V3",
            "Manifest V3 does not support blocking webRequest listeners in extension service workers.",
            evidence="manifest_version=3, permission=webRequestBlocking",
            recommendation="Migrate blocking request handling to declarativeNetRequest rules.",
        )

    metadata = {
        "name": str(data.get("name") or "Unknown extension"),
        "version": str(data.get("version") or "0.0.0"),
        "description": str(data.get("description") or ""),
        "manifest_version": manifest_version,
        "permissions": permissions,
        "host_permissions": host_permissions,
        "configuration": configuration,
    }

    return ManifestResult(data=data, metadata=metadata, findings=findings)
