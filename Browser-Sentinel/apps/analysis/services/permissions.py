import re

from .findings import make_finding

PERMISSION_SEVERITY = {
    "tabs": "medium",
    "cookies": "high",
    "storage": "low",
    "webRequest": "medium",
    "webRequestBlocking": "high",
    "scripting": "medium",
    "activeTab": "low",
    "downloads": "medium",
    "downloads.open": "high",
    "history": "high",
    "bookmarks": "medium",
    "geolocation": "high",
    "identity": "medium",
    "management": "high",
    "proxy": "high",
    "debuggee": "critical",
    "nativeMessaging": "critical",
    "unlimitedStorage": "low",
    "clipboardRead": "high",
    "clipboardWrite": "low",
    "desktopCapture": "high",
    "system.display": "low",
    "identity.email": "medium",
    "alarms": "low",
    "contextMenus": "info",
    "notifications": "info",
    "pageCapture": "high",
    "sessions": "medium",
    "tabCapture": "high",
    "topSites": "medium",
    "webNavigation": "medium",
    "webRequestFilterResponseHeader": "high",
    "declarativeNetRequest": "medium",
    "declarativeNetRequestFeedback": "medium",
    "offscreen": "low",
}

PERMISSION_EXPLANATIONS = {
    "tabs": "Grants access to tab metadata such as URLs, titles, and favicons, which can reveal browsing activity.",
    "cookies": "Grants access to browser cookies for matching sites, including session identifiers when not restricted.",
    "storage": "Allows the extension to store data in the browser using the extension storage API.",
    "webRequest": "Allows observation of network requests and responses, which can expose browsing behavior.",
    "webRequestBlocking": "Allows blocking or modifying requests in Manifest V2; it is not supported for blocking use in Manifest V3.",
    "scripting": "Allows injection of scripts and CSS into pages for which the extension has access.",
    "activeTab": "Grants temporary access to the currently active tab after an explicit user action.",
    "downloads": "Allows the extension to initiate, monitor, and manage downloads.",
    "downloads.open": "Allows downloaded files to be opened, which can lead to execution of downloaded content.",
    "history": "Grants access to the user's browsing history.",
    "bookmarks": "Grants access to the user's bookmarks and folder structure.",
    "geolocation": "Allows retrieval of the user's approximate physical location with user consent.",
    "identity": "Allows use of browser identity APIs for sign-in and access tokens.",
    "management": "Allows listing, enabling, disabling, and uninstalling other extensions.",
    "proxy": "Allows configuration of browser proxy settings, which can affect all network traffic.",
    "debuggee": "Allows attachment to browser debugging targets and inspection or control of pages.",
    "nativeMessaging": "Allows communication with native applications installed outside the browser sandbox.",
    "unlimitedStorage": "Removes normal quota limits for extension storage.",
    "clipboardRead": "Allows reading content from the system clipboard.",
    "clipboardWrite": "Allows writing content to the system clipboard.",
    "desktopCapture": "Allows capture of screen, window, or tab content.",
    "system.display": "Allows reading display information such as resolution and available displays.",
    "identity.email": "Allows access to the signed-in user's email address through identity APIs.",
    "alarms": "Allows scheduling periodic or delayed background tasks.",
    "contextMenus": "Allows adding items to browser context menus.",
    "notifications": "Allows displaying system notifications to the user.",
    "pageCapture": "Allows saving complete web pages, including page resources.",
    "sessions": "Allows access to recently closed tabs and windows.",
    "tabCapture": "Allows capture of tab media streams.",
    "topSites": "Allows access to the user's most visited sites.",
    "webNavigation": "Allows observation of navigation events across frames.",
    "webRequestFilterResponseHeader": "Allows filtering or removing response headers through webRequest events.",
    "declarativeNetRequest": "Allows declarative rules that block or modify network requests.",
    "declarativeNetRequestFeedback": "Allows matching information about declarative network request rules.",
    "offscreen": "Allows creation of offscreen documents for background DOM work.",
}

PERMISSION_RECOMMENDATIONS = {
    "tabs": "Use tab identifiers without reading URLs unless the feature requires them, and mask URLs in stored data.",
    "cookies": "Restrict cookie access to specific hosts and avoid transmitting cookie values off-device.",
    "storage": "Store only the minimum data needed and avoid storing credentials or sensitive identifiers.",
    "webRequest": "Prefer declarativeNetRequest and limit observed hosts to specific origins.",
    "webRequestBlocking": "Use declarativeNetRequest for blocking behavior and remove this permission when migrating to Manifest V3.",
    "scripting": "Inject scripts only into explicitly trusted origins and validate all injected inputs.",
    "activeTab": "Keep access tied to a clear user gesture and avoid persisting tab contents.",
    "downloads": "Confirm download targets and filenames before initiating a download.",
    "downloads.open": "Avoid opening downloaded files automatically and require explicit user confirmation.",
    "history": "Remove this permission unless history access is essential and explain its use to users.",
    "bookmarks": "Limit bookmark access to the operations required by the feature.",
    "geolocation": "Request location only after a clear user action and avoid transmitting it to third parties.",
    "identity": "Request the narrowest scopes and validate tokens locally without logging them.",
    "management": "Avoid management access unless the extension explicitly manages other extensions.",
    "proxy": "Require explicit configuration and show a clear indicator when proxy rules are active.",
    "debuggee": "Remove debuggee access from production builds where possible and restrict attachment targets.",
    "nativeMessaging": "Validate the native host identity and all message payloads before processing them.",
    "unlimitedStorage": "Avoid storing large datasets and set application-level retention limits.",
    "clipboardRead": "Read the clipboard only after an explicit user action and avoid uploading clipboard contents.",
    "clipboardWrite": "Write only user-approved content to the clipboard.",
    "desktopCapture": "Require explicit user consent for each capture session.",
    "system.display": "Use display metadata only when required for layout decisions.",
    "identity.email": "Request only the minimum identity scope and avoid logging email addresses.",
    "alarms": "Use the minimum alarm frequency needed and cancel alarms that are no longer used.",
    "contextMenus": "Keep menu handlers small and validate the context before acting.",
    "notifications": "Avoid sensitive content in notification bodies.",
    "pageCapture": "Limit capture to user-selected pages and avoid storing captured pages remotely.",
    "sessions": "Avoid exposing recently closed tab URLs to third parties.",
    "tabCapture": "Require explicit user consent before capturing tab media.",
    "topSites": "Avoid exposing most-visited sites outside the extension.",
    "webNavigation": "Limit navigation observation to the hosts required by the feature.",
    "webRequestFilterResponseHeader": "Limit filtering to specific headers and origins, and document why each header is changed.",
    "declarativeNetRequest": "Scope rules to the narrowest hosts and document each modification.",
    "declarativeNetRequestFeedback": "Limit rule feedback collection and avoid exposing URLs in telemetry.",
    "offscreen": "Use offscreen documents only for DOM-dependent work and close them when finished.",
}

SENSITIVE_DOMAINS = (
    "google.com",
    "googleapis.com",
    "facebook.com",
    "instagram.com",
    "twitter.com",
    "x.com",
    "linkedin.com",
    "github.com",
    "microsoft.com",
    "outlook.com",
    "live.com",
    "apple.com",
    "icloud.com",
    "amazon.com",
    "paypal.com",
    "stripe.com",
    "dropbox.com",
)

BROAD_TLDS = {"com", "net", "org", "io", "co", "info", "biz", "dev", "app", "xyz"}
HOST_PATTERN = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://([^/]*)(/.*)?$")


def explain_permission(permission: str) -> str:
    key = str(permission or "").strip()
    return PERMISSION_EXPLANATIONS.get(key, "This permission grants the extension additional browser capability that should be justified by its features.")


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value]
    return [str(value)]


def _is_host_pattern(value):
    text = str(value).strip().lower()
    return text == "<all_urls>" or "://" in text


def _host_of(pattern):
    match = HOST_PATTERN.match(str(pattern).strip().lower())
    return match.group(2) if match else ""


def _is_broad_pattern(pattern):
    value = str(pattern).strip().lower()
    if value in {"<all_urls>", "*://*/*", "*://*"}:
        return True
    host = _host_of(value)
    if not host or host == "*":
        return True
    if host.startswith("*."):
        domain = host[2:]
        return "." not in domain or domain in BROAD_TLDS
    if host.endswith(".*"):
        return True
    return False


def _is_sensitive_pattern(pattern):
    host = _host_of(pattern)
    cleaned = host.lstrip("*.").strip()
    return bool(cleaned) and any(domain in cleaned for domain in SENSITIVE_DOMAINS)


def _finding(rule_id, category, severity, title, message, explanation, evidence, recommendation, **extra):
    return make_finding(
        rule_id=rule_id,
        category=category,
        severity=severity,
        title=title,
        message=message,
        explanation=explanation,
        evidence=evidence,
        recommendation=recommendation,
        source="permissions",
        **extra,
    )


def analyze_permissions(permissions, host_permissions, manifest_version) -> list[dict]:
    findings = []
    declared = []
    for value in _as_list(permissions) + _as_list(host_permissions):
        if value and value not in declared:
            declared.append(value)

    host_patterns = []
    try:
        version = int(manifest_version)
    except (TypeError, ValueError):
        version = 0

    for value in declared:
        if _is_host_pattern(value):
            if value not in host_patterns:
                host_patterns.append(value)
            continue
        key = value.strip()
        if key in PERMISSION_SEVERITY:
            severity = PERMISSION_SEVERITY[key]
            findings.append(
                _finding(
                    rule_id=f"permission.{key.replace('.', '_')}",
                    category="permissions",
                    severity=severity,
                    title=f"{key} permission requested",
                    message=f"The extension requests the {key} permission.",
                    explanation=explain_permission(key),
                    evidence=key,
                    recommendation=PERMISSION_RECOMMENDATIONS.get(
                        key,
                        "Confirm that this permission is required and restrict it to the narrowest practical scope.",
                    ),
                    permission=key,
                )
            )
        else:
            findings.append(
                _finding(
                    rule_id="permission.custom",
                    category="permissions",
                    severity="info",
                    title="Additional permission requested",
                    message=f"The extension requests the {key} permission.",
                    explanation=explain_permission(key),
                    evidence=key,
                    recommendation="Review this permission against the documented behavior of the extension.",
                    permission=key,
                )
            )

    if version == 3 and "webRequestBlocking" in declared:
        findings.append(
            _finding(
                rule_id="permission.webrequestblocking_mv3",
                category="compatibility",
                severity="high",
                title="webRequestBlocking is not supported for Manifest V3",
                message="The extension combines Manifest V3 with the webRequestBlocking permission.",
                explanation="Manifest V3 service workers cannot use blocking webRequest listeners.",
                evidence="manifest_version=3, permission=webRequestBlocking",
                recommendation="Migrate request blocking to declarativeNetRequest rules.",
                permission="webRequestBlocking",
            )
        )

    for pattern in host_patterns:
        normalized = pattern.strip().lower()
        sensitive = _is_sensitive_pattern(pattern)
        broad = _is_broad_pattern(pattern)
        if normalized in {"<all_urls>", "*://*/*"}:
            severity = "critical"
        elif broad:
            severity = "high" if normalized not in {"*://*.com/*"} else "medium"
        elif sensitive:
            severity = "high"
        else:
            severity = "info"

        if normalized in {"<all_urls>", "*://*/*"}:
            explanation = "This pattern grants access to all URL schemes and hosts the browser can reach."
        elif broad:
            explanation = "This wildcard pattern grants access to a broad set of hosts."
        elif sensitive:
            explanation = "This pattern matches a domain associated with identity, communication, or commonly visited services."
        else:
            explanation = "This pattern grants access to a specific host or origin."

        if normalized in {"<all_urls>", "*://*/*"}:
            recommendation = "Replace the all-URLs pattern with explicit origins required by each feature."
        elif broad:
            recommendation = "Replace the wildcard host with explicit origins and document why each origin is needed."
        elif sensitive:
            recommendation = "Confirm that access to this service is essential and avoid collecting data from it unnecessarily."
        else:
            recommendation = "Confirm that this origin is required and remove it when the feature is retired."

        findings.append(
            _finding(
                rule_id="host.access",
                category="host_permissions",
                severity=severity,
                title=f"Host access requested: {pattern}",
                message=f"The extension requests access to {pattern}.",
                explanation=explanation,
                evidence=pattern,
                recommendation=recommendation,
                permission=pattern,
            )
        )

    return findings
