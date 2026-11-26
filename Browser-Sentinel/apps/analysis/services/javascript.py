import re
from pathlib import Path, PurePosixPath

from .archive import ExtractedArchive
from .findings import make_finding

MAX_SCAN_BYTES = 2 * 1024 * 1024
SCAN_SUFFIXES = {".js", ".mjs", ".html", ".htm"}

RULES = [
    {
        "rule_id": "js.eval",
        "pattern": re.compile(r"\beval\s*\("),
        "category": "dynamic-code",
        "severity": "high",
        "title": "Direct eval call",
        "message": "The file contains a direct call to eval.",
        "explanation": "eval executes a string as JavaScript, so untrusted input can become executable code.",
        "recommendation": "Remove eval and use static parsing or explicit data structures for dynamic values.",
    },
    {
        "rule_id": "js.new_function",
        "pattern": re.compile(r"\bnew\s+Function\s*\("),
        "category": "dynamic-code",
        "severity": "high",
        "title": "Dynamic Function constructor",
        "message": "The file constructs a function from a string.",
        "explanation": "The Function constructor evaluates string input and behaves similarly to eval.",
        "recommendation": "Replace generated functions with predefined handlers that receive data as arguments.",
    },
    {
        "rule_id": "js.timer_string",
        "pattern": re.compile(r"\b(?:setTimeout|setInterval)\s*\(\s*[\"'`]"),
        "category": "dynamic-code",
        "severity": "high",
        "title": "Timer with string argument",
        "message": "setTimeout or setInterval is called with a string that may be evaluated as code.",
        "explanation": "String timer arguments can execute JavaScript dynamically in browser contexts.",
        "recommendation": "Pass a function reference to timers and move executable logic into packaged source files.",
    },
    {
        "rule_id": "js.document_write",
        "pattern": re.compile(r"\bdocument\s*\.\s*write(?:ln)?\s*\("),
        "category": "dom",
        "severity": "high",
        "title": "document.write usage",
        "message": "The file writes markup directly into the document stream.",
        "explanation": "document.write can inject untrusted markup or script into a page during parsing.",
        "recommendation": "Use DOM construction APIs and validated templates instead of document.write.",
    },
    {
        "rule_id": "js.innerHTML",
        "pattern": re.compile(r"\b(?:innerHTML|outerHTML)\s*="),
        "category": "dom",
        "severity": "high",
        "title": "HTML injection sink",
        "message": "The file assigns to innerHTML or outerHTML.",
        "explanation": "Assigning untrusted content to HTML sinks can introduce executable markup.",
        "recommendation": "Use textContent or sanitize HTML with a trusted sanitizer before assignment.",
    },
    {
        "rule_id": "js.insert_adjacent_html",
        "pattern": re.compile(r"\binsertAdjacentHTML\s*\("),
        "category": "dom",
        "severity": "high",
        "title": "insertAdjacentHTML usage",
        "message": "The file inserts markup into the DOM with insertAdjacentHTML.",
        "explanation": "insertAdjacentHTML parses arbitrary markup and can introduce executable content.",
        "recommendation": "Insert trusted sanitized markup or use text-based DOM nodes for untrusted values.",
    },
    {
        "rule_id": "js.fetch_remote",
        "pattern": re.compile(r"\bfetch\s*\(\s*[\"'`]\s*https?://[^\"'`\s)]+"),
        "category": "network",
        "severity": "medium",
        "title": "Remote fetch endpoint",
        "message": "The file fetches data from a remote http or https endpoint.",
        "explanation": "Remote endpoints can receive extension data or deliver changing content after review.",
        "recommendation": "Document each endpoint, use HTTPS, and send only the minimum required data.",
    },
    {
        "rule_id": "js.xhr_remote",
        "pattern": re.compile(
            r"\.open\s*\(\s*[\"'](?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)[\"']\s*,\s*[\"']\s*https?://[^\"'\s)]+",
            re.IGNORECASE,
        ),
        "category": "network",
        "severity": "medium",
        "title": "Remote XMLHttpRequest endpoint",
        "message": "The file opens an XMLHttpRequest to a remote http or https endpoint.",
        "explanation": "Remote endpoints can receive extension data or deliver changing content after review.",
        "recommendation": "Use explicit allowlisted endpoints and transmit only the minimum required data.",
    },
    {
        "rule_id": "js.external_script",
        "pattern": re.compile(r"<script\b[^>]*\bsrc\s*=\s*[\"'`]\s*https?://[^\"'`\s>]+", re.IGNORECASE),
        "category": "network",
        "severity": "high",
        "title": "External script reference",
        "message": "An HTML file references a script hosted on a remote endpoint.",
        "explanation": "Remote scripts can change after package review and execute with extension privileges.",
        "recommendation": "Bundle scripts locally and remove remote script references from extension pages.",
    },
    {
        "rule_id": "js.chrome_tabs_query",
        "pattern": re.compile(r"\bchrome\s*\.\s*tabs\s*\.\s*query\s*\("),
        "category": "browser-api",
        "severity": "medium",
        "title": "Chrome tabs query",
        "message": "The file queries browser tabs.",
        "explanation": "Tab queries can expose URLs and titles that describe the user's browsing activity.",
        "recommendation": "Query only the tab fields required for the feature and avoid persisting URLs.",
    },
    {
        "rule_id": "js.chrome_tabs_url",
        "pattern": re.compile(
            r"\b(?:tab|tabs|activeTab)\b[^\n]{0,100}\.\s*url\b|\bchrome\s*\.\s*tabs\s*\.\s*(?:get|getCurrent|update)\s*\([^)]*\burl\b"
        ),
        "category": "browser-api",
        "severity": "medium",
        "title": "Tab URL access",
        "message": "The file reads a browser tab URL.",
        "explanation": "Tab URLs are sensitive browsing activity indicators.",
        "recommendation": "Avoid reading tab URLs unless required and never send them to third-party endpoints.",
    },
    {
        "rule_id": "js.chrome_cookies",
        "pattern": re.compile(r"\bchrome\s*\.\s*cookies\s*\.\s*getAll\s*\("),
        "category": "browser-api",
        "severity": "high",
        "title": "Chrome cookie enumeration",
        "message": "The file enumerates browser cookies.",
        "explanation": "Cookie enumeration can expose session identifiers and authentication state.",
        "recommendation": "Restrict cookie queries to specific URLs and avoid exporting cookie values.",
    },
    {
        "rule_id": "js.chrome_webrequest",
        "pattern": re.compile(r"\bchrome\s*\.\s*webRequest\s*\.\s*on[A-Za-z]+\s*\.\s*addListener\s*\("),
        "category": "browser-api",
        "severity": "medium",
        "title": "WebRequest listener",
        "message": "The file registers a webRequest event listener.",
        "explanation": "WebRequest listeners can observe network activity across matching hosts.",
        "recommendation": "Limit listeners to specific hosts and prefer declarativeNetRequest where possible.",
    },
    {
        "rule_id": "js.chrome_scripting",
        "pattern": re.compile(r"\bchrome\s*\.\s*scripting\s*\.\s*executeScript\s*\("),
        "category": "browser-api",
        "severity": "medium",
        "title": "Script injection API",
        "message": "The file injects scripts into web pages.",
        "explanation": "Script injection can affect page behavior on hosts matching the extension's permissions.",
        "recommendation": "Inject only trusted packaged code and restrict target origins.",
    },
    {
        "rule_id": "js.chrome_downloads",
        "pattern": re.compile(r"\bchrome\s*\.\s*downloads\s*\.\s*download\s*\("),
        "category": "browser-api",
        "severity": "medium",
        "title": "Download API usage",
        "message": "The file initiates a browser download.",
        "explanation": "Downloads can introduce external content onto the user's device.",
        "recommendation": "Validate filenames and URLs before downloading and require user confirmation for opening files.",
    },
    {
        "rule_id": "js.clipboard",
        "pattern": re.compile(r"\bnavigator\s*\.\s*clipboard\s*\.\s*(?:readText|writeText)\s*\("),
        "category": "privacy",
        "severity": "medium",
        "title": "Clipboard API usage",
        "message": "The file reads from or writes to the system clipboard.",
        "explanation": "Clipboard access can expose content copied by the user.",
        "recommendation": "Limit clipboard reads to explicit user actions and avoid transmitting clipboard contents.",
    },
    {
        "rule_id": "js.window_open",
        "pattern": re.compile(r"\bwindow\s*\.\s*open\s*\("),
        "category": "browser-api",
        "severity": "low",
        "title": "window.open usage",
        "message": "The file opens a new browser window or tab.",
        "explanation": "window.open can be used for navigation or pop-up behavior.",
        "recommendation": "Open only expected URLs and avoid using pop-ups for unexpected navigation.",
    },
    {
        "rule_id": "js.location_href",
        "pattern": re.compile(r"\blocation\s*\.\s*href\s*=|\bwindow\s*\.\s*location\s*="),
        "category": "browser-api",
        "severity": "medium",
        "title": "Location assignment",
        "message": "The file assigns to the browser location.",
        "explanation": "Location assignment can navigate an extension page to an external URL.",
        "recommendation": "Validate navigation targets against an allowlist and avoid redirecting to untrusted endpoints.",
    },
    {
        "rule_id": "js.post_message",
        "pattern": re.compile(r"(?:\.|\b)postMessage\s*\("),
        "category": "browser-api",
        "severity": "low",
        "title": "postMessage usage",
        "message": "The file posts a message to another browsing context.",
        "explanation": "Message passing can carry data between pages, frames, and extension contexts.",
        "recommendation": "Validate message origins and schemas before processing received data.",
    },
    {
        "rule_id": "js.from_char_code",
        "pattern": re.compile(r"\bString\s*\.\s*fromCharCode\s*\("),
        "category": "obfuscation",
        "severity": "medium",
        "title": "String.fromCharCode obfuscation indicator",
        "message": "The file builds strings from numeric character codes.",
        "explanation": "Character-code construction can be used to hide string literals from static review.",
        "recommendation": "Use readable literals and document any encoding that is genuinely required.",
    },
    {
        "rule_id": "js.large_base64",
        "pattern": re.compile(r"\b[A-Za-z0-9+/]{200,}={0,2}\b"),
        "category": "obfuscation",
        "severity": "medium",
        "title": "Large base64 literal",
        "message": "The file contains a large base64-like literal.",
        "explanation": "Large encoded blobs can hide data or code from static review.",
        "recommendation": "Replace encoded blobs with inspectable data or document their purpose and contents.",
    },
    {
        "rule_id": "js.dynamic_import",
        "pattern": re.compile(r"\bimport\s*\(\s*(?![\"'`])[A-Za-z_$][\w$.]*\s*\)"),
        "category": "dynamic-code",
        "severity": "medium",
        "title": "Dynamic import with variable",
        "message": "The file imports a module path computed from a variable.",
        "explanation": "A computed module path can load code that is not visible in the package manifest.",
        "recommendation": "Use static imports or restrict computed paths to a fixed allowlist of packaged modules.",
    },
]


def _position(text, index):
    line = text.count("\n", 0, index) + 1
    last_newline = text.rfind("\n", 0, index)
    column = index - last_newline
    return line, column


def _evidence(text, match):
    line_start = text.rfind("\n", 0, match.start()) + 1
    line_end = text.find("\n", match.end())
    if line_end == -1:
        line_end = len(text)
    snippet = text[line_start:line_end].strip()
    if not snippet:
        snippet = match.group(0)
    return snippet[:400]


def _compile_rules(rules=None):
    if not rules:
        return RULES
    compiled = []
    for rule in rules:
        if not isinstance(rule, dict) or rule.get("enabled", True) is False:
            continue
        pattern = rule.get("pattern")
        if not pattern:
            continue
        try:
            compiled_pattern = re.compile(pattern)
        except (re.error, TypeError):
            continue
        message = str(rule.get("message") or rule.get("explanation") or "Static analysis rule matched.")
        severity = str(rule.get("severity") or "medium").lower()
        if severity not in {"critical", "high", "medium", "low", "info"}:
            severity = "medium"
        compiled.append(
            {
                "rule_id": str(rule.get("rule_id") or rule.get("id") or "js.custom"),
                "pattern": compiled_pattern,
                "category": str(rule.get("category") or "static"),
                "severity": severity,
                "title": str(rule.get("title") or message),
                "message": message,
                "explanation": str(rule.get("explanation") or message),
                "recommendation": str(rule.get("recommendation") or ""),
                "source": str(rule.get("source") or "rule-pack"),
            }
        )
    return compiled or RULES


def scan_javascript_files(root: Path, extracted: ExtractedArchive, rules=None) -> list[dict]:
    findings = []
    active_rules = _compile_rules(rules)
    for archive_file in extracted.files:
        suffix = PurePosixPath(archive_file.path.lower()).suffix
        if suffix not in SCAN_SUFFIXES:
            continue
        path = root / archive_file.path
        try:
            if path.stat().st_size > MAX_SCAN_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        for rule in active_rules:
            for match in rule["pattern"].finditer(text):
                line, column = _position(text, match.start())
                findings.append(
                    make_finding(
                        rule_id=rule["rule_id"],
                        category=rule["category"],
                        severity=rule["severity"],
                        title=rule["title"],
                        message=rule["message"],
                        explanation=rule["explanation"],
                        evidence=_evidence(text, match),
                        recommendation=rule["recommendation"],
                        path=archive_file.path,
                        line=line,
                        column=column,
                        source=rule.get("source", "custom"),
                    )
                )

    findings.sort(key=lambda item: (item["path"], item["line"] or 0, item["column"] or 0, item["rule_id"]))
    return findings
