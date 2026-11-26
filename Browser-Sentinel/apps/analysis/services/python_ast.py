import ast
from pathlib import Path, PurePosixPath

from .archive import ExtractedArchive
from .findings import make_finding

MAX_SCAN_BYTES = 2 * 1024 * 1024

CALL_RULES = {
    "eval": {
        "rule_id": "python.eval",
        "category": "dynamic-code",
        "severity": "high",
        "title": "Python eval call",
        "message": "The file calls eval on a Python expression.",
        "explanation": "eval executes Python expressions and can execute untrusted input.",
        "recommendation": "Remove eval and parse expected values with ast.literal_eval or explicit validation.",
    },
    "exec": {
        "rule_id": "python.exec",
        "category": "dynamic-code",
        "severity": "high",
        "title": "Python exec call",
        "message": "The file calls exec on Python source.",
        "explanation": "exec compiles and executes Python source at runtime.",
        "recommendation": "Replace exec with static functions that receive validated data.",
    },
    "compile": {
        "rule_id": "python.compile",
        "category": "dynamic-code",
        "severity": "medium",
        "title": "Python compile call",
        "message": "The file compiles Python source dynamically.",
        "explanation": "Dynamic compilation can be paired with eval or exec to execute generated code.",
        "recommendation": "Avoid compiling runtime source and use trusted packaged code instead.",
    },
    "__import__": {
        "rule_id": "python.dynamic_import",
        "category": "dynamic-code",
        "severity": "medium",
        "title": "Dynamic module import",
        "message": "The file imports a module from a computed name.",
        "explanation": "Computed imports can load modules that are not visible in static dependency lists.",
        "recommendation": "Use explicit imports or restrict computed module names to a fixed allowlist.",
    },
    "os.system": {
        "rule_id": "python.os_system",
        "category": "command-execution",
        "severity": "high",
        "title": "Shell command execution",
        "message": "The file passes a command to the operating system shell.",
        "explanation": "os.system executes shell commands and is vulnerable to command injection with untrusted input.",
        "recommendation": "Use subprocess with an argument list and shell=False, and validate all inputs.",
    },
    "subprocess.run": {
        "rule_id": "python.subprocess",
        "category": "command-execution",
        "severity": "medium",
        "title": "Subprocess invocation",
        "message": "The file starts an external process with subprocess.run.",
        "explanation": "External process execution can be dangerous when command arguments contain untrusted data.",
        "recommendation": "Pass arguments as a list, set shell=False, and validate executable paths.",
    },
    "subprocess.Popen": {
        "rule_id": "python.subprocess",
        "category": "command-execution",
        "severity": "medium",
        "title": "Subprocess invocation",
        "message": "The file starts an external process with subprocess.Popen.",
        "explanation": "External process execution can be dangerous when command arguments contain untrusted data.",
        "recommendation": "Pass arguments as a list, set shell=False, and validate executable paths.",
    },
    "subprocess.call": {
        "rule_id": "python.subprocess",
        "category": "command-execution",
        "severity": "medium",
        "title": "Subprocess invocation",
        "message": "The file starts an external process with subprocess.call.",
        "explanation": "External process execution can be dangerous when command arguments contain untrusted data.",
        "recommendation": "Pass arguments as a list, set shell=False, and validate executable paths.",
    },
    "subprocess.check_output": {
        "rule_id": "python.subprocess",
        "category": "command-execution",
        "severity": "medium",
        "title": "Subprocess invocation",
        "message": "The file starts an external process with subprocess.check_output.",
        "explanation": "External process execution can be dangerous when command arguments contain untrusted data.",
        "recommendation": "Pass arguments as a list, set shell=False, and validate executable paths.",
    },
    "requests.get": {
        "rule_id": "python.remote_request",
        "category": "network",
        "severity": "medium",
        "title": "Remote HTTP request",
        "message": "The file makes an HTTP GET request with requests.",
        "explanation": "Remote requests can transmit extension data to external services.",
        "recommendation": "Use explicit allowlisted endpoints and transmit only the minimum required data.",
    },
    "requests.post": {
        "rule_id": "python.remote_request",
        "category": "network",
        "severity": "medium",
        "title": "Remote HTTP request",
        "message": "The file makes an HTTP POST request with requests.",
        "explanation": "Remote requests can transmit extension data to external services.",
        "recommendation": "Use explicit allowlisted endpoints and transmit only the minimum required data.",
    },
    "urllib.request.urlopen": {
        "rule_id": "python.urlopen",
        "category": "network",
        "severity": "medium",
        "title": "Remote URL fetch",
        "message": "The file opens a remote URL with urllib.",
        "explanation": "Remote fetches can retrieve changing content or transmit data outside the extension.",
        "recommendation": "Restrict URLs to explicit allowlisted endpoints and validate responses.",
    },
    "socket.create_connection": {
        "rule_id": "python.socket_connection",
        "category": "network",
        "severity": "medium",
        "title": "Raw socket connection",
        "message": "The file opens a raw network connection.",
        "explanation": "Raw sockets can communicate with endpoints that are not visible in HTTP-level review.",
        "recommendation": "Use documented APIs with explicit destinations and validate all transmitted data.",
    },
    "pickle.loads": {
        "rule_id": "python.pickle_loads",
        "category": "deserialization",
        "severity": "high",
        "title": "Unsafe pickle deserialization",
        "message": "The file deserializes data with pickle.loads.",
        "explanation": "Untrusted pickle data can execute code during deserialization.",
        "recommendation": "Use a safe data format such as JSON and validate the schema before use.",
    },
    "yaml.load": {
        "rule_id": "python.yaml_load",
        "category": "deserialization",
        "severity": "high",
        "title": "Unsafe YAML load",
        "message": "The file calls yaml.load without a safe loader.",
        "explanation": "yaml.load can construct arbitrary Python objects when called without a SafeLoader.",
        "recommendation": "Use yaml.safe_load or pass yaml.SafeLoader explicitly.",
    },
}


def _qualified_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _qualified_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _yaml_is_safe(node):
    for argument in node.args:
        name = _qualified_name(argument)
        if name and name.endswith("SafeLoader"):
            return True
    for keyword in node.keywords:
        if keyword.arg == "Loader":
            name = _qualified_name(keyword.value)
            if name and name.endswith("SafeLoader"):
                return True
    return False


def _evidence(text, node):
    segment = ast.get_source_segment(text, node)
    if not segment:
        try:
            segment = ast.unparse(node)
        except Exception:
            segment = ""
    return segment[:400]


def scan_python_files(root: Path, extracted: ExtractedArchive) -> list[dict]:
    findings = []
    for archive_file in extracted.files:
        if PurePosixPath(archive_file.path.lower()).suffix != ".py":
            continue
        path = root / archive_file.path
        try:
            if path.stat().st_size > MAX_SCAN_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(text, filename=archive_file.path)
        except (OSError, SyntaxError, ValueError, RecursionError):
            continue

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = _qualified_name(node.func)
            rule = CALL_RULES.get(name)
            if rule is None:
                continue
            if name == "yaml.load" and _yaml_is_safe(node):
                continue
            findings.append(
                make_finding(
                    rule_id=rule["rule_id"],
                    category=rule["category"],
                    severity=rule["severity"],
                    title=rule["title"],
                    message=rule["message"],
                    explanation=rule["explanation"],
                    evidence=_evidence(text, node),
                    recommendation=rule["recommendation"],
                    path=archive_file.path,
                    line=getattr(node, "lineno", None),
                    column=getattr(node, "col_offset", None),
                    source="python-ast",
                )
            )

    findings.sort(key=lambda item: (item["path"], item["line"] or 0, item["column"] or 0, item["rule_id"]))
    return findings
