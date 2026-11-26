import json
import shutil
import subprocess
from pathlib import Path

from django.conf import settings

from .findings import make_finding

SEVERITY_MAP = {
    "ERROR": "high",
    "WARNING": "medium",
    "INFO": "info",
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
}


class SemgrepError(Exception):
    pass


def scan_with_semgrep(root: Path) -> list[dict]:
    if getattr(settings, "BS_ENABLE_SEMGREP", False) is not True:
        return []
    if shutil.which("semgrep") is None:
        raise SemgrepError("Semgrep is enabled but the executable is not available.")

    try:
        rules_path = Path(settings.BASE_DIR) / "apps" / "analysis" / "services" / "semgrep_rules.yml"
        timeout = int(getattr(settings, "BS_SEMGREP_TIMEOUT", 60))
        command = [
            "semgrep",
            "--config",
            str(rules_path),
            "--json",
            "--quiet",
            "--disable-version-check",
            str(root),
        ]
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if completed.returncode not in (0, 1):
            detail = (completed.stderr or completed.stdout or "").strip()[:500]
            raise SemgrepError(f"Semgrep exited with status {completed.returncode}: {detail}")
        try:
            payload = json.loads(completed.stdout or "{}")
        except json.JSONDecodeError as exc:
            raise SemgrepError("Semgrep returned invalid JSON.") from exc
        results = payload.get("results", [])
        findings = []
        for result in results:
            extra = result.get("extra") or {}
            metadata = extra.get("metadata") or {}
            severity = str(metadata.get("severity") or extra.get("severity") or "WARNING").upper()
            check_id = str(result.get("check_id") or "semgrep.unknown")
            rule_id = check_id.split(".")[-1]
            start = result.get("start") or {}
            line = start.get("line")
            column = start.get("col")
            findings.append(
                make_finding(
                    rule_id=f"semgrep.{rule_id}"[:100],
                    category=str(metadata.get("category") or "semgrep")[:100],
                    severity=SEVERITY_MAP.get(severity, "medium"),
                    title=str(metadata.get("title") or f"Semgrep rule {rule_id}")[:255],
                    message=str(extra.get("message") or f"Semgrep matched rule {rule_id}."),
                    explanation=str(extra.get("message") or f"Semgrep matched rule {rule_id}."),
                    evidence=str(extra.get("lines") or ""),
                    recommendation=str(metadata.get("recommendation") or "Review the matched code and remove the unsafe pattern."),
                    path=str(result.get("path") or ""),
                    line=line if isinstance(line, int) and line > 0 else None,
                    column=column if isinstance(column, int) and column > 0 else None,
                    source="semgrep",
                )
            )
        return findings
    except SemgrepError:
        raise
    except subprocess.TimeoutExpired as exc:
        raise SemgrepError(f"Semgrep timed out after {timeout} seconds.") from exc
    except Exception as exc:
        raise SemgrepError(f"Semgrep scan failed: {exc}") from exc
