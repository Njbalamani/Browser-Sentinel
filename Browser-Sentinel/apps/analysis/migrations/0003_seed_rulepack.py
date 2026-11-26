import json
from pathlib import Path

from django.db import migrations

RULES_PATH = Path(__file__).resolve().parents[1] / "rules" / "javascript_rules.json"


def seed(apps, schema_editor):
    RulePack = apps.get_model("analysis", "RulePack")
    AnalysisProfile = apps.get_model("analysis", "AnalysisProfile")
    rules = json.loads(RULES_PATH.read_text(encoding="utf-8"))
    pack, _ = RulePack.objects.get_or_create(
        name="BrowserSentinel Built-in",
        version=rules.get("version", "2026.11-professional"),
        defaults={
            "description": "Built-in static analysis rule catalog for browser extensions.",
            "rules": rules,
            "is_active": True,
        },
    )
    AnalysisProfile.objects.get_or_create(
        slug="default-professional",
        defaults={
            "name": "Default Professional",
            "description": "Balanced static analysis profile for all uploaded extensions.",
            "rule_pack": pack,
            "enable_javascript": True,
            "enable_python_ast": True,
            "enable_semgrep": False,
            "enable_privacy": True,
            "max_findings": 500,
            "is_default": True,
        },
    )


def unseed(apps, schema_editor):
    RulePack = apps.get_model("analysis", "RulePack")
    AnalysisProfile = apps.get_model("analysis", "AnalysisProfile")
    AnalysisProfile.objects.filter(slug="default-professional").delete()
    RulePack.objects.filter(name="BrowserSentinel Built-in").delete()


class Migration(migrations.Migration):
    dependencies = [
        ("analysis", "0002_extensionversion_rule_pack_version_analysisprofile_and_more"),
    ]

    operations = [migrations.RunPython(seed, unseed)]
