import json
from pathlib import Path

DEFAULT_RULES_PATH = Path(__file__).resolve().parents[1] / "rules" / "javascript_rules.json"


def load_default_rulepack():
    return json.loads(DEFAULT_RULES_PATH.read_text(encoding="utf-8"))


def javascript_rules_from_pack(rule_pack=None):
    data = getattr(rule_pack, "rules", None) or load_default_rulepack()
    if not isinstance(data, dict):
        return []
    rules = data.get("javascript_rules") or []
    return [
        rule
        for rule in rules
        if isinstance(rule, dict) and rule.get("enabled", True) is not False
    ]


def resolve_profile(package):
    from ..models import AnalysisProfile, RulePack

    profile = getattr(package, "profile", None)
    if profile is None:
        profile = (
            AnalysisProfile.objects.filter(
                organization=package.organization, is_default=True
            ).first()
            or AnalysisProfile.objects.filter(slug="default-professional").first()
            or AnalysisProfile.objects.filter(is_default=True).first()
        )
    rule_pack = getattr(profile, "rule_pack", None) if profile is not None else None
    if rule_pack is None:
        rule_pack = RulePack.objects.filter(is_active=True).order_by("-created_at").first()
    return profile, rule_pack
