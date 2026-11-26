from django.test import TestCase

from apps.analysis.services.ai import RiskExplainer

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
REQUIRED_KEYS = {"score", "level", "summary", "model_version", "factors", "recommendations"}
METADATA = {"name": "Demo", "version": "1.0", "manifest_version": 3}


def make_finding(severity, rule_id="TEST_RULE"):
    return {
        "rule_id": rule_id,
        "category": "test",
        "severity": severity,
        "title": "Test finding",
        "message": "Test finding",
        "explanation": "Test finding",
        "evidence": "evidence",
        "recommendation": "Remove the tested behaviour.",
        "path": "app.js",
        "line": 1,
        "column": 1,
        "source": "custom",
    }


class RiskExplainerTests(TestCase):
    def test_assess_returns_expected_structure(self):
        result = RiskExplainer().assess([make_finding("low")], [], [], [], METADATA)
        self.assertTrue(REQUIRED_KEYS <= set(result))
        self.assertIsInstance(result["score"], int)
        self.assertTrue(0 <= result["score"] <= 100)
        self.assertIn(result["level"], SEVERITY_RANK)
        self.assertTrue(result["summary"])
        self.assertTrue(result["model_version"])
        self.assertIsInstance(result["factors"], dict)
        self.assertIsInstance(result["recommendations"], list)

    def test_high_severity_findings_produce_higher_score_than_low_only(self):
        explainer = RiskExplainer()
        low = explainer.assess([make_finding("low") for _ in range(3)], [], [], [], METADATA)
        high = explainer.assess(
            [make_finding("critical") for _ in range(3)], [], [], [], METADATA
        )
        self.assertGreater(high["score"], low["score"])
        self.assertGreaterEqual(SEVERITY_RANK[high["level"]], SEVERITY_RANK[low["level"]])

    def test_thresholds_map_scores_to_levels(self):
        explainer = RiskExplainer()
        empty = explainer.assess([], [], [], [], METADATA)
        self.assertEqual(empty["level"], "low")

        moderate = explainer.assess([make_finding("medium") for _ in range(4)], [], [], [], METADATA)
        self.assertIn(moderate["level"], {"low", "medium", "high"})
        self.assertGreaterEqual(SEVERITY_RANK[moderate["level"]], SEVERITY_RANK[empty["level"]])

        severe = explainer.assess(
            [make_finding("critical") for _ in range(5)],
            [make_finding("critical")],
            [make_finding("critical")],
            [make_finding("critical")],
            METADATA,
        )
        self.assertIn(severe["level"], {"high", "critical"})
        self.assertTrue(severe["recommendations"])

