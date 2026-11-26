from collections import Counter

from .findings import SEVERITY_ORDER

SEVERITY_WEIGHTS = {
    "critical": 10,
    "high": 7,
    "medium": 4,
    "low": 2,
    "info": 1,
}

BASE_BY_SEVERITY = {
    "critical": 70,
    "high": 50,
    "medium": 30,
    "low": 10,
    "info": 2,
}

ML_WEIGHTS = {
    "critical": 3.0,
    "high": 2.0,
    "medium": 1.0,
    "low": 0.25,
    "info": 0.0,
}

CORPUS = [
    ("eval new Function dynamic code from string executes untrusted javascript", "critical"),
    ("debuggee native messaging proxy arbitrary browser control", "critical"),
    ("all urls wildcard host permissions cookies history exfiltration", "critical"),
    ("chrome cookies getall session identifiers download open clipboard read", "high"),
    ("innerHTML document write insertAdjacentHTML dom injection", "high"),
    ("remote script reference csp unsafe eval external javascript", "high"),
    ("webRequestBlocking manifest v3 incompatibility blocking listener", "high"),
    ("obfuscation base64 fromCharCode dynamic import hidden payload", "high"),
    ("fetch remote analytics tracker google analytics mixpanel segment", "medium"),
    ("broad wildcard domain host permission scripting executeScript", "medium"),
    ("declarativeNetRequest webNavigation management identity scope", "medium"),
    ("manifest v2 deprecated storage unlimitedStorage sessions bookmarks", "low"),
    ("notifications alarms contextMenus offscreen browser action", "low"),
    ("manifest v3 standard storage tabs query activeTab user gesture", "low"),
    ("informational configuration declaration content scripts", "info"),
    ("policy recommendation review documented behavior", "info"),
]


class RiskExplainer:
    MODEL_VERSION = "local-tfidf-logreg-v1"
    _pipeline = None
    _pipeline_attempted = False

    @classmethod
    def _get_pipeline(cls):
        if cls._pipeline_attempted:
            return cls._pipeline
        cls._pipeline_attempted = True
        try:
            from sklearn.feature_extraction.text import TfidfVectorizer
            from sklearn.linear_model import LogisticRegression
            from sklearn.pipeline import Pipeline

            texts = [text for text, _ in CORPUS]
            labels = [label for _, label in CORPUS]
            pipeline = Pipeline(
                [
                    ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=1)),
                    ("logreg", LogisticRegression(max_iter=1000, random_state=0, C=2.0)),
                ]
            )
            pipeline.fit(texts, labels)
            cls._pipeline = pipeline
        except Exception:
            cls._pipeline = None
        return cls._pipeline

    @staticmethod
    def _normalize(findings):
        normalized = []
        for finding in findings or []:
            if not isinstance(finding, dict):
                continue
            severity = str(finding.get("severity") or "info").lower()
            if severity not in SEVERITY_ORDER:
                severity = "info"
            normalized.append(finding | {"severity": severity})
        return normalized

    @staticmethod
    def _severity_counts(findings):
        try:
            import pandas as pd

            frame = pd.DataFrame(findings)
            if frame.empty or "severity" not in frame.columns:
                return {}
            counts = frame["severity"].value_counts().to_dict()
            return {str(key): int(value) for key, value in counts.items()}
        except Exception:
            return dict(Counter(finding["severity"] for finding in findings))

    @staticmethod
    def _weighted_total(counts):
        weights = [SEVERITY_WEIGHTS.get(severity, 1) for severity, count in counts.items() for _ in range(count)]
        try:
            import numpy as np

            return float(np.dot(np.asarray(weights, dtype=float), np.ones(len(weights), dtype=float)))
        except Exception:
            return float(sum(weights))

    @staticmethod
    def _max_severity(counts):
        present = [severity for severity in SEVERITY_ORDER if counts.get(severity, 0) > 0]
        return present[-1] if present else None

    @classmethod
    def _ml_signals(cls, findings):
        pipeline = cls._get_pipeline()
        if pipeline is None:
            return {"available": False, "predictions": {}, "bonus": 0.0}
        try:
            texts = []
            for finding in findings:
                texts.append(
                    " ".join(
                        str(finding.get(key) or "")
                        for key in ("rule_id", "title", "message", "explanation", "category")
                    )
                )
            if not texts:
                return {"available": True, "predictions": {}, "bonus": 0.0}
            predictions = [str(value) for value in pipeline.predict(texts)]
            counts = Counter(predictions)
            bonus = min(6.0, sum(ML_WEIGHTS.get(label, 0.0) * count for label, count in counts.items()) / len(predictions))
            return {"available": True, "predictions": dict(counts), "bonus": float(bonus)}
        except Exception:
            return {"available": False, "predictions": {}, "bonus": 0.0}

    @staticmethod
    def _source_counts(groups):
        return {
            "manifest": len(groups.get("manifest_findings") or []),
            "permission": len(groups.get("permission_findings") or []),
            "static": len(groups.get("static_findings") or []),
            "privacy": len(groups.get("privacy_findings") or []),
        }

    @staticmethod
    def _category_counts(findings):
        counts = Counter(str(finding.get("category") or "general") for finding in findings)
        return dict(sorted(counts.items()))

    @staticmethod
    def _recommendations(findings):
        grouped = {}
        for finding in findings:
            recommendation = str(finding.get("recommendation") or "").strip()
            if not recommendation:
                continue
            category = str(finding.get("category") or "general")
            grouped.setdefault(category, []).append((finding["severity"], recommendation))

        recommendations = []
        for category in sorted(grouped):
            items = sorted(grouped[category], key=lambda item: SEVERITY_ORDER[item[0]], reverse=True)
            details = []
            seen = set()
            for severity, recommendation in items:
                if recommendation in seen:
                    continue
                seen.add(recommendation)
                details.append(f"[{severity}] {recommendation}")
            if not details:
                continue
            top_severity = items[0][0]
            priority = 1 if top_severity in {"critical", "high"} else 2 if top_severity == "medium" else 3
            recommendations.append(
                {
                    "title": f"Review {category} findings",
                    "detail": " ".join(details)[:1000],
                    "priority": priority,
                    "category": category,
                }
            )

        if not recommendations:
            recommendations.append(
                {
                    "title": "Review extension behavior",
                    "detail": "No static indicators required remediation. Confirm the extension behavior against its documented purpose.",
                    "priority": 3,
                    "category": "general",
                }
            )
        return recommendations

    @staticmethod
    def _level(score):
        if score >= 80:
            return "critical"
        if score >= 60:
            return "high"
        if score >= 35:
            return "medium"
        return "low"

    def assess(self, manifest_findings, permission_findings, static_findings, privacy_findings, metadata) -> dict:
        groups = {
            "manifest_findings": manifest_findings,
            "permission_findings": permission_findings,
            "static_findings": static_findings,
            "privacy_findings": privacy_findings,
        }
        findings = self._normalize(
            (manifest_findings or [])
            + (permission_findings or [])
            + (static_findings or [])
            + (privacy_findings or [])
        )
        severity_counts = self._severity_counts(findings)
        weighted_total = self._weighted_total(severity_counts)
        max_severity = self._max_severity(severity_counts)
        ml = self._ml_signals(findings)

        if not findings:
            deterministic_score = 0
        else:
            baseline = BASE_BY_SEVERITY.get(max_severity, 2)
            deterministic_score = baseline + min(30, int(weighted_total) * 2)

        score = max(0, min(100, int(round(deterministic_score + ml["bonus"]))))
        level = self._level(score)

        category_counts = self._category_counts(findings)
        source_counts = self._source_counts(groups)
        dominant = ", ".join(
            f"{category} ({count})" for category, count in sorted(category_counts.items(), key=lambda item: (-item[1], item[0]))[:3]
        ) or "none"
        summary = (
            f"Static analysis produced {len(findings)} findings across {len(category_counts)} categories. "
            f"Dominant categories: {dominant}. "
            f"The score combines deterministic severity weights with a locally trained text classifier. "
            f"These findings are indicators, not proof of malicious behavior."
        )

        factors = {
            "severity_counts": severity_counts,
            "category_counts": category_counts,
            "source_counts": source_counts,
            "max_severity": max_severity,
            "weighted_total": weighted_total,
            "deterministic_score": deterministic_score,
            "machine_learning": ml,
            "metadata": {
                "name": str((metadata or {}).get("name") or ""),
                "version": str((metadata or {}).get("version") or ""),
                "manifest_version": (metadata or {}).get("manifest_version"),
            },
        }

        return {
            "score": score,
            "level": level,
            "summary": summary,
            "model_version": self.MODEL_VERSION,
            "factors": factors,
            "recommendations": self._recommendations(findings),
        }
