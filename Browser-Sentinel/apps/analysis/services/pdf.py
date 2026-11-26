import html
import io
import json
import uuid
from pathlib import Path

from django.conf import settings
from django.core.files.base import ContentFile
from django.utils import timezone
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from ..models import ManifestAnalysis, Report
from .findings import mask_evidence
from .suppressions import active_fingerprints, fingerprint_for


def _escape(value):
    return html.escape(str(value if value is not None else ""), quote=False)


def _paragraph(text, style):
    return Paragraph(_escape(text).replace("\n", "<br/>"), style)


def _table(rows, styles):
    table = Table(rows, colWidths=[150, 390], hAlign="LEFT")
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#9ca3af")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f3f4f6")]),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return table


def _finding_dict(finding):
    if isinstance(finding, dict):
        return finding
    return {
        "rule_id": getattr(finding, "rule_id", ""),
        "category": getattr(finding, "category", ""),
        "severity": getattr(finding, "severity", "info"),
        "title": getattr(finding, "title", ""),
        "message": getattr(finding, "message", getattr(finding, "explanation", "")),
        "explanation": getattr(finding, "explanation", ""),
        "evidence": getattr(finding, "evidence", ""),
        "recommendation": getattr(finding, "recommendation", ""),
        "path": getattr(finding, "path", ""),
        "line": getattr(finding, "line", None),
        "column": getattr(finding, "column", None),
        "source": getattr(finding, "source", ""),
        "indicator": getattr(finding, "indicator", getattr(finding, "permission", "")),
    }


def _render_findings(findings, render_styles):
    story = []
    if not findings:
        story.append(_paragraph("No findings in this category.", render_styles["body"]))
        story.append(Spacer(1, 8))
        return story

    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    ordered = sorted(
        (_finding_dict(item) for item in findings),
        key=lambda item: (severity_rank.get(str(item.get("severity", "info")).lower(), 5), str(item.get("rule_id", ""))),
    )
    for finding in ordered:
        severity = str(finding.get("severity") or "info").upper()
        rule_id = finding.get("rule_id") or finding.get("indicator") or "finding"
        title = finding.get("title") or rule_id
        story.append(_paragraph(f"{severity} - {rule_id} - {title}", render_styles["finding"]))
        location = f"Path: {finding.get('path') or '-'} | Line: {finding.get('line') or '-'} | Column: {finding.get('column') or '-'}"
        story.append(_paragraph(location, render_styles["body"]))
        story.append(_paragraph(f"Evidence: {mask_evidence(finding.get('evidence'))}", render_styles["body"]))
        explanation = finding.get("explanation") or finding.get("message") or ""
        story.append(_paragraph(f"Explanation: {explanation}", render_styles["body"]))
        story.append(_paragraph(f"Recommendation: {finding.get('recommendation') or '-'}", render_styles["body"]))
        story.append(Spacer(1, 8))
    return story


def generate_pdf_report(version, generated_by=None, include_suppressed=False) -> Report:
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="EvidenceBody", parent=styles["BodyText"], fontSize=9, leading=11, wordWrap="CJK"))
    styles.add(ParagraphStyle(name="FindingTitle", parent=styles["Heading3"], fontSize=11, leading=13, spaceAfter=4))
    render_styles = {"body": styles["EvidenceBody"], "finding": styles["FindingTitle"]}

    generated_at = timezone.now()
    package = version.package

    manifest = getattr(version, "manifest_analysis", None)
    if manifest is None:
        manifest = ManifestAnalysis.objects.filter(name=version.name, version_label=version.version).order_by("-created_at").first()
    permission_manager = getattr(version, "permission_findings", None)
    if permission_manager is None and manifest is not None:
        permission_manager = getattr(manifest, "permission_findings", None)
    permission_findings = list(permission_manager.all()) if permission_manager is not None else []
    static_findings = list(version.static_findings.all())
    privacy_findings = list(version.privacy_findings.all())
    organization = getattr(getattr(version, "package", None), "organization", None)
    active = active_fingerprints(organization)

    def visible(findings, kind):
        if include_suppressed:
            return list(findings or [])
        return [
            item for item in findings or [] if fingerprint_for(item, kind) not in active
        ]

    manifest_findings = visible(getattr(manifest, "findings", None) or [], "manifest")
    permission_findings = visible(permission_findings, "permission")
    static_findings = visible(static_findings, "static")
    privacy_findings = visible(privacy_findings, "privacy")
    assessment = getattr(version, "risk_assessment", None)
    recommendations = list(assessment.recommendations.all()) if assessment else []

    metadata = {
        "name": getattr(manifest, "name", None) or getattr(version, "name", "Unknown extension"),
        "version": getattr(manifest, "version_label", None) or getattr(version, "version", "0.0.0"),
        "manifest_version": getattr(manifest, "manifest_version", None) or getattr(version, "manifest_version", ""),
        "description": getattr(manifest, "description", None) or getattr(version, "description", ""),
    }

    story = []
    story.append(Paragraph("BrowserSentinel Analysis Report", styles["Title"]))
    story.append(Spacer(1, 10))

    metadata_rows = [
        [_paragraph("Field", render_styles["body"]), _paragraph("Value", render_styles["body"])],
        [_paragraph("Extension", render_styles["body"]), _paragraph(f"{metadata['name']} {metadata['version']}", render_styles["body"])],
        [_paragraph("Description", render_styles["body"]), _paragraph(metadata["description"] or "-", render_styles["body"])],
        [_paragraph("Manifest version", render_styles["body"]), _paragraph(metadata["manifest_version"], render_styles["body"])],
        [_paragraph("Rule pack", render_styles["body"]), _paragraph(getattr(version, "rule_pack_version", "") or "-", render_styles["body"])],
        [_paragraph("Package", render_styles["body"]), _paragraph(package.original_name, render_styles["body"])],
        [_paragraph("SHA-256", render_styles["body"]), _paragraph(package.sha256, render_styles["body"])],
        [_paragraph("Generated", render_styles["body"]), _paragraph(generated_at.isoformat(), render_styles["body"])],
    ]
    story.append(_table(metadata_rows, render_styles))
    story.append(Spacer(1, 12))

    story.append(Paragraph("Permissions", styles["Heading2"]))
    permissions = getattr(manifest, "permissions", None) or []
    host_permissions = getattr(manifest, "host_permissions", None) or []
    story.append(_paragraph("Permissions: " + (", ".join(str(item) for item in permissions) or "none"), render_styles["body"]))
    story.append(_paragraph("Host permissions: " + (", ".join(str(item) for item in host_permissions) or "none"), render_styles["body"]))
    story.append(Spacer(1, 8))

    story.append(Paragraph("Manifest Findings", styles["Heading2"]))
    story.extend(_render_findings(manifest_findings, render_styles))

    story.append(Paragraph("Permission Findings", styles["Heading2"]))
    story.extend(_render_findings(permission_findings, render_styles))

    story.append(Paragraph("Static Findings", styles["Heading2"]))
    story.extend(_render_findings(static_findings, render_styles))

    story.append(Paragraph("Privacy Findings", styles["Heading2"]))
    story.extend(_render_findings(privacy_findings, render_styles))

    story.append(Paragraph("Risk Assessment", styles["Heading2"]))
    if assessment:
        risk_rows = [
            [_paragraph("Field", render_styles["body"]), _paragraph("Value", render_styles["body"])],
            [_paragraph("Score", render_styles["body"]), _paragraph(assessment.score, render_styles["body"])],
            [_paragraph("Level", render_styles["body"]), _paragraph(assessment.level, render_styles["body"])],
            [_paragraph("Model", render_styles["body"]), _paragraph(assessment.model_version, render_styles["body"])],
            [_paragraph("Summary", render_styles["body"]), _paragraph(assessment.summary, render_styles["body"])],
            [
                _paragraph("Factors", render_styles["body"]),
                _paragraph(json.dumps(assessment.factors, ensure_ascii=False, sort_keys=True, default=str), render_styles["body"]),
            ],
        ]
        story.append(_table(risk_rows, render_styles))
        story.append(Spacer(1, 8))
        story.append(Paragraph("Recommendations", styles["Heading3"]))
        for recommendation in recommendations:
            story.append(
                _paragraph(
                    f"P{recommendation.priority} [{recommendation.category}] {recommendation.title}: {recommendation.detail}",
                    render_styles["body"],
                )
            )
    else:
        story.append(_paragraph("No risk assessment is available.", render_styles["body"]))

    buffer = io.BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        title=f"BrowserSentinel Report for {metadata['name']}",
        author="BrowserSentinel",
        pageCompression=0,
    )
    document.build(story)

    reports_dir = Path(settings.MEDIA_ROOT) / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    report = Report(version=version, generated_by=generated_by, format="pdf")
    report.file.save(f"{uuid.uuid4().hex}.pdf", ContentFile(buffer.getvalue()), save=False)
    report.save()
    return report
