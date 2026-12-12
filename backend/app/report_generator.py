import io
import json
from typing import Any
import httpx

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .config import settings


async def _optional_gemini_executive_summary(evidence_bundle: dict[str, Any]) -> str | None:
    """
    Optional Gemini enhancement strictly bounded to collected evidence JSON.
    Returns None if GEMINI_API_KEY is missing or if call fails.
    """
    api_key = settings.gemini_api_key
    if not api_key:
        return None
    url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={api_key}"
    prompt = (
        "You are a senior cybersecurity threat intelligence analyst. Write a concise 3-4 sentence "
        "executive summary strictly based ONLY on the provided JSON evidence. Do not invent CVEs, "
        "scores, dates, or threat actor attributions not present in the JSON.\n\n"
        f"EVIDENCE:\n{json.dumps(evidence_bundle, default=str)[:6000]}"
    )
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                url,
                json={"contents": [{"parts": [{"text": prompt}]}]},
            )
        if resp.status_code == 200:
            data = resp.json()
            text = (
                data.get("candidates", [{}])[0]
                .get("content", {})
                .get("parts", [{}])[0]
                .get("text", "")
                .strip()
            )
            return text or None
    except Exception:
        return None
    return None


async def build_structured_report(
    *,
    investigation_id: str,
    created_at: str,
    investigation_type: str,
    target: str,
    findings: dict[str, Any],
    risk_assessment: dict[str, Any],
    classification: str,
    correlations: list[dict[str, Any]],
    recommendations: list[str],
    source_links: list[dict[str, str]],
    errors: list[str],
) -> dict[str, Any]:
    """Builds the mandatory 11-section evidence-backed threat intelligence report."""

    score_str = (
        f"{risk_assessment['score']}/100 ({risk_assessment['category']})"
        if risk_assessment.get("score") is not None
        else f"Incomplete ({risk_assessment['category']})"
    )

    if investigation_type == "cve":
        desc = findings.get("description") or "Official vulnerability description was not available."
        kev = "Listed in CISA KEV (active exploitation confirmed)" if findings.get("in_cisa_kev") else "Not observed in CISA KEV"
        cvss = findings.get("cvss_score")
        cvss_text = f"CVSS {cvss} ({findings.get('severity', 'Unknown')})" if cvss is not None else "CVSS Not available"
        epss = findings.get("epss_score")
        epss_text = f"EPSS {epss * 100:.2f}%" if epss is not None else "EPSS Not available"
        deterministic_summary = (
            f"CyberSentry AI investigated {target}. Retrieved intelligence indicates {cvss_text}, "
            f"{epss_text}, and status: {kev}. Overall risk assessment is {score_str} with "
            f"{risk_assessment.get('confidence_score', 0)}% evidence confidence. {desc[:320]}"
        )
        verified_findings = [
            f"CVE Identifier: {target}",
            f"Severity / CVSS: {findings.get('severity', 'Not available')} (CVSS: {cvss if cvss is not None else 'Not available'})",
            f"Exploitation Status: {findings.get('exploitation_status', 'Not available')}",
            f"EPSS Score: {f'{epss * 100:.2f}%' if epss is not None else 'Not available'}",
            f"Published Date: {findings.get('published_date', 'Not available')} | Last Modified: {findings.get('last_modified_date', 'Not available')}",
            f"Affected Products: {', '.join(findings.get('affected_products', [])) or 'Not available'}",
            f"Description: {desc}",
        ]
        potential_impact = (
            "If unpatched on exposed assets, exploitation could allow attackers to leverage the documented weakness "
            f"({findings.get('severity', 'unspecified')} severity). Prioritize exposure verification against affected products: "
            f"{', '.join(findings.get('affected_products', [])[:5]) or 'listed vendor software'}."
        )
    else:
        reports_found = findings.get("related_reports", [])
        cves = findings.get("associated_cves", [])
        deterministic_summary = (
            f"CyberSentry AI investigated {investigation_type.upper()} indicator '{target}' across "
            f"{len(source_links)} external intelligence reference(s). Classification: {classification}. "
            f"Risk assessment: {score_str}. {len(reports_found)} related threat report(s) and "
            f"{len(cves)} associated CVE(s) were observed in available evidence."
        )
        verified_findings = [
            f"Target Indicator: {target} ({investigation_type.upper()})",
            f"Classification: {classification}",
            f"Reputation Summary: {findings.get('reputation_summary', 'Not available')}",
            f"Detection Evidence: {'; '.join(findings.get('detection_evidence', [])) or 'No malicious detection evidence retrieved.'}",
            f"Associated Threat Categories: {', '.join(findings.get('threat_categories', [])) or 'None observed'}",
            f"Associated CVEs: {', '.join(cves) or 'None observed'}",
        ]
        if classification == "Confirmed Malicious":
            potential_impact = (
                "Confirmed malicious indicators pose direct risk of malware delivery, credential theft, phishing, or command-and-control communication if permitted by network or endpoint controls."
            )
        elif classification == "Suspicious":
            potential_impact = (
                "Suspicious associations warrant heightened monitoring and containment validation until benign ownership or business justification is confirmed."
            )
        else:
            potential_impact = (
                "No confirmed malicious impact identified in queried feeds; however, unknown or unindexed infrastructure should still follow least-privilege network egress controls."
            )

    gemini_summary = await _optional_gemini_executive_summary(
        {
            "target": target,
            "type": investigation_type,
            "classification": classification,
            "risk": risk_assessment,
            "findings": findings,
            "source_count": len(source_links),
        }
    )

    limitations: list[str] = [
        "Analysis reflects point-in-time intelligence retrieved from queried public sources and stored CyberSentry findings.",
        "Absence of an indicator in queried feeds does not guarantee benign status.",
    ]
    if risk_assessment.get("incomplete"):
        limitations.append("Risk assessment is marked incomplete because one or more core scoring signals were unavailable.")
    for err in errors:
        limitations.append(f"Source retrieval limitation: {err}")

    correlated_items = [
        f"{c['source_node']} --[{c['relationship']}]--> {c['target_node']} (Evidence: {c['evidence_ref']})"
        for c in correlations[:15]
    ] or ["No cross-source correlations observed in currently stored intelligence."]

    citations = [
        f"{link.get('source', 'Source')}: {link.get('url', '')}"
        for link in source_links
        if link.get("url")
    ] or ["No external source citations recorded."]

    return {
        "investigation_id": investigation_id,
        "investigation_datetime": created_at,
        "executive_summary": gemini_summary or deterministic_summary,
        "target_investigated": f"{target} ({investigation_type.upper()})",
        "verified_findings": verified_findings,
        "correlated_intelligence": correlated_items,
        "risk_assessment": {
            "score": risk_assessment.get("score"),
            "category": risk_assessment.get("category"),
            "confidence_score": risk_assessment.get("confidence_score"),
            "incomplete": risk_assessment.get("incomplete", False),
            "reasons": risk_assessment.get("reasons", []),
        },
        "evidence_and_citations": citations,
        "potential_impact": potential_impact,
        "recommended_defensive_actions": recommendations,
        "uncertainties_and_limitations": limitations,
        "synthesis_mode": "gemini_assisted" if gemini_summary else "deterministic_python",
    }


def _escape_pdf_text(text: str) -> str:
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def generate_report_pdf(report: dict[str, Any]) -> bytes:
    """Generates a clean executive CyberSentry AI PDF report using ReportLab."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=LETTER,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        title=f"CyberSentry AI Report - {report.get('investigation_id', '')}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "CS_Title",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0B1E3B"),
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "CS_Subtitle",
        parent=styles["Normal"],
        fontSize=9.5,
        textColor=colors.HexColor("#0284C7"),
        spaceAfter=14,
    )
    h2_style = ParagraphStyle(
        "CS_H2",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=10,
        spaceAfter=5,
    )
    body_style = ParagraphStyle(
        "CS_Body",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#1E293B"),
        spaceAfter=4,
    )
    bullet_style = ParagraphStyle(
        "CS_Bullet",
        parent=body_style,
        leftIndent=12,
        firstLineIndent=-8,
        spaceAfter=3,
    )

    story: list[Any] = []
    story.append(Paragraph("CyberSentry AI — Threat Intelligence Report", title_style))
    story.append(Paragraph("Intelligence. Investigation. Protection.", subtitle_style))

    risk = report.get("risk_assessment", {})
    score_display = (
        f"{risk.get('score')}/100 ({risk.get('category', 'Unknown')})"
        if risk.get("score") is not None
        else f"Incomplete ({risk.get('category', 'Unknown')})"
    )

    meta_table = Table(
        [
            ["1. Investigation ID", _escape_pdf_text(report.get("investigation_id", "N/A"))],
            ["2. Date & Time (UTC)", _escape_pdf_text(report.get("investigation_datetime", "N/A"))],
            ["4. Target Investigated", _escape_pdf_text(report.get("target_investigated", "N/A"))],
            ["7. Risk Assessment", _escape_pdf_text(f"{score_display} | Confidence: {risk.get('confidence_score', 0)}%")],
        ],
        colWidths=[1.8 * inch, 5.3 * inch],
    )
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#0F172A")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(meta_table)
    story.append(Spacer(1, 10))

    def add_section(heading: str, items: list[str] | str) -> None:
        story.append(Paragraph(_escape_pdf_text(heading), h2_style))
        if isinstance(items, str):
            story.append(Paragraph(_escape_pdf_text(items), body_style))
        else:
            for item in items:
                story.append(Paragraph(f"• {_escape_pdf_text(item)}", bullet_style))

    add_section("3. Executive Summary", report.get("executive_summary", "Not available"))
    add_section("5. Verified Findings", report.get("verified_findings", []))
    add_section("6. Correlated Intelligence", report.get("correlated_intelligence", []))

    reason_lines = [
        f"{r.get('factor')}: {r.get('impact')} — {r.get('detail')}"
        for r in risk.get("reasons", [])
    ] or ["No risk factors recorded."]
    add_section("7. Risk Assessment Rationale", reason_lines)
    add_section("8. Evidence and Citations", report.get("evidence_and_citations", []))
    add_section("9. Potential Impact", report.get("potential_impact", "Not available"))
    add_section("10. Recommended Defensive Actions", report.get("recommended_defensive_actions", []))
    add_section("11. Uncertainties and Limitations", report.get("uncertainties_and_limitations", []))

    doc.build(story)
    return buffer.getvalue()
