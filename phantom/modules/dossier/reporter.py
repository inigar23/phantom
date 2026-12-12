"""Generate Markdown and PDF security assessment dossiers."""

from fpdf import FPDF

from phantom.core.pipeline import HostAssessment


def _pdf_safe(text: str) -> str:
    """Normalize text for built-in PDF Helvetica font (Latin-1)."""
    normalized = text.replace("×", "x").replace("—", "-").replace("–", "-")
    return normalized.encode("latin-1", "replace").decode("latin-1")


def build_markdown_report(assessment: HostAssessment) -> str:
    """Build a structured Markdown security dossier from a HostAssessment."""
    recon = assessment.recon
    top_priority = (
        assessment.prioritized_risks[0].priority
        if assessment.prioritized_risks
        else "NONE"
    )
    lines = [
        f"# PHANTOM Security Assessment Dossier: {recon.host}",
        "",
        "## 1. Executive Summary",
        f"- **Target Host:** `{recon.host}`",
        f"- **Scanned At (UTC):** `{recon.scanned_at}`",
        f"- **Ports Scanned:** {recon.scanned_ports_count} (in {recon.duration_seconds}s)",
        f"- **Open Ports Found:** {recon.open_ports}",
        f"- **Highest Risk Priority:** **{top_priority}**",
        "",
        "## 2. Discovered Services (FINGERPRINT)",
    ]

    if not assessment.services:
        lines.append("- No open services discovered.")
    else:
        for svc in assessment.services:
            ver = svc.version or "unknown-version"
            lines.append(
                f"- **Port {svc.port}:** `{svc.service}` ({ver}) — confidence: `{svc.confidence}`"
            )

    lines.extend(["", "## 3. Prioritized Findings (RISK ENGINE)"])
    if not assessment.prioritized_risks:
        lines.append("- No potential CVE matches recorded.")
    else:
        for risk in assessment.prioritized_risks:
            lines.append(
                f"- **[{risk.priority} | {risk.risk_score}/10]** `{risk.cve_id}` "
                f"on `{risk.service}` (port {risk.port}) — {risk.explanation}"
            )

    lines.extend(
        [
            "",
            "## 4. Methodology & Limitations",
            "- CVE matches from NIST NVD are **potential** matches based on version strings, not proof of exploitability.",
            "- Verify vendor security backports and service configuration before remediation.",
        ]
    )
    return "\n".join(lines)


def build_pdf_report(assessment: HostAssessment) -> bytes:
    """Generate a downloadable PDF security dossier from a HostAssessment."""
    recon = assessment.recon
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    # Header
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, _pdf_safe(f"PHANTOM Security Dossier - {recon.host}"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 6, _pdf_safe(f"Scanned At (UTC): {recon.scanned_at}"), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)

    # 1. Executive Summary
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "1. Executive Summary", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    top_priority = assessment.prioritized_risks[0].priority if assessment.prioritized_risks else "NONE"
    summary_lines = [
        f"Target Host: {recon.host}",
        f"Ports Scanned: {recon.scanned_ports_count} (Duration: {recon.duration_seconds}s)",
        f"Open Ports: {recon.open_ports}",
        f"Highest Risk Priority: {top_priority}",
    ]
    for line in summary_lines:
        pdf.cell(0, 6, _pdf_safe(line), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    # 2. Discovered Services
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "2. Discovered Services", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    if not assessment.services:
        pdf.cell(0, 6, "No open services discovered.", new_x="LMARGIN", new_y="NEXT")
    else:
        for svc in assessment.services:
            ver = svc.version or "unknown-version"
            pdf.cell(
                0,
                6,
                _pdf_safe(f"- Port {svc.port}: {svc.service} ({ver}) [confidence: {svc.confidence}]"),
                new_x="LMARGIN",
                new_y="NEXT",
            )
    pdf.ln(3)

    # 3. Prioritized Findings
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "3. Prioritized Findings", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    if not assessment.prioritized_risks:
        pdf.cell(0, 6, "No potential CVE matches recorded.", new_x="LMARGIN", new_y="NEXT")
    else:
        for risk in assessment.prioritized_risks:
            pdf.multi_cell(
                0,
                6,
                _pdf_safe(
                    f"[{risk.priority} | {risk.risk_score}/10] {risk.cve_id} on "
                    f"{risk.service} (port {risk.port}) - {risk.explanation}"
                ),
            )
    pdf.ln(3)

    # 4. Limitations
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "4. Methodology & Limitations", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    pdf.multi_cell(
        0,
        5,
        _pdf_safe(
            "CVE matches from NIST NVD are potential matches based on service version strings, "
            "not proof of exploitability. Verify vendor backports and configuration before patching."
        ),
    )

    return bytes(pdf.output())
