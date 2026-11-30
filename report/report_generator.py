"""PDF report generator using ReportLab."""
import os
from datetime import date
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
    HRFlowable,
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT

from core.chunk_select import TOP_LEVEL, numbered_snippet

# ── Colour palette ─────────────────────────────────────────────────────────────
C_HIGH   = colors.HexColor("#e74c3c")
C_MEDIUM = colors.HexColor("#e67e22")
C_LOW    = colors.HexColor("#f1c40f")
C_NONE   = colors.HexColor("#27ae60")
C_HEADER = colors.HexColor("#2c3e50")
C_ALT    = colors.HexColor("#ecf0f1")
C_WHITE  = colors.white

SEV_COLOR = {"High": C_HIGH, "Medium": C_MEDIUM, "Low": C_LOW, "None": C_NONE}

_MODEL = "gemini-2.0-flash-lite"


C_CONF = {
    "confirmed": colors.HexColor("#c0392b"),
    "likely": colors.HexColor("#e67e22"),
    "uncertain": colors.HexColor("#7f8c8d"),
    "dismissed": colors.HexColor("#95a5a6"),
}
CONF_LABEL = {
    "confirmed": "Confirmed",
    "likely": "Likely",
    "uncertain": "Needs review",
    "dismissed": "Dismissed by verification",
}


def _severity_color(sev: str) -> colors.Color:
    return SEV_COLOR.get(sev, C_NONE)


def _esc(text) -> str:
    """Escape text for a ReportLab Paragraph (it parses a mini-HTML dialect)."""
    return (str(text or "")
            .replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def _styles():
    base = getSampleStyleSheet()
    custom = {
        "Title": ParagraphStyle("WS_Title", fontSize=28, leading=34,
                                 textColor=C_HEADER, alignment=TA_CENTER,
                                 spaceAfter=6),
        "SubTitle": ParagraphStyle("WS_Sub", fontSize=14, leading=18,
                                    textColor=colors.HexColor("#7f8c8d"),
                                    alignment=TA_CENTER, spaceAfter=4),
        "H1": ParagraphStyle("WS_H1", fontSize=16, leading=20,
                               textColor=C_HEADER, spaceBefore=14, spaceAfter=6),
        "H2": ParagraphStyle("WS_H2", fontSize=12, leading=16,
                               textColor=C_HEADER, spaceBefore=8, spaceAfter=4),
        "Body": ParagraphStyle("WS_Body", fontSize=10, leading=14,
                                spaceAfter=4),
        "Code": ParagraphStyle("WS_Code", fontName="Courier", fontSize=8,
                                leading=11, spaceAfter=2,
                                backColor=colors.HexColor("#f8f9fa")),
    }
    return custom


def _table_style(header_color=C_HEADER):
    return TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), header_color),
        ("TEXTCOLOR",  (0, 0), (-1, 0), C_WHITE),
        ("FONTNAME",   (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",   (0, 0), (-1, 0), 9),
        ("FONTSIZE",   (0, 1), (-1, -1), 8),
        ("GRID",       (0, 0), (-1, -1), 0.4, colors.HexColor("#bdc3c7")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [C_WHITE, C_ALT]),
        ("VALIGN",     (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING",  (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING",   (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 3),
    ])


# ── Public API — scan reports ──────────────────────────────────────────────────

def generate_scan_report(result: dict, output_path: str = "webscan_report.pdf",
                         target: str = "", include_dismissed: bool = False) -> str:
    """Render a report from a core.scanner.scan() result document."""
    styles = _styles()
    doc = BaseDocTemplate(output_path, pagesize=A4,
                          leftMargin=2 * cm, rightMargin=2 * cm,
                          topMargin=2.5 * cm, bottomMargin=2 * cm)
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="normal")
    doc.addPageTemplates([PageTemplate(id="main", frames=frame)])

    meta = result.get("meta", {})
    stats = result.get("stats", {})
    findings = result.get("findings", [])
    # Marked false positives are treated like dismissed findings: left out of
    # the main report, listed in the appendix when it is requested.
    active = [f for f in findings
              if f.get("confidence") != "dismissed" and not f.get("suppressed")]
    dismissed = [f for f in findings
                 if f.get("confidence") == "dismissed" or f.get("suppressed")]

    story = []

    # ── Title ─────────────────────────────────────────────────────────────────
    story.append(Spacer(1, 3 * cm))
    story.append(Paragraph("WEBSCAN", styles["Title"]))
    story.append(Paragraph("Security Scan Report", styles["SubTitle"]))
    story.append(Spacer(1, 0.5 * cm))
    story.append(HRFlowable(width="100%", thickness=1, color=C_HEADER))
    story.append(Spacer(1, 0.4 * cm))
    if target:
        story.append(Paragraph(f"<b>Target:</b> {_esc(target)}", styles["Body"]))
    story.append(Paragraph(f"<b>Scanned:</b> {_esc(meta.get('scanned_at', ''))}", styles["Body"]))
    story.append(Paragraph(f"<b>Model:</b> {_esc(meta.get('model', ''))} "
                           f"({_esc(meta.get('backend', ''))})", styles["Body"]))
    story.append(Paragraph(
        f"<b>Verification pass:</b> {'enabled' if meta.get('verified') else 'disabled'}",
        styles["Body"]))
    story.append(PageBreak())

    # ── Summary ───────────────────────────────────────────────────────────────
    story.append(Paragraph("Summary", styles["H1"]))
    story.append(HRFlowable(width="100%", thickness=0.5, color=C_HEADER))
    story.append(Spacer(1, 0.2 * cm))

    sev = stats.get("by_severity", {})
    conf = stats.get("by_confidence", {})
    summary_rows = [
        ["Metric", "Value"],
        ["Files scanned", str(meta.get("files_scanned", 0))],
        ["Functions analysed", str(meta.get("functions_analysed", 0))],
        ["Actionable findings", str(stats.get("actionable", 0))],
        ["  High severity", str(sev.get("High", 0))],
        ["  Medium severity", str(sev.get("Medium", 0))],
        ["  Low severity", str(sev.get("Low", 0))],
        ["Confirmed", str(conf.get("confirmed", 0))],
        ["Likely", str(conf.get("likely", 0))],
        ["Needs review", str(conf.get("uncertain", 0))],
        ["Dismissed by verification", str(conf.get("dismissed", 0))],
        ["Marked false positive", str(stats.get("suppressed", 0))],
        ["Scan duration", f"{meta.get('duration_seconds', 0)} s"],
        ["Tokens used", str(meta.get("tokens_total", 0))],
        ["Served from cache", str(meta.get("cache_hits", 0))],
    ]
    limited = meta.get("coverage") or {}
    if limited:
        summary_rows[3:3] = [
            ["Functions NOT analysed", str(len(limited.get("functions", [])))],
            ["Findings not verified (call cap)", str(limited.get("unverified", 0))],
        ]
    if meta.get("verifications_failed"):
        summary_rows.insert(3, ["Findings not verified (model call failed)",
                                str(meta["verifications_failed"])])
    tbl = Table(summary_rows, colWidths=[8 * cm, 8 * cm])
    tbl.setStyle(_table_style())
    story.append(tbl)
    story.append(Spacer(1, 0.5 * cm))
    if limited.get("files"):
        files = limited["files"]
        shown = ", ".join(files[:40]) + (f" and {len(files) - 40} more" if len(files) > 40 else "")
        story.append(Paragraph(
            "<b>This is a partial scan.</b> The model did not analyse some code, so it may "
            f"hold vulnerabilities this report does not list. Files affected: {_esc(shown)}",
            styles["Body"]))
        story.append(Spacer(1, 0.4 * cm))

    # ── Findings index ────────────────────────────────────────────────────────
    if active:
        story.append(Paragraph("Findings Index", styles["H1"]))
        story.append(HRFlowable(width="100%", thickness=0.5, color=C_HEADER))
        story.append(Spacer(1, 0.2 * cm))
        idx = [["#", "Severity", "Confidence", "Location", "Vulnerability"]]
        for n, f in enumerate(active, 1):
            idx.append([
                str(n),
                f.get("severity", ""),
                CONF_LABEL.get(f.get("confidence"), ""),
                f"{f.get('file', '')}:{f.get('line', '')}",
                f.get("vuln_type", ""),
            ])
        idx_tbl = Table(idx, colWidths=[1 * cm, 2 * cm, 2.6 * cm, 5.4 * cm, 5 * cm],
                        repeatRows=1)
        idx_style = _table_style()
        for i, f in enumerate(active, start=1):
            idx_style.add("BACKGROUND", (1, i), (1, i),
                          _severity_color(f.get("severity", "None")))
            idx_style.add("TEXTCOLOR", (1, i), (1, i), C_WHITE)
        idx_tbl.setStyle(idx_style)
        story.append(idx_tbl)

    story.append(PageBreak())

    # ── Detail ────────────────────────────────────────────────────────────────
    story.append(Paragraph("Findings", styles["H1"]))
    story.append(HRFlowable(width="100%", thickness=0.5, color=C_HEADER))

    if not active:
        story.append(Spacer(1, 0.3 * cm))
        story.append(Paragraph(
            "No actionable vulnerabilities were found in the analysed code.",
            styles["Body"]))

    for n, f in enumerate(active, 1):
        story.extend(_finding_block(n, f, styles))

    # ── Dismissed appendix ────────────────────────────────────────────────────
    if include_dismissed and dismissed:
        story.append(PageBreak())
        story.append(Paragraph("Appendix — Dismissed and False Positives", styles["H1"]))
        story.append(HRFlowable(width="100%", thickness=0.5, color=C_HEADER))
        story.append(Spacer(1, 0.2 * cm))
        story.append(Paragraph(
            "The first pass flagged these, and either the verification pass judged "
            "them not exploitable or they were marked as false positives. They are "
            "listed for completeness — review them if a scan looks unexpectedly "
            "quiet.", styles["Body"]))
        story.append(Spacer(1, 0.3 * cm))
        for n, f in enumerate(dismissed, 1):
            story.extend(_finding_block(n, f, styles, compact=True))

    doc.build(story)
    return output_path


def _finding_block(n: int, f: dict, styles: dict, compact: bool = False) -> list:
    """One finding rendered as a heading plus labelled paragraphs."""
    out = []
    sev = f.get("severity", "Medium")
    conf = f.get("confidence", "uncertain")
    loc = f"{f.get('file', '')}:{f.get('line', '')}"
    fn = f.get("function") or ""

    out.append(Spacer(1, 0.35 * cm))
    out.append(Paragraph(
        f"{n}. {_esc(f.get('vuln_type', 'Finding'))} "
        f"<font color='{_severity_color(sev).hexval()}'>[{_esc(sev)}]</font>",
        styles["H2"]))

    header_bits = [f"<b>Location:</b> {_esc(loc)}"]
    if fn:
        header_bits.append(f"<b>Function:</b> {_esc(fn)}()")
    header_bits.append(f"<b>Confidence:</b> {_esc(CONF_LABEL.get(conf, conf))}")
    if f.get("owasp"):
        header_bits.append(f"<b>OWASP:</b> {_esc(f['owasp'])}")
    if f.get("corroborated_by"):
        header_bits.append(
            f"<b>Also flagged by:</b> {_esc(', '.join(f['corroborated_by']))}")
    out.append(Paragraph(" &nbsp;·&nbsp; ".join(header_bits), styles["Body"]))

    if f.get("description"):
        out.append(Paragraph(_esc(f["description"]), styles["Body"]))

    sup = f.get("suppressed")
    if sup:
        how = ("a webscan-ignore comment" if sup.get("by") == "comment"
               else "marked by a reviewer")
        why = f": {_esc(sup['reason'])}" if sup.get("reason") else ""
        out.append(Paragraph(f"<b>False positive</b> ({how}){why}", styles["Body"]))

    ver = f.get("verification") or {}
    if ver.get("attack_scenario"):
        out.append(Paragraph(f"<b>Attack:</b> {_esc(ver['attack_scenario'])}",
                             styles["Body"]))
    if ver.get("reason"):
        out.append(Paragraph(f"<b>Verification:</b> {_esc(ver['reason'])}",
                             styles["Body"]))

    if not compact and f.get("fix"):
        out.append(Paragraph(f"<b>Suggested fix:</b> {_esc(f['fix'])}", styles["Body"]))

    patch = f.get("patch") or {}
    if not compact and patch.get("diff"):
        # Hunks only: the a/ b/ header lines repeat the file name shown above.
        hunks = [ln for ln in patch["diff"].splitlines()
                 if not ln.startswith(("--- ", "+++ "))][:30]
        out.append(Paragraph("<b>Patch:</b>", styles["Body"]))
        out.append(Paragraph(
            _esc("\n".join(hunks)).replace("\n", "<br/>").replace(" ", "&nbsp;"),
            styles["Code"]))

    if not compact and f.get("code"):
        if f.get("function") == TOP_LEVEL:
            snippet = numbered_snippet(str(f["code"]), f.get("line"))
        else:
            snippet = "\n".join(str(f["code"]).splitlines()[:24])
        out.append(Spacer(1, 0.1 * cm))
        out.append(Paragraph(
            _esc(snippet).replace("\n", "<br/>").replace(" ", "&nbsp;"),
            styles["Code"]))

    out.append(HRFlowable(width="100%", thickness=0.3,
                          color=colors.HexColor("#dfe4e6")))
    return out


# ── Public API — legacy per-file report ───────────────────────────────────────
# Superseded by generate_scan_report(). Retained as a scripting entry point for
# raw analyze_file()/analyze_project() output; nothing in the app calls it.

def generate(scan_result: dict, eval_result: dict | None = None,
             output_path: str = "webscan_report.pdf") -> str:
    """
    Generate a PDF report.

    scan_result  — output of llm_analyzer.analyze_file / analyze_project
    eval_result  — optional metrics dict with a "metrics" key, rendered as a
                   WEBSCAN-versus-tools comparison table
    output_path  — destination path for the PDF
    """
    styles = _styles()
    doc = BaseDocTemplate(
        output_path,
        pagesize=A4,
        leftMargin=2 * cm,
        rightMargin=2 * cm,
        topMargin=2.5 * cm,
        bottomMargin=2 * cm,
    )
    frame = Frame(doc.leftMargin, doc.bottomMargin,
                  doc.width, doc.height, id="normal")
    doc.addPageTemplates([PageTemplate(id="main", frames=frame)])

    story = []

    # ── 1. Title page ──────────────────────────────────────────────────────────
    story.append(Spacer(1, 3 * cm))
    story.append(Paragraph("WEBSCAN", styles["Title"]))
    story.append(Paragraph("LLM-Powered Vulnerability Detection Report", styles["SubTitle"]))
    story.append(Spacer(1, 0.5 * cm))
    story.append(HRFlowable(width="100%", thickness=1, color=C_HEADER))
    story.append(Spacer(1, 0.3 * cm))
    today = date.today().strftime("%B %d, %Y")
    model_used = scan_result.get("model", _MODEL) if isinstance(scan_result, dict) else _MODEL
    story.append(Paragraph(f"Date: {today}", styles["Body"]))
    story.append(Paragraph(f"Model: {model_used}", styles["Body"]))
    story.append(PageBreak())

    # ── Normalise scan_result to a list ───────────────────────────────────────
    if isinstance(scan_result, dict):
        results_list = [scan_result]
    else:
        results_list = scan_result  # list from analyze_project

    all_findings = []
    total_in = total_out = 0
    for r in results_list:
        for f in r.get("findings", []):
            f["_file"] = r.get("filepath", r.get("language", ""))
        all_findings.extend(r.get("findings", []))
        total_in  += r.get("total_input_tokens", 0)
        total_out += r.get("total_output_tokens", 0)

    vuln_findings = [f for f in all_findings if f.get("vulnerable")]

    # ── 2. Executive summary ───────────────────────────────────────────────────
    story.append(Paragraph("Executive Summary", styles["H1"]))
    story.append(HRFlowable(width="100%", thickness=0.5, color=C_HEADER))
    story.append(Spacer(1, 0.2 * cm))

    high_count   = sum(1 for f in vuln_findings if f.get("severity") == "High")
    medium_count = sum(1 for f in vuln_findings if f.get("severity") == "Medium")
    low_count    = sum(1 for f in vuln_findings if f.get("severity") == "Low")

    summary_data = [
        ["Metric", "Value"],
        ["Total files scanned", str(len(results_list))],
        ["Total functions analysed", str(len(all_findings))],
        ["Vulnerabilities detected", str(len(vuln_findings))],
        ["High severity", str(high_count)],
        ["Medium severity", str(medium_count)],
        ["Low severity", str(low_count)],
        ["Total tokens used", str(total_in + total_out)],
        ["Input tokens", str(total_in)],
        ["Output tokens", str(total_out)],
        ["Model", model_used],
    ]
    tbl = Table(summary_data, colWidths=[8 * cm, 8 * cm])
    tbl.setStyle(_table_style())
    story.append(tbl)
    story.append(Spacer(1, 0.5 * cm))

    # ── 3. Per-language results ────────────────────────────────────────────────
    story.append(Paragraph("Per-Language Results", styles["H1"]))
    story.append(HRFlowable(width="100%", thickness=0.5, color=C_HEADER))
    story.append(Spacer(1, 0.2 * cm))

    lang_data: dict[str, list] = {}
    for r in results_list:
        lang = r.get("language", "unknown")
        lang_data.setdefault(lang, []).extend(r.get("findings", []))

    lang_table_data = [["Language", "Functions", "Vulnerable", "High", "Med", "Low"]]
    for lang, findings in lang_data.items():
        vf = [f for f in findings if f.get("vulnerable")]
        lang_table_data.append([
            lang.capitalize(),
            str(len(findings)),
            str(len(vf)),
            str(sum(1 for f in vf if f.get("severity") == "High")),
            str(sum(1 for f in vf if f.get("severity") == "Medium")),
            str(sum(1 for f in vf if f.get("severity") == "Low")),
        ])
    tbl2 = Table(lang_table_data, colWidths=[3.5*cm, 2.5*cm, 2.5*cm, 2*cm, 2*cm, 2*cm])
    tbl2.setStyle(_table_style())
    story.append(tbl2)
    story.append(Spacer(1, 0.5 * cm))

    # ── 4. Vulnerability details ───────────────────────────────────────────────
    story.append(Paragraph("Vulnerability Details", styles["H1"]))
    story.append(HRFlowable(width="100%", thickness=0.5, color=C_HEADER))

    if not vuln_findings:
        story.append(Paragraph("No vulnerabilities detected.", styles["Body"]))
    else:
        det_headers = ["File / Function", "Vuln Type", "Sev", "Line", "OWASP", "Explanation"]
        det_data = [det_headers]
        cw = [4.5*cm, 3*cm, 1.5*cm, 1.2*cm, 3*cm, 4.8*cm]
        for f in vuln_findings:
            fname = Path(f.get("_file", "?")).name
            det_data.append([
                f"{fname}\n{f.get('function', '')}",
                f.get("vuln_type") or "",
                f.get("severity", ""),
                str(f.get("line_number") or ""),
                f.get("owasp_category") or "",
                f.get("description") or f.get("explanation") or "",
            ])
        det_tbl = Table(det_data, colWidths=cw, repeatRows=1)
        det_style = _table_style()
        for i, f in enumerate(vuln_findings, start=1):
            sev_col = _severity_color(f.get("severity", "None"))
            det_style.add("BACKGROUND", (2, i), (2, i), sev_col)
            det_style.add("TEXTCOLOR",  (2, i), (2, i), C_WHITE)
        det_tbl.setStyle(det_style)
        story.append(Spacer(1, 0.2 * cm))
        story.append(det_tbl)

    story.append(Spacer(1, 0.5 * cm))

    # ── 5. Fix recommendations ────────────────────────────────────────────────
    story.append(Paragraph("Fix Recommendations", styles["H1"]))
    story.append(HRFlowable(width="100%", thickness=0.5, color=C_HEADER))
    story.append(Spacer(1, 0.2 * cm))
    for f in vuln_findings:
        if f.get("fix"):
            story.append(Paragraph(
                f"<b>{Path(f.get('_file','?')).name} → {f.get('function','')}</b>",
                styles["H2"]
            ))
            story.append(Paragraph(f.get("fix", ""), styles["Body"]))
    if not vuln_findings:
        story.append(Paragraph("No fixes required.", styles["Body"]))

    story.append(Spacer(1, 0.5 * cm))

    # ── 6. WEBSCAN vs Tools comparison (if eval data provided) ────────────────
    if eval_result and "metrics" in eval_result:
        story.append(PageBreak())
        story.append(Paragraph("WEBSCAN vs Industry Tools Comparison", styles["H1"]))
        story.append(HRFlowable(width="100%", thickness=0.5, color=C_HEADER))
        story.append(Spacer(1, 0.2 * cm))
        m = eval_result["metrics"]
        comp_data = [
            ["Metric", "WEBSCAN", "Bandit", "ESLint", "PHPCS"],
            ["Precision (%)",
             str(m.get("webscan", {}).get("precision", "-")),
             str(m.get("bandit",  {}).get("precision", "-")),
             str(m.get("eslint",  {}).get("precision", "-")),
             str(m.get("phpcs",   {}).get("precision", "-"))],
            ["Recall (%)",
             str(m.get("webscan", {}).get("recall", "-")),
             str(m.get("bandit",  {}).get("recall", "-")),
             str(m.get("eslint",  {}).get("recall", "-")),
             str(m.get("phpcs",   {}).get("recall", "-"))],
            ["F1 Score (%)",
             str(m.get("webscan", {}).get("f1", "-")),
             str(m.get("bandit",  {}).get("f1", "-")),
             str(m.get("eslint",  {}).get("f1", "-")),
             str(m.get("phpcs",   {}).get("f1", "-"))],
        ]
        comp_tbl = Table(comp_data, colWidths=[4*cm, 3*cm, 3*cm, 3*cm, 3*cm])
        comp_tbl.setStyle(_table_style())
        story.append(comp_tbl)
        story.append(Spacer(1, 0.3 * cm))

    # ── 7. Conclusion ──────────────────────────────────────────────────────────
    story.append(Paragraph("Conclusion", styles["H1"]))
    story.append(HRFlowable(width="100%", thickness=0.5, color=C_HEADER))
    story.append(Spacer(1, 0.2 * cm))
    conclusion_text = (
        f"WEBSCAN analysed <b>{len(all_findings)}</b> functions across "
        f"<b>{len(results_list)}</b> file(s) and detected "
        f"<b>{len(vuln_findings)}</b> vulnerabilities using model "
        f"<b>{model_used}</b>. "
        "The LLM-only pipeline requires no external static-analysis tools and "
        "provides natural-language explanations and concrete fix suggestions for "
        "every finding — addressing a key gap identified in the cross-language "
        "vulnerability detection literature."
    )
    story.append(Paragraph(conclusion_text, styles["Body"]))

    doc.build(story)
    return output_path
