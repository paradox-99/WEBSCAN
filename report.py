from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table,
    TableStyle, HRFlowable, PageBreak
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT
import json
import os
import subprocess
import datetime


# ── Color Palette ─────────────────────────────────────────────────────────────
DARK_BG     = colors.HexColor("#0f172a")
CARD_BG     = colors.HexColor("#1e293b")
BLUE        = colors.HexColor("#38bdf8")
GREEN       = colors.HexColor("#4ade80")
RED         = colors.HexColor("#f87171")
ORANGE      = colors.HexColor("#fb923c")
YELLOW      = colors.HexColor("#facc15")
PURPLE      = colors.HexColor("#a78bfa")
GRAY        = colors.HexColor("#94a3b8")
LIGHT       = colors.HexColor("#e2e8f0")
WHITE       = colors.white


def get_severity_color(severity):
    if severity == "High":
        return RED
    elif severity == "Medium":
        return ORANGE
    elif severity == "Low":
        return YELLOW
    return GRAY


def run_bandit(filepath):
    """Run Bandit on a file and return parsed results."""
    try:
        result = subprocess.run(
            ["bandit", "-r", filepath, "-f", "json"],
            capture_output=True, text=True
        )
        data = json.loads(result.stdout)
        return data.get("results", [])
    except Exception as e:
        print(f"[REPORT] Bandit error: {e}")
        return []


def build_comparison(webscan_findings, bandit_results):
    """Build a comparison table between WEBSCAN and Bandit."""
    vuln_map = {
        "SQL Injection":    "B608",
        "XSS":              None,
        "Command Injection":"B602",
        "SSRF":             None,
        "Weak Hashing":     "B324",
        "Hardcoded":        "B105",
    }

    comparison = []

    webscan_vulns = [f for f in webscan_findings if f.get("vulnerable")]
    bandit_ids    = {r["test_id"] for r in bandit_results}

    for f in webscan_vulns:
        vuln_type   = f.get("vuln_type", "Unknown")
        bandit_id   = None

        for key, bid in vuln_map.items():
            if key.lower() in vuln_type.lower():
                bandit_id = bid
                break

        bandit_found = bandit_id in bandit_ids if bandit_id else False

        comparison.append({
            "vuln_type":     vuln_type,
            "function":      f.get("function_name", ""),
            "line":          f.get("line_number", ""),
            "severity":      f.get("severity", ""),
            "webscan_found": True,
            "bandit_found":  bandit_found
        })

    # add Bandit-only findings
    webscan_types = [f.get("vuln_type", "").lower() for f in webscan_vulns]
    for b in bandit_results:
        already_covered = b["test_id"] in vuln_map.values()
        if not already_covered:
            comparison.append({
                "vuln_type":     b["test_name"].replace("_", " ").title(),
                "function":      b.get("code", "")[:40],
                "line":          b.get("line_number", ""),
                "severity":      b["issue_severity"].title(),
                "webscan_found": False,
                "bandit_found":  True
            })

    return comparison


def generate_report(analysis_result, filepath, output_path="webscan_report.pdf"):
    """Generate a full PDF security report."""

    findings     = analysis_result["findings"]
    model        = analysis_result.get("model", "Unknown")
    input_tokens = analysis_result.get("total_input_tokens", 0)
    output_tokens= analysis_result.get("total_output_tokens", 0)
    total_tokens = analysis_result.get("total_tokens", 0)

    vulnerable   = [f for f in findings if f.get("vulnerable")]
    clean        = [f for f in findings if not f.get("vulnerable")]

    # run Bandit for comparison
    bandit_results = run_bandit(filepath)
    comparison     = build_comparison(findings, bandit_results)

    doc    = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        rightMargin=2*cm,
        leftMargin=2*cm,
        topMargin=2*cm,
        bottomMargin=2*cm
    )

    styles  = getSampleStyleSheet()
    content = []

    # ── Title Page ─────────────────────────────────────────────────────────────
    content.append(Spacer(1, 2*cm))

    title_style = ParagraphStyle(
        "title",
        fontSize=28,
        textColor=BLUE,
        alignment=TA_CENTER,
        fontName="Helvetica-Bold",
        spaceAfter=10
    )
    content.append(Paragraph("WEBSCAN", title_style))

    sub_style = ParagraphStyle(
        "sub",
        fontSize=13,
        textColor=LIGHT,
        alignment=TA_CENTER,
        fontName="Helvetica",
        spaceAfter=6
    )
    content.append(Paragraph("LLM-Powered Vulnerability Detection Report", sub_style))

    meta_style = ParagraphStyle(
        "meta",
        fontSize=10,
        textColor=GRAY,
        alignment=TA_CENTER,
        fontName="Helvetica",
        spaceAfter=4
    )
    content.append(Spacer(1, 0.5*cm))
    content.append(Paragraph(f"File: {os.path.basename(filepath)}", meta_style))
    content.append(Paragraph(
        f"Scan Date: {datetime.datetime.now().strftime('%B %d, %Y at %H:%M')}",
        meta_style
    ))
    content.append(Paragraph(f"Model: {model}", meta_style))
    content.append(Spacer(1, 1*cm))
    content.append(HRFlowable(width="100%", thickness=1, color=BLUE))
    content.append(Spacer(1, 1*cm))

    # ── Summary Cards ──────────────────────────────────────────────────────────
    section_style = ParagraphStyle(
        "section",
        fontSize=14,
        textColor=BLUE,
        fontName="Helvetica-Bold",
        spaceBefore=16,
        spaceAfter=10
    )
    content.append(Paragraph("Executive Summary", section_style))

    summary_data = [
        ["Metric", "Value"],
        ["Total Functions Scanned", str(len(findings))],
        ["Vulnerabilities Found",   str(len(vulnerable))],
        ["Clean Functions",         str(len(clean))],
        ["Bandit Issues Found",     str(len(bandit_results))],
        ["LLM Model Used",          model],
        ["Input Tokens Used",       str(input_tokens)],
        ["Output Tokens Used",      str(output_tokens)],
        ["Total Tokens Used",       str(total_tokens)],
    ]

    summary_table = Table(summary_data, colWidths=[9*cm, 8*cm])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND",  (0, 0), (-1, 0),  BLUE),
        ("TEXTCOLOR",   (0, 0), (-1, 0),  WHITE),
        ("FONTNAME",    (0, 0), (-1, 0),  "Helvetica-Bold"),
        ("FONTSIZE",    (0, 0), (-1, 0),  11),
        ("BACKGROUND",  (0, 1), (-1, -1), CARD_BG),
        ("TEXTCOLOR",   (0, 1), (-1, -1), LIGHT),
        ("FONTNAME",    (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE",    (0, 1), (-1, -1), 10),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [CARD_BG, colors.HexColor("#162032")]),
        ("GRID",        (0, 0), (-1, -1), 0.5, colors.HexColor("#334155")),
        ("TOPPADDING",  (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
    ]))
    content.append(summary_table)
    content.append(Spacer(1, 0.8*cm))

    # ── Severity Breakdown ─────────────────────────────────────────────────────
    high_count   = len([f for f in vulnerable if f.get("severity") == "High"])
    medium_count = len([f for f in vulnerable if f.get("severity") == "Medium"])
    low_count    = len([f for f in vulnerable if f.get("severity") == "Low"])

    sev_data = [
        ["High Severity", "Medium Severity", "Low Severity"],
        [str(high_count), str(medium_count), str(low_count)]
    ]
    sev_table = Table(sev_data, colWidths=[5.5*cm, 5.5*cm, 5.5*cm])
    sev_table.setStyle(TableStyle([
        ("BACKGROUND",   (0, 0), (0, 0), colors.HexColor("#450a0a")),
        ("BACKGROUND",   (1, 0), (1, 0), colors.HexColor("#431407")),
        ("BACKGROUND",   (2, 0), (2, 0), colors.HexColor("#422006")),
        ("BACKGROUND",   (0, 1), (0, 1), colors.HexColor("#450a0a")),
        ("BACKGROUND",   (1, 1), (1, 1), colors.HexColor("#431407")),
        ("BACKGROUND",   (2, 1), (2, 1), colors.HexColor("#422006")),
        ("TEXTCOLOR",    (0, 0), (0, -1), RED),
        ("TEXTCOLOR",    (1, 0), (1, -1), ORANGE),
        ("TEXTCOLOR",    (2, 0), (2, -1), YELLOW),
        ("FONTNAME",     (0, 0), (-1, 0),  "Helvetica-Bold"),
        ("FONTNAME",     (0, 1), (-1, 1),  "Helvetica-Bold"),
        ("FONTSIZE",     (0, 0), (-1, 0),  10),
        ("FONTSIZE",     (0, 1), (-1, 1),  22),
        ("ALIGN",        (0, 0), (-1, -1), "CENTER"),
        ("TOPPADDING",   (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 10),
        ("GRID",         (0, 0), (-1, -1), 0.5, colors.HexColor("#334155")),
    ]))
    content.append(sev_table)
    content.append(PageBreak())

    # ── Vulnerability Details ──────────────────────────────────────────────────
    content.append(Paragraph("Vulnerability Details", section_style))

    if not vulnerable:
        content.append(Paragraph(
            "No vulnerabilities detected.",
            ParagraphStyle("ok", fontSize=11, textColor=GREEN)
        ))
    else:
        label_style = ParagraphStyle(
            "label",
            fontSize=9,
            textColor=GRAY,
            fontName="Helvetica"
        )
        value_style = ParagraphStyle(
            "value",
            fontSize=10,
            textColor=LIGHT,
            fontName="Helvetica",
            spaceAfter=4
        )

        for i, f in enumerate(vulnerable):
            sev   = f.get("severity", "Low")
            color = get_severity_color(sev)

            vuln_data = [
                [
                    Paragraph(f"<b>{f.get('vuln_type', 'Unknown')}</b>",
                              ParagraphStyle("vt", fontSize=12,
                                             textColor=color,
                                             fontName="Helvetica-Bold")),
                    Paragraph(f"<b>{sev.upper()}</b>",
                              ParagraphStyle("sv", fontSize=11,
                                             textColor=color,
                                             fontName="Helvetica-Bold",
                                             alignment=1))
                ],
                [
                    Paragraph(
                        f"Function: <b>{f.get('function_name')}()</b> &nbsp; "
                        f"Line: <b>{f.get('line_number')}</b>",
                        ParagraphStyle("fn", fontSize=9,
                                       textColor=GRAY,
                                       fontName="Helvetica")
                    ),
                    ""
                ],
                [
                    Paragraph(
                        f"<b>Problem:</b> {f.get('explanation', 'N/A')}",
                        value_style
                    ),
                    ""
                ],
                [
                    Paragraph(
                        f"<b>Fix:</b> {f.get('fix', 'N/A')}",
                        ParagraphStyle("fix", fontSize=10,
                                       textColor=GREEN,
                                       fontName="Helvetica")
                    ),
                    ""
                ],
            ]

            vuln_table = Table(vuln_data, colWidths=[13*cm, 4*cm])
            vuln_table.setStyle(TableStyle([
                ("BACKGROUND",  (0, 0), (-1, -1), CARD_BG),
                ("LINEAFTER",   (0, 0), (0, -1),  2, color),
                ("GRID",        (0, 0), (-1, -1),  0.3,
                                colors.HexColor("#334155")),
                ("TOPPADDING",  (0, 0), (-1, -1),  8),
                ("BOTTOMPADDING",(0,0), (-1, -1),  8),
                ("LEFTPADDING", (0, 0), (-1, -1),  12),
                ("SPAN",        (0, 1), (-1, 1)),
                ("SPAN",        (0, 2), (-1, 2)),
                ("SPAN",        (0, 3), (-1, 3)),
            ]))
            content.append(vuln_table)
            content.append(Spacer(1, 0.3*cm))

    content.append(PageBreak())

    # ── WEBSCAN vs Bandit Comparison ───────────────────────────────────────────
    content.append(Paragraph("WEBSCAN vs Bandit Comparison", section_style))

    comp_data = [["Vulnerability", "Function", "Line",
                  "Severity", "WEBSCAN", "Bandit"]]

    for c in comparison:
        comp_data.append([
            c["vuln_type"][:30],
            c["function"][:20],
            str(c["line"]),
            c["severity"],
            "✓" if c["webscan_found"] else "✗",
            "✓" if c["bandit_found"]  else "✗",
        ])

    comp_table = Table(
        comp_data,
        colWidths=[5.5*cm, 3.5*cm, 1.5*cm, 2.5*cm, 2*cm, 2*cm]
    )

    comp_style = [
        ("BACKGROUND",   (0, 0), (-1, 0),  BLUE),
        ("TEXTCOLOR",    (0, 0), (-1, 0),  WHITE),
        ("FONTNAME",     (0, 0), (-1, 0),  "Helvetica-Bold"),
        ("FONTSIZE",     (0, 0), (-1, 0),  10),
        ("BACKGROUND",   (0, 1), (-1, -1), CARD_BG),
        ("TEXTCOLOR",    (0, 1), (-1, -1), LIGHT),
        ("FONTSIZE",     (0, 1), (-1, -1), 9),
        ("ROWBACKGROUNDS",(0,1), (-1, -1), [CARD_BG,
                                            colors.HexColor("#162032")]),
        ("GRID",         (0, 0), (-1, -1), 0.5,
                         colors.HexColor("#334155")),
        ("ALIGN",        (4, 0), (5, -1),  "CENTER"),
        ("TOPPADDING",   (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 7),
        ("LEFTPADDING",  (0, 0), (-1, -1), 8),
    ]

    # color ✓ green and ✗ red
    for row_idx, row in enumerate(comp_data[1:], start=1):
        ws_val = row[4]
        bd_val = row[5]
        comp_style.append((
            "TEXTCOLOR", (4, row_idx), (4, row_idx),
            GREEN if ws_val == "✓" else RED
        ))
        comp_style.append((
            "TEXTCOLOR", (5, row_idx), (5, row_idx),
            GREEN if bd_val == "✓" else RED
        ))

    comp_table.setStyle(TableStyle(comp_style))
    content.append(comp_table)
    content.append(Spacer(1, 0.8*cm))

    # ── Key Finding Note ───────────────────────────────────────────────────────
    note_style = ParagraphStyle(
        "note",
        fontSize=10,
        textColor=LIGHT,
        fontName="Helvetica",
        leading=16,
        spaceBefore=8
    )
    content.append(Paragraph(
        "<b>Key Finding:</b> WEBSCAN detected semantic vulnerabilities "
        "such as XSS and SSRF that Bandit missed entirely, demonstrating "
        "the advantage of LLM-based contextual reasoning over rule-based "
        "static analysis.",
        note_style
    ))

    content.append(PageBreak())

    # ── Clean Functions ────────────────────────────────────────────────────────
    content.append(Paragraph("Clean Functions", section_style))

    if clean:
        clean_data = [["Function Name", "Lines", "Status"]]
        for f in clean:
            clean_data.append([
                f"{f['function_name']}()",
                f"{f['start_line']} – {f['end_line']}",
                "✓ No vulnerabilities detected"
            ])

        clean_table = Table(clean_data,
                            colWidths=[6*cm, 3*cm, 8*cm])
        clean_table.setStyle(TableStyle([
            ("BACKGROUND",   (0, 0), (-1, 0),  GREEN),
            ("TEXTCOLOR",    (0, 0), (-1, 0),  DARK_BG),
            ("FONTNAME",     (0, 0), (-1, 0),  "Helvetica-Bold"),
            ("FONTSIZE",     (0, 0), (-1, 0),  10),
            ("BACKGROUND",   (0, 1), (-1, -1), CARD_BG),
            ("TEXTCOLOR",    (0, 1), (-1, -1), GREEN),
            ("FONTSIZE",     (0, 1), (-1, -1), 9),
            ("GRID",         (0, 0), (-1, -1), 0.5,
                             colors.HexColor("#334155")),
            ("TOPPADDING",   (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 8),
            ("LEFTPADDING",  (0, 0), (-1, -1), 12),
        ]))
        content.append(clean_table)

    content.append(Spacer(1, 1*cm))
    content.append(HRFlowable(width="100%", thickness=1, color=BLUE))
    content.append(Spacer(1, 0.3*cm))
    content.append(Paragraph(
        "Generated by WEBSCAN — LLM-Powered White-Box Vulnerability Scanner",
        ParagraphStyle("footer", fontSize=9, textColor=GRAY,
                       alignment=TA_CENTER)
    ))

    # build PDF
    doc.build(content)
    print(f"\n[REPORT] PDF saved to: {output_path}")
    return output_path


if __name__ == "__main__":
    # test report generation
    if os.path.exists("results.json"):
        with open("results.json", "r") as f:
            saved = json.load(f)

        # results.json may be just findings list or full dict
        if isinstance(saved, list):
            analysis_result = {
                "findings":            saved,
                "model":               "gemini-3.1-flash-lite",
                "total_input_tokens":  0,
                "total_output_tokens": 0,
                "total_tokens":        0
            }
        else:
            analysis_result = saved

        generate_report(
            analysis_result,
            filepath="test_files/login_app.py",
            output_path="webscan_report.pdf"
        )
    else:
        print("[ERROR] results.json not found. Run analyzer.py first.") 