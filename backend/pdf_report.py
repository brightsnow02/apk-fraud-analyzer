from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from datetime import datetime
import json


# ── Color palette ──────────────────────────────────────
BOI_BLUE    = colors.HexColor("#003087")
BOI_RED     = colors.HexColor("#C8102E")
DARK_BG     = colors.HexColor("#1a1a2e")
MALICIOUS   = colors.HexColor("#E24B4A")
SUSPICIOUS  = colors.HexColor("#F59E0B")
BENIGN      = colors.HexColor("#10B981")
LIGHT_GRAY  = colors.HexColor("#F3F4F6")
MID_GRAY    = colors.HexColor("#6B7280")
DARK_TEXT   = colors.HexColor("#111827")
# ────────────────────────────────────────────────────────


def verdict_color(verdict):
    v = verdict.upper()
    if v == "MALICIOUS":   return MALICIOUS
    if v == "SUSPICIOUS":  return SUSPICIOUS
    return BENIGN


def risk_label(score):
    if score >= 70: return "HIGH RISK"
    if score >= 40: return "MEDIUM RISK"
    return "LOW RISK"


def generate_pdf(report_data: dict, output_path: str = "BOI_APK_Report.pdf"):
    app      = report_data.get("app_info", {})
    ai       = report_data.get("ai_analysis", {})
    score    = report_data.get("final_risk_score", 0)
    verdict  = ai.get("verdict", "UNKNOWN")
    now      = datetime.now().strftime("%d %B %Y  %H:%M IST")

    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        rightMargin=2*cm, leftMargin=2*cm,
        topMargin=2*cm,   bottomMargin=2*cm
    )

    styles = getSampleStyleSheet()

    # ── Custom styles ──
    def style(name, **kw):
        return ParagraphStyle(name, **kw)

    S = {
        "header_title": style("ht",
            fontSize=20, fontName="Helvetica-Bold",
            textColor=colors.white, alignment=TA_CENTER, leading=26),
        "header_sub": style("hs",
            fontSize=10, fontName="Helvetica",
            textColor=colors.HexColor("#CBD5E1"),
            alignment=TA_CENTER, leading=14),
        "section": style("sec",
            fontSize=12, fontName="Helvetica-Bold",
            textColor=BOI_BLUE, spaceBefore=14, spaceAfter=6),
        "body": style("bod",
            fontSize=10, fontName="Helvetica",
            textColor=DARK_TEXT, leading=15),
        "bullet": style("bul",
            fontSize=10, fontName="Helvetica",
            textColor=DARK_TEXT, leading=15,
            leftIndent=16, bulletIndent=6),
        "verdict_text": style("vt",
            fontSize=22, fontName="Helvetica-Bold",
            textColor=verdict_color(verdict), alignment=TA_CENTER),
        "score_text": style("st",
            fontSize=38, fontName="Helvetica-Bold",
            textColor=verdict_color(verdict), alignment=TA_CENTER),
        "label": style("lbl",
            fontSize=8, fontName="Helvetica",
            textColor=MID_GRAY, alignment=TA_CENTER),
        "small": style("sm",
            fontSize=9, fontName="Helvetica",
            textColor=MID_GRAY),
        "generated": style("gen",
            fontSize=9, fontName="Helvetica",
            textColor=colors.HexColor("#CBD5E1"),
            alignment=TA_RIGHT, leading=12),
    }

    story = []

    # ── HEADER BANNER ──
    # Top blue title bar
    header_data = [[
        Paragraph("BANK OF INDIA", S["header_title"]),
    ]]
    header_table = Table(header_data, colWidths=[17*cm])
    header_table.setStyle(TableStyle([
        ("BACKGROUND",    (0,0), (-1,-1), BOI_BLUE),
        ("TOPPADDING",    (0,0), (-1,-1), 16),
        ("BOTTOMPADDING", (0,0), (-1,-1), 4),
        ("LEFTPADDING",   (0,0), (-1,-1), 12),
        ("RIGHTPADDING",  (0,0), (-1,-1), 12),
    ]))
    story.append(header_table)

    # Subtitle bar with generated timestamp on right
    sub_data = [[
        Paragraph("APK Fraud Analysis Report  |  Cyber Security Division", S["header_sub"]),
        Paragraph(f"Generated: {now}", S["generated"]),
    ]]
    sub_table = Table(sub_data, colWidths=[10*cm, 7*cm])
    sub_table.setStyle(TableStyle([
        ("BACKGROUND",    (0,0), (-1,-1), colors.HexColor("#002070")),
        ("TOPPADDING",    (0,0), (-1,-1), 6),
        ("BOTTOMPADDING", (0,0), (-1,-1), 10),
        ("LEFTPADDING",   (0,0), (-1,-1), 12),
        ("RIGHTPADDING",  (0,0), (-1,-1), 12),
        ("VALIGN",        (0,0), (-1,-1), "MIDDLE"),
    ]))
    story.append(sub_table)
    story.append(Spacer(1, 0.5*cm))

    # ── VERDICT + SCORE ROW ──
    vc = verdict_color(verdict)

    # Use colored background for each cell so text always contrasts
    verdict_label_style = ParagraphStyle("vls",
        fontSize=8, fontName="Helvetica-Bold",
        textColor=colors.white, alignment=TA_CENTER, leading=12)
    verdict_val_style = ParagraphStyle("vvs",
        fontSize=24, fontName="Helvetica-Bold",
        textColor=colors.white, alignment=TA_CENTER, leading=30)
    score_val_style = ParagraphStyle("svs",
        fontSize=42, fontName="Helvetica-Bold",
        textColor=colors.white, alignment=TA_CENTER, leading=50)

    # Build a 2-row combined table: value row + label row, all on colored bg
    combined = Table([
        [
            Paragraph(verdict, verdict_val_style),
            Paragraph(f"{score}", score_val_style),
            Paragraph(risk_label(score), verdict_val_style),
        ],
        [
            Paragraph("VERDICT", verdict_label_style),
            Paragraph("RISK SCORE / 100", verdict_label_style),
            Paragraph("RISK LEVEL", verdict_label_style),
        ],
    ], colWidths=[5.5*cm, 6*cm, 5.5*cm])
    combined.setStyle(TableStyle([
        ("BACKGROUND",    (0,0), (-1,-1), vc),
        ("TOPPADDING",    (0,0), (-1,0), 16),
        ("BOTTOMPADDING", (0,0), (-1,0), 6),
        ("TOPPADDING",    (0,1), (-1,1), 4),
        ("BOTTOMPADDING", (0,1), (-1,1), 12),
        ("ALIGN",         (0,0), (-1,-1), "CENTER"),
        ("VALIGN",        (0,0), (-1,-1), "MIDDLE"),
        # Dividers between columns
        ("LINEAFTER",     (0,0), (0,-1), 1, colors.white),
        ("LINEAFTER",     (1,0), (1,-1), 1, colors.white),
        # Thin separator between value and label rows
        ("LINEBELOW",     (0,0), (-1,0), 0.5, colors.HexColor("#FFFFFF")),
    ]))
    story.append(combined)
    story.append(Spacer(1, 0.5*cm))

    # ── APP INFORMATION ──
    story.append(Paragraph("Application Information", S["section"]))
    story.append(HRFlowable(width="100%", thickness=1, color=BOI_BLUE))
    story.append(Spacer(1, 0.2*cm))

    info_rows = [
        ["App Name",          app.get("app_name", "Unknown")],
        ["Package Name",      app.get("package_name", "Unknown")],
        ["Fraud Category",    ai.get("fraud_category", "Clean")],
        ["Confidence",        f"{ai.get('confidence', '—')}%"],
        ["Dangerous Perms",   str(len(app.get("dangerous_permissions", [])))],
        ["Trackers Found",    str(len(app.get("trackers", [])))],
        ["Hardcoded Secrets", str(len(app.get("hardcoded_secrets", [])))],
    ]
    info_table = Table(info_rows, colWidths=[5*cm, 12*cm])
    info_table.setStyle(TableStyle([
        ("FONTNAME",      (0,0), (0,-1), "Helvetica-Bold"),
        ("FONTNAME",      (1,0), (1,-1), "Helvetica"),
        ("FONTSIZE",      (0,0), (-1,-1), 10),
        ("TEXTCOLOR",     (0,0), (0,-1), BOI_BLUE),
        ("TEXTCOLOR",     (1,0), (1,-1), DARK_TEXT),
        ("ROWBACKGROUNDS",(0,0), (-1,-1), [colors.white, LIGHT_GRAY]),
        ("TOPPADDING",    (0,0), (-1,-1), 7),
        ("BOTTOMPADDING", (0,0), (-1,-1), 7),
        ("LEFTPADDING",   (0,0), (-1,-1), 10),
        ("GRID",          (0,0), (-1,-1), 0.5, colors.HexColor("#E5E7EB")),
    ]))
    story.append(info_table)
    story.append(Spacer(1, 0.5*cm))

    # ── EXECUTIVE SUMMARY ──
    story.append(Paragraph("Executive Summary", S["section"]))
    story.append(HRFlowable(width="100%", thickness=1, color=BOI_BLUE))
    story.append(Spacer(1, 0.2*cm))
    story.append(Paragraph(ai.get("summary", "—"), S["body"]))
    story.append(Spacer(1, 0.4*cm))

    # ── BANK CUSTOMER IMPACT ──
    story.append(Paragraph("Bank Customer Impact", S["section"]))
    story.append(HRFlowable(width="100%", thickness=1, color=BOI_RED))
    story.append(Spacer(1, 0.2*cm))
    impact_table = Table([[
        Paragraph(ai.get("bank_customer_impact", "—"), S["body"])
    ]], colWidths=[17*cm])
    impact_table.setStyle(TableStyle([
        ("BACKGROUND",    (0,0), (-1,-1), colors.HexColor("#FFF1F2")),
        ("LEFTPADDING",   (0,0), (-1,-1), 14),
        ("RIGHTPADDING",  (0,0), (-1,-1), 12),
        ("TOPPADDING",    (0,0), (-1,-1), 10),
        ("BOTTOMPADDING", (0,0), (-1,-1), 10),
        ("LINEBEFORE",    (0,0), (0,-1), 3, BOI_RED),
    ]))
    story.append(impact_table)
    story.append(Spacer(1, 0.4*cm))

    # ── KEY THREATS ──
    threats = ai.get("key_threats", [])
    story.append(Paragraph("Key Threats Detected", S["section"]))
    story.append(HRFlowable(width="100%", thickness=1, color=BOI_BLUE))
    story.append(Spacer(1, 0.2*cm))
    if threats:
        for threat in threats:
            story.append(Paragraph(f"&#8226;  {threat}", S["bullet"]))
    else:
        story.append(Paragraph("No key threats detected.", S["body"]))
    story.append(Spacer(1, 0.4*cm))

    # ── MITRE ATT&CK ──
    story.append(Paragraph("MITRE ATT&amp;CK Mobile Techniques", S["section"]))
    story.append(HRFlowable(width="100%", thickness=1, color=BOI_BLUE))
    story.append(Spacer(1, 0.2*cm))
    mitre_entries = ai.get("mitre_techniques", [])
    mitre_rows = [[
        Paragraph("Technique", ParagraphStyle("mhdr", fontSize=9, fontName="Helvetica-Bold", textColor=colors.white)),
        Paragraph("Description", ParagraphStyle("mhdr2", fontSize=9, fontName="Helvetica-Bold", textColor=colors.white)),
    ]]
    if mitre_entries:
        for t in mitre_entries:
            parts = t.split(" - ", 1)
            mitre_rows.append([
                Paragraph(parts[0] if len(parts) > 1 else "—", ParagraphStyle("mc1", fontSize=9, fontName="Helvetica-Bold", textColor=BOI_BLUE)),
                Paragraph(parts[1] if len(parts) > 1 else t, ParagraphStyle("mc2", fontSize=9, fontName="Helvetica", textColor=DARK_TEXT)),
            ])
    else:
        mitre_rows.append([
            Paragraph("—", ParagraphStyle("mc1e", fontSize=9, fontName="Helvetica", textColor=MID_GRAY)),
            Paragraph("No MITRE techniques identified.", ParagraphStyle("mc2e", fontSize=9, fontName="Helvetica", textColor=MID_GRAY)),
        ])

    mitre_table = Table(mitre_rows, colWidths=[3.5*cm, 13.5*cm])
    mitre_table.setStyle(TableStyle([
        ("BACKGROUND",    (0,0), (-1,0), BOI_BLUE),
        ("FONTSIZE",      (0,0), (-1,-1), 9),
        ("ROWBACKGROUNDS",(0,1), (-1,-1), [colors.white, LIGHT_GRAY]),
        ("TOPPADDING",    (0,0), (-1,-1), 7),
        ("BOTTOMPADDING", (0,0), (-1,-1), 7),
        ("LEFTPADDING",   (0,0), (-1,-1), 10),
        ("GRID",          (0,0), (-1,-1), 0.5, colors.HexColor("#E5E7EB")),
        ("VALIGN",        (0,0), (-1,-1), "MIDDLE"),
    ]))
    story.append(mitre_table)
    story.append(Spacer(1, 0.4*cm))

    # ── DANGEROUS PERMISSIONS ──
    perms = app.get("dangerous_permissions", [])
    if perms:
        story.append(Paragraph("Dangerous Permissions", S["section"]))
        story.append(HRFlowable(width="100%", thickness=1, color=BOI_BLUE))
        story.append(Spacer(1, 0.2*cm))
        perm_rows = []
        for i in range(0, len(perms), 2):
            row = [perms[i], perms[i+1] if i+1 < len(perms) else ""]
            perm_rows.append(row)
        perm_table = Table(perm_rows, colWidths=[8.5*cm, 8.5*cm])
        perm_table.setStyle(TableStyle([
            ("FONTNAME",      (0,0), (-1,-1), "Helvetica"),
            ("FONTSIZE",      (0,0), (-1,-1), 9),
            ("TEXTCOLOR",     (0,0), (-1,-1), DARK_TEXT),
            ("ROWBACKGROUNDS",(0,0), (-1,-1), [colors.white, LIGHT_GRAY]),
            ("TOPPADDING",    (0,0), (-1,-1), 5),
            ("BOTTOMPADDING", (0,0), (-1,-1), 5),
            ("LEFTPADDING",   (0,0), (-1,-1), 8),
            ("GRID",          (0,0), (-1,-1), 0.5, colors.HexColor("#E5E7EB")),
        ]))
        story.append(perm_table)
        story.append(Spacer(1, 0.4*cm))

    # ── RECOMMENDED ACTION ──
    story.append(Paragraph("Recommended Action", S["section"]))
    story.append(HRFlowable(width="100%", thickness=1, color=BOI_BLUE))
    story.append(Spacer(1, 0.2*cm))
    action_table = Table([[
        Paragraph(ai.get("recommended_action", "—"), S["body"])
    ]], colWidths=[17*cm])
    action_table.setStyle(TableStyle([
        ("BACKGROUND",    (0,0), (-1,-1), colors.HexColor("#EFF6FF")),
        ("LEFTPADDING",   (0,0), (-1,-1), 14),
        ("RIGHTPADDING",  (0,0), (-1,-1), 12),
        ("TOPPADDING",    (0,0), (-1,-1), 10),
        ("BOTTOMPADDING", (0,0), (-1,-1), 10),
        ("LINEBEFORE",    (0,0), (0,-1), 3, BOI_BLUE),
    ]))
    story.append(action_table)
    story.append(Spacer(1, 0.6*cm))

    # ── FOOTER ──
    story.append(HRFlowable(width="100%", thickness=0.5, color=MID_GRAY))
    story.append(Spacer(1, 0.2*cm))
    story.append(Paragraph(
        "This report was generated automatically by the BOI GenAI APK Analyzer. "
        "For official use by Bank of India Cyber Security Division only. "
        "Confidential — Do not distribute.",
        S["small"]
    ))

    doc.build(story)
    print(f"\n  PDF report saved to: {output_path}")
    return output_path


if __name__ == "__main__":
    import sys
    report_file = sys.argv[1] if len(sys.argv) > 1 else "report.json"
    with open(report_file) as f:
        data = json.load(f)
    generate_pdf(data, "BOI_APK_Report.pdf")