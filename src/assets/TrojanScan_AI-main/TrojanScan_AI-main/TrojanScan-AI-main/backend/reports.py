"""Downloadable reports. Reports contain metadata, evidence and methodology - never the uploaded file contents."""
import csv
import io
from datetime import datetime
from xml.sax.saxutils import escape

REPORT_NOTICE = ("Laboratory analysis aid - not a production certification. Static analysis cannot guarantee "
                 "detection of unknown or zero-day malware, and a model prediction alone does not prove maliciousness.")


def json_report(report, generated_by):
    return {"report_type": "TrojanScan-AI scan report", "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "generated_by": generated_by, "notice": REPORT_NOTICE, "scan": report}


def _safe_cell(value):
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text  # CSV formula injection guard


def csv_export(rows):
    buf = io.StringIO()
    cols = ["id", "scan_time", "filename", "sha256", "file_type", "file_size", "prediction", "risk_score",
            "indicator_count", "intel_hit", "model_version", "duration_ms", "status"]
    w = csv.writer(buf)
    w.writerow(cols)
    for r in rows:
        w.writerow([_safe_cell(r.get(c)) for c in cols])
    return buf.getvalue()


def pdf_available():
    try:
        import reportlab  # noqa: F401
        return True
    except ImportError:
        return False


def pdf_report(report, generated_by):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import ListFlowable, ListItem, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    ss = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=ss["BodyText"], fontSize=9, leading=12)
    small = ParagraphStyle("small", parent=body, fontSize=8, leading=10, wordWrap="CJK")
    h1 = ParagraphStyle("h1", parent=ss["Title"], fontSize=18, textColor=colors.HexColor("#0b1f3a"), spaceAfter=2)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=12, textColor=colors.HexColor("#0e7490"),
                        spaceBefore=10, spaceAfter=4)
    verdict_color = {"SAFE": "#15803d", "SUSPICIOUS": "#b45309", "MALICIOUS": "#b91c1c"}.get(report.get("prediction"),
                                                                                           "#334155")

    def p(text, style=body):
        return Paragraph(escape(str(text if text is not None else "-")), style)

    def table(rows, widths, header=True):
        t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
        style = [("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                 ("FONTSIZE", (0, 0), (-1, -1), 8)]
        if header:
            style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0"))]
        else:
            style += [("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9"))]
        t.setStyle(TableStyle(style))
        return t

    def bullets(items):
        items = [i for i in items if i]
        if not items:
            return p("None.")
        return ListFlowable([ListItem(p(i), leftIndent=10) for i in items], bulletType="bullet", start="-")

    model = report.get("model", {})
    scores = report.get("scores", {})
    hashes = report.get("hashes", {})
    story = [
        Paragraph("TrojanScan-AI - Malware Analysis Report", h1),
        p("Intelligent Malware Detection. Stronger Power Infrastructure.", small),
        Spacer(1, 6),
        Paragraph(f'<font color="{verdict_color}" size="14"><b>{escape(str(report.get("verdict")))}</b></font>'
                  f'&nbsp;&nbsp; Risk score <b>{report.get("risk_score")}/100</b> &nbsp; Assessment confidence: '
                  f'<b>{escape(str(report.get("assessment_confidence", "n/a")))}</b>', body),
        Spacer(1, 6),
        table([[p("File name", small), p(report.get("filename"), small)],
               [p("SHA-256", small), p(report.get("sha256"), small)],
               [p("SHA-1 / MD5", small), p(f"{hashes.get('sha1', '-')} / {hashes.get('md5', '-')}", small)],
               [p("Size / type", small), p(f"{report.get('file_size')} bytes - {report.get('detected_format', report.get('file_type'))}", small)],
               [p("Scan ID / time", small), p(f"#{report.get('id')} - {report.get('scan_time')} "
                                              f"({report.get('duration_ms', '-')} ms)", small)],
               [p("Scores", small), p(f"heuristic {scores.get('heuristic')}, model {scores.get('model')}, "
                                      f"method: {scores.get('method', '-')}", small)],
               [p("Model", small), p(f"{model.get('version') or '-'} ({model.get('status')})", small)],
               [p("Report generated", small), p(f"{datetime.now():%Y-%m-%d %H:%M:%S} by {generated_by}", small)]],
              [35 * mm, 140 * mm], header=False),
        Paragraph("Why this assessment", h2), bullets(report.get("reasons", [])),
    ]
    inds = report.get("indicators", [])
    story.append(Paragraph(f"Indicators ({len(inds)})", h2))
    if inds:
        rows = [[p(h, small) for h in ("Severity", "Indicator", "Category", "Weight", "Evidence")]]
        rows += [[p(i.get("severity"), small), p(i.get("title"), small), p(i.get("category"), small),
                  p(i.get("weight"), small), p(i.get("evidence") or "", small)] for i in inds]
        story.append(table(rows, [18 * mm, 45 * mm, 35 * mm, 14 * mm, 63 * mm]))
    else:
        story.append(p("No static indicators matched."))
    intel = report.get("threat_intel", {})
    story.append(Paragraph("Threat intelligence", h2))
    story.append(bullets([f"Sources checked: {', '.join(intel.get('checked_sources') or ['none configured'])}"]
                         + [f"{m['source']} ({m['type']}, retrieved {m.get('retrieved_at')}): {m['detail']}"
                            for m in intel.get("matches", [])]
                         + [f"Error: {e}" for e in intel.get("errors", [])]))
    pe = report.get("pe_info") or {}
    if pe:
        story.append(Paragraph("Executable properties", h2))
        story.append(table([[p(k, small), p(v, small)] for k, v in (
            ("Machine", pe.get("machine")), ("64-bit", pe.get("is_64bit")), ("DLL", pe.get("is_dll")),
            ("Compile timestamp", pe.get("timestamp")), ("Entry point section", pe.get("entry_point_section")),
            ("Signature present (not verified)", pe.get("signature_present")), ("Imphash", pe.get("imphash")),
            ("Overlay bytes", pe.get("overlay_size")))], [55 * mm, 120 * mm], header=False))
    story += [Paragraph("Recommended next steps", h2), bullets(report.get("recommendations", [])),
              Paragraph("Limitations", h2), bullets(report.get("limitations", [])),
              Paragraph("Methodology", h2), p(report.get("methodology", "")),
              Spacer(1, 8), p(REPORT_NOTICE, small)]

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(15 * mm, 10 * mm, "TrojanScan-AI - laboratory analysis, not production certification")
        canvas.drawRightString(195 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm,
                            bottomMargin=18 * mm, title=f"TrojanScan-AI report #{report.get('id')}",
                            author="TrojanScan-AI")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
