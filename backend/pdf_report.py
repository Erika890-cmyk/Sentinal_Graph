"""
Sentinel Graph: one-page-style PDF summary for managers.

pdf_bytes(items, overview, dataset) returns the PDF as bytes. Needs reportlab (pip install reportlab).
Contents: headline numbers, incidents by level, the top incidents with the reason for each, the
MITRE techniques found, and a short note on how the numbers should be read.
"""
import io
from datetime import date
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

BLUE = colors.HexColor("#0f6cbd")
LEVEL = {"High": colors.HexColor("#d13438"), "Medium": colors.HexColor("#c47f00"), "Low": colors.HexColor("#107c10")}


def pdf_bytes(items: list, overview: dict, dataset: str = "Demo data", top: int = 10) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
                            title="Sentinel Graph: security summary", author="Sentinel Graph")
    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Title"], fontSize=20, alignment=0, textColor=BLUE, spaceAfter=2)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=12.5, spaceBefore=12, spaceAfter=5)
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9.5, leading=13)
    small = ParagraphStyle("s", parent=body, fontSize=8.5, textColor=colors.HexColor("#555555"), leading=11)
    cell = ParagraphStyle("c", parent=body, fontSize=8.5, leading=11)
    P = lambda t, s=body: Paragraph(escape(str(t)), s)

    by_level = {"High": 0, "Medium": 0, "Low": 0}
    techs = {}
    for it in items:
        by_level[it["level"]] = by_level.get(it["level"], 0) + 1
        for m in it["mitre"]:
            techs.setdefault(f"{m['id']} {m['name']}", 0)
            techs[f"{m['id']} {m['name']}"] += 1
    story = [P("Sentinel Graph", h1), P(f"Security summary  |  {date.today():%d %B %Y}  |  Data: {dataset}", small), Spacer(1, 6)]

    k = []
    for kp in overview.get("kpis", [])[:4]:
        k.append([P(f"{kp['value']:,}" if isinstance(kp["value"], (int, float)) else kp["value"], ParagraphStyle("k", parent=body, fontSize=18, leading=22, textColor=BLUE)), P(kp["label"], small)])
    if k:
        t = Table([[c[0] for c in k], [c[1] for c in k]], colWidths=[(174 * mm) / len(k)] * len(k))
        t.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), .6, colors.HexColor("#d0d7de")), ("INNERGRID", (0, 0), (-1, -1), .3, colors.HexColor("#e5e9ee")),
                               ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f6f8fa")), ("TOPPADDING", (0, 0), (-1, -1), 6)]))
        story.append(t)

    story += [P("Incidents by level", h2),
              P(f"{len(items)} incidents: {by_level['High']} High, {by_level['Medium']} Medium, {by_level['Low']} Low. "
                "Score is out of 100: Low 0 to 24, Medium 25 to 44, High 45 and above.")]

    story.append(P(f"Top {min(top, len(items))} incidents", h2))
    rows = [[P(h, small) for h in ("Score", "Level", "Entity", "When", "Why it was flagged")]]
    for it in sorted(items, key=lambda i: -i["score"])[:top]:
        why = "; ".join(b["title"] for b in it["score_breakdown"])
        rows.append([P(it["score"], cell), Paragraph(f'<font color="{LEVEL.get(it["level"], colors.black).hexval().replace("0x", "#")}"><b>{escape(it["level"])}</b></font>', cell),
                     P(it["entity"], cell), P(it["when"], cell), P(why, cell)])
    t = Table(rows, colWidths=[13 * mm, 17 * mm, 34 * mm, 38 * mm, 72 * mm], repeatRows=1)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef3f8")), ("LINEBELOW", (0, 0), (-1, -1), .3, colors.HexColor("#d0d7de")),
                           ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.append(t if len(rows) > 1 else P("No incidents found."))

    if techs:
        story.append(P("MITRE ATT&CK techniques found", h2))
        story.append(P(";  ".join(f"{k} ({v})" for k, v in sorted(techs.items(), key=lambda x: -x[1]))))

    story += [P("How to read this report", h2),
              P("Each incident comes from detection rules (failed-login burst, shared device, lateral movement, off-hours activity) "
                "with an Isolation Forest model as a supporting signal. Every score can be traced to a rule, a threshold and the log lines "
                "behind it. If this data was generated for testing, the scores describe the test data and not a real network.", small)]
    doc.build(story)
    return buf.getvalue()
