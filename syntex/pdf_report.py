from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    Image,
    PageBreak,
    KeepTogether
)

from reportlab.lib.styles import (
    getSampleStyleSheet,
    ParagraphStyle
)

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4

from .paths import asset_dir


SCAN_SCOPES = {
    "SAST": (
        "Python source was analyzed using SYNTEX AST patterns and Bandit. "
        "Findings are merged heuristically by line and category."
    ),
    "DAST": (
        "Passive DAST inspects HTTP response headers and cookies. "
        "Current scans use the local lab homepage and do not follow redirects. "
        "Header and cookie findings depend on application context."
    ),
    "ACTIVE_DAST": (
        "Active DAST is limited to the local lab. SQL errors are indicators, "
        "and HTML reflection alone does not establish executable XSS."
    ),
}


def build_pdf(row, findings):

    row = dict(row)
    buf = BytesIO()

    # ==========================================
    # COLOR THEME
    # ==========================================

    navy = colors.HexColor("#102438")
    teal = colors.HexColor("#007E91")
    muted = colors.HexColor("#64748B")
    pale = colors.HexColor("#F1F5F9")
    white = colors.white

    palette = {
        "High": "#B91C1C",
        "Medium": "#A16207",
        "Low": "#036982"
    }

    # ==========================================
    # TYPOGRAPHY
    # ==========================================

    styles = getSampleStyleSheet()

    for name, size, leading, color in [
        ("Body", 10, 15, navy),
        ("Small", 9, 13, muted),
        ("Section", 18, 23, navy),
        ("Cover", 34, 40, navy),
        ("Card", 12, 17, white),
        ("Label", 10, 14, teal)
    ]:

        styles.add(ParagraphStyle(
            name="SX" + name,
            fontName=(
                "Helvetica-Bold"
                if name in ("Section", "Cover", "Card", "Label")
                else "Helvetica"
            ),
            fontSize=size,
            leading=leading,
            textColor=color,
            spaceAfter=5
        ))

    def p(value, style="Body"):
        return Paragraph(
            escape(str(value)),
            styles["SX" + style]
        )

    # ==========================================
    # PAGE BORDERS, HEADER, FOOTER & WATERMARK
    # ==========================================

    def frame(c, d):

        w, h = A4

        c.saveState()

        # Outer border
        c.setStrokeColor(navy)
        c.setLineWidth(1.2)
        c.rect(19, 19, w - 38, h - 38)

        # Inner border
        c.setStrokeColor(teal)
        c.setLineWidth(0.5)
        c.rect(23, 23, w - 46, h - 46)

        # Diagonal watermark
        c.setFillColor(muted)
        c.setFillAlpha(0.07)
        c.setFont("Helvetica-Bold", 85)

        c.translate(w / 2, h / 2)
        c.rotate(45)
        c.drawCentredString(0, 0, "SYNTEX")

        c.restoreState()

        # Header and footer
        c.saveState()

        c.setFillColor(navy)

        c.rect(
            24, h - 51, w - 48, 27,
            fill=1, stroke=0
        )

        c.rect(
            24, 24, w - 48, 25,
            fill=1, stroke=0
        )

        c.setFillColor(white)
        c.setFont("Helvetica-Bold", 9)

        c.drawString(
            38, h - 41,
            "SYNTEX / APPLICATION SECURITY"
        )

        c.setFont("Helvetica", 8)

        c.drawString(
            38, 33,
            "Developed by Zain ul Abdeen"
        )

        c.drawRightString(
            w - 38, 33,
            f"Page {d.page}"
        )

        c.restoreState()

    # ==========================================
    # TABLE FORMATTING
    # ==========================================

    width = A4[0] - 100 - 12

    def table(rows, widths, extra=()):

        t = Table(
            rows,
            colWidths=widths,
            hAlign="LEFT"
        )

        t.setStyle(TableStyle([

            ("VALIGN", (0, 0), (-1, -1), "TOP"),

            ("LEFTPADDING", (0, 0), (-1, -1), 10),

            ("RIGHTPADDING", (0, 0), (-1, -1), 10),

            ("TOPPADDING", (0, 0), (-1, -1), 8),

            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),

            ("BOX", (0, 0), (-1, -1), 0.7, muted),

            *extra

        ]))

        return t

    # ==========================================
    # FINDINGS STATISTICS
    # ==========================================

    counts = {
        r: sum(f.get("risk") == r for f in findings)
        for r in palette
    }

    confirmed = sum(
        f.get("status") == "Confirmed"
        for f in findings
    )

    false = sum(
        f.get("status") == "False positive"
        for f in findings
    )

    unreviewed = len(findings) - confirmed - false

    # ==========================================
    # COVER PAGE
    # ==========================================

    story = [Spacer(1, 55)]

    logo = asset_dir("static") / "favicon.png"

    if logo.exists():

        try:

            im = Image(str(logo))
            im._restrictSize(150, 90)
            im.hAlign = "LEFT"

            story.extend([
                im,
                Spacer(1, 20)
            ])

        except Exception:
            pass

    story += [

        p(
            "SECURITY ASSESSMENT / TECHNICAL REPORT",
            "Label"
        ),

        p("SYNTEX", "Cover"),

        p(
            "Application Security Assessment",
            "Section"
        ),

        Spacer(1, 20),

        table(
            [
                [
                    p("Report ID", "Label"),
                    p(row["id"])
                ],
                [
                    p("Scan Type", "Label"),
                    p(row["kind"])
                ],
                [
                    p("Target", "Label"),
                    p(row["target"])
                ],
                [
                    p("Scan Time (UTC)", "Label"),
                    p(
                        row.get("created_at")
                        or "Not recorded (legacy scan)"
                    )
                ]
            ],

            [125, width - 125],

            [
                ("BACKGROUND", (0, 0), (0, -1), pale),
                ("LINEBELOW", (0, 0), (-1, -2), 0.4, muted)
            ]
        ),

        Spacer(1, 30),

        p(
            "Prepared by Zain ul Abdeen",
            "Label"
        ),

        p(
            SCAN_SCOPES.get(row["kind"], "Legacy scan scope unavailable."),
            "Small"
        ),

        PageBreak()

    ]

    # ==========================================
    # EXECUTIVE SUMMARY
    # ==========================================

    story += [

        p("01 / Executive Summary", "Section"),

        p(
            f"{len(findings)} potential findings | "
            f"{confirmed} confirmed | "
            f"{false} false positives | "
            f"{unreviewed} other / unreviewed"
        ),

        Spacer(1, 12)

    ]

    # ==========================================
    # SEVERITY TABLE
    # ==========================================

    story.append(

        table(

            [
                [p(r, "Card") for r in palette],
                [p(counts[r]) for r in palette]
            ],

            [width / 3] * 3,

            [
                (
                    "BACKGROUND",
                    (i, 0),
                    (i, 0),
                    colors.HexColor(palette[r])
                )

                for i, r in enumerate(palette)
            ]

        )

    )

    # ==========================================
    # SEVERITY DISTRIBUTION CHART
    # ==========================================

    story += [

        Spacer(1, 18),

        p("Severity Distribution", "Label")

    ]

    for r, n in counts.items():

        fraction = n / max(1, len(findings))

        bar = Table(

            [["", ""]],

            colWidths=[
                max(1, 240 * fraction),
                max(1, 240 * (1 - fraction))
            ],

            rowHeights=[10]

        )

        bar.setStyle(TableStyle([

            (
                "BACKGROUND",
                (0, 0),
                (0, 0),
                colors.HexColor(palette[r]) if n else pale
            ),

            (
                "BACKGROUND",
                (1, 0),
                (1, 0),
                pale
            )

        ]))

        story.append(

            Table(

                [[p(r), bar, p(n)]],

                colWidths=[90, 260, 55],

                hAlign="LEFT"

            )

        )

    # ==========================================
    # DETAILED VULNERABILITY FINDINGS
    # ==========================================

    story += [

        Spacer(1, 20),

        p("02 / Detailed Findings", "Section")

    ]

    if not findings:

        story.append(
            p("No findings were reported by this scan.")
        )

    for i, f in enumerate(findings, 1):

        risk = f.get("risk", "Unknown")

        accent = colors.HexColor(
            palette.get(risk, "#64748B")
        )

        # Vulnerability heading
        story.append(

            KeepTogether([

                table(

                    [[
                        p(
                            f'{i:02d} / {f.get("title", "Finding")}',
                            "Card"
                        )
                    ]],

                    [width],

                    [
                        (
                            "BACKGROUND",
                            (0, 0),
                            (-1, -1),
                            accent
                        )
                    ]

                ),

                table(

                    [[

                        p("Severity / Review", "Label"),

                        p(
                            f'{risk} | '
                            f'{f.get("status", "Unreviewed")} | '
                            f'Line: {f.get("line", "—")}'
                        )

                    ]],

                    [120, width - 120]

                )

            ])

        )

        # Evidence
        fields = [
            ("Detection Engine", f.get("engine", "Not recorded")),
            ("Confidence", f.get("confidence", "Not rated")),
            ("CWE", f.get("cwe", "Not available")),
            (
                "Evidence",

                f.get(
                    "evidence",
                    "Not recorded in legacy scan."
                )
            )

        ]

        if f.get("test_id"):
            fields.append(("Bandit Test ID", f["test_id"]))
        if f.get("bandit_cwe") and f["bandit_cwe"] != f.get("cwe"):
            fields.append(("Bandit CWE", f["bandit_cwe"]))
        if isinstance(f.get("engine_severities"), dict) and f["engine_severities"]:
            fields.append((
                "Engine Severities",
                ", ".join(f"{name} {level}" for name, level in f["engine_severities"].items())
            ))

        # HTTP response status
        if "response_status" in f:

            fields.append(
                (
                    "HTTP Status",
                    f["response_status"]
                )
            )

        # Impact and mitigation
        fields.extend([

            (
                "Potential Impact",

                f.get(
                    "impact",
                    "Requires manual assessment "
                    "of the flagged source pattern."
                )
            ),

            (
                "Mitigation",

                f.get(
                    "fix",
                    "Manual review required."
                )
            )

        ])

        # Bordered vulnerability sections
        for label, value in fields:

            story.append(

                table(

                    [[

                        p(label, "Label"),

                        p(value)

                    ]],

                    [120, width - 120],

                    [
                        (
                            "BACKGROUND",
                            (0, 0),
                            (0, 0),
                            pale
                        )
                    ]

                )

            )

        story.append(Spacer(1, 14))

    # ==========================================
    # ASSESSMENT LIMITATIONS
    # ==========================================

    story += [

        Spacer(1, 10),

        p(
            "03 / Assessment Limitations",
            "Section"
        ),

        p(
            "Findings and review statuses require manual interpretation. "
            "An empty report indicates that the scanner reported zero findings for its scope."
        )

    ]

    # ==========================================
    # GENERATE FINAL PDF
    # ==========================================

    SimpleDocTemplate(

        buf,

        title=f'SYNTEX Scan {row["id"]} ({row["kind"]})',
        author="SYNTEX",
        subject="Academic application security assessment",
        pagesize=A4,

        leftMargin=50,

        rightMargin=50,

        topMargin=70,

        bottomMargin=65

    ).build(

        story,

        onFirstPage=frame,

        onLaterPages=frame

    )

    return buf.getvalue()
