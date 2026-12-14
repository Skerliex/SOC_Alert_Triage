from pathlib import Path
from datetime import datetime
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
)
from xml.sax.saxutils import escape

from src.timeline import format_time


def generate_incident_report(
    case,
    alerts,
    timeline,
    output_path=None,
    notes=None,
    events=None,
    undated=None
):
    """
    Generate a PDF incident report.

    Parameters:
        case: Dictionary containing incident case details.
        alerts: List of alert dictionaries attached to the case.
        timeline: List of incident timeline event dictionaries.
        output_path: Optional destination for the PDF.

    Returns:
        Path to the generated PDF file.
    """

    # Create exports folder if it does not exist
    exports_dir = Path("exports")
    exports_dir.mkdir(parents=True, exist_ok=True)

    # Generate a filename
    case_id = case.get("case_id", "unknown")

    if output_path is None:
        output_path = exports_dir / f"incident_report_{case_id}.pdf"
    else:
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

    # Create PDF document
    document = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        fontSize=20,
        spaceAfter=8,
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#17365D"),
        spaceBefore=14,
        spaceAfter=8,
    )

    normal_style = styles["BodyText"]

    small_style = ParagraphStyle(
        "SmallText",
        parent=styles["BodyText"],
        fontSize=8,
        leading=10,
    )

    story = []

    # -------------------------------------------------
    # REPORT HEADER
    # -------------------------------------------------

    story.append(Paragraph("SOC INCIDENT REPORT", title_style))
    story.append(
        Paragraph(
            "Security Operations Center - Incident Case Management",
            ParagraphStyle(
                "Subtitle",
                parent=normal_style,
                alignment=TA_CENTER,
                fontSize=10,
            ),
        )
    )

    story.append(Spacer(1, 12))

    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    story.append(
        Paragraph(
            f"<b>Report Generated:</b> {escape(generated_at)}",
            normal_style,
        )
    )

    story.append(Spacer(1, 12))

    # -------------------------------------------------
    # INCIDENT DETAILS
    # -------------------------------------------------

    story.append(Paragraph("1. Incident Details", heading_style))

    case_details = [
        ["Field", "Value"],
        ["Case ID", str(case.get("case_id", "N/A"))],
        ["Title", str(case.get("title", "N/A"))],
        ["Description", str(case.get("description", "N/A"))],
        ["Status", str(case.get("status", "N/A"))],
        ["Owner", str(case.get("owner") or "N/A")],
        ["Created By", str(case.get("created_by", "N/A"))],
        ["Created At", str(case.get("created_at", "N/A"))],
    ]

    safe_case_details = [
        [
            Paragraph(escape(str(cell)), small_style)
            for cell in row
        ]
        for row in case_details
    ]

    details_table = Table(
        safe_case_details,
        colWidths=[40 * mm, 125 * mm],
        repeatRows=1,
    )

    details_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("BACKGROUND", (0, 1), (0, -1), colors.HexColor("#EAF0F6")),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ])
    )

    story.append(details_table)
    story.append(Spacer(1, 12))

    # -------------------------------------------------
    # ATTACHED ALERTS
    # -------------------------------------------------

    story.append(Paragraph("2. Attached Alerts", heading_style))

    if alerts:
        alert_headers = [
            "Alert ID",
            "Timestamp",
            "Severity",
            "Event Type",
            "Source IP",
        ]

        alert_data = [alert_headers]

        for alert in alerts:
            alert_data.append([
                str(alert.get("alert_id", "N/A")),
                format_time(alert.get("timestamp")),
                str(alert.get("severity", alert.get("severity_hint", "N/A"))),
                str(alert.get("event_type", "N/A")),
                str(alert.get("source_ip", "N/A")),
            ])

        safe_alert_data = [
            [
                Paragraph(escape(str(cell)), small_style)
                for cell in row
            ]
            for row in alert_data
        ]

        alerts_table = Table(
            safe_alert_data,
            colWidths=[22 * mm, 35 * mm, 25 * mm, 42 * mm, 41 * mm],
            repeatRows=1,
        )

        alerts_table.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ])
        )

        story.append(alerts_table)

    else:
        story.append(Paragraph("No alerts are attached to this incident.", normal_style))

    story.append(Spacer(1, 12))

    # -------------------------------------------------
    # INCIDENT TIMELINE
    # -------------------------------------------------

    story.append(Paragraph("3. Incident Activity Timeline", heading_style))

    if timeline:
        timeline_data = [
            ["Date / Time", "Event", "Description", "Analyst"]
        ]

        for event in timeline:
            timeline_data.append([
                str(event.get("event_time", "N/A")),
                str(event.get("event_type", "N/A")),
                str(event.get("description", "N/A")),
                str(event.get("analyst", "N/A")),
            ])

        safe_timeline_data = [
            [
                Paragraph(escape(str(cell)), small_style)
                for cell in row
            ]
            for row in timeline_data
        ]

        timeline_table = Table(
            safe_timeline_data,
            colWidths=[35 * mm, 30 * mm, 70 * mm, 30 * mm],
            repeatRows=1,
            splitInRow=1,
        )

        timeline_table.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ])
        )

        story.append(timeline_table)

    else:
        story.append(Paragraph("No timeline events recorded.", normal_style))

    # -------------------------------------------------
    # FOOTER
    # -------------------------------------------------

    def add_lines(title, lines, empty_text):
        # Plain paragraphs, so long notes can run over several pages.
        story.append(Paragraph(title, heading_style))
        for line in lines or [empty_text]:
            story.append(Paragraph(escape(line), small_style))
            story.append(Spacer(1, 3))

    add_lines(
        "4. Analyst Decisions",
        [
            f"{a.get('alert_id')}: {a.get('classification', 'Unreviewed')}, "
            f"severity {a.get('severity', a.get('severity_hint'))}, "
            f"status {a.get('status', 'New')}"
            for a in alerts
        ],
        "No decisions recorded.",
    )

    add_lines(
        "5. Analyst Notes",
        [
            f"{format_time(n['created_at'])} - {n['analyst']} "
            f"({n['alert_id'] or 'Case'}): {n['note']}"
            for n in (notes or [])
        ],
        "No notes recorded.",
    )

    add_lines(
        "6. Chronological Case Timeline",
        [
            f"{e['time']} - {e['type']} {e['reference']}: {e['detail']}"
            for e in (events or [])
        ],
        "No dated events.",
    )

    add_lines(
        "7. Records With Missing Timestamps",
        [f"{e['reference']}: {e['detail']}" for e in (undated or [])],
        "None.",
    )

    add_lines(
        "8. Next Review Action",
        [case["next_action"]] if case.get("next_action") else [],
        "Not yet recorded.",
    )

    story.append(Spacer(1, 20))

    story.append(
        Paragraph(
            "End of Incident Report",
            ParagraphStyle(
                "FooterText",
                parent=normal_style,
                alignment=TA_CENTER,
                fontSize=9,
                textColor=colors.grey,
            ),
        )
    )

    # Generate PDF
    document.build(story)

    return str(output_path)