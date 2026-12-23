from __future__ import annotations

import base64
from io import BytesIO
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Image, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.models import Booking


def _register_fonts() -> None:
    if "RovantaSans" in pdfmetrics.getRegisteredFontNames():
        return
    font_dir = Path(__import__("reportlab").__file__).parent / "fonts"
    pdfmetrics.registerFont(TTFont("RovantaSans", str(font_dir / "Vera.ttf")))
    pdfmetrics.registerFont(TTFont("RovantaSans-Bold", str(font_dir / "VeraBd.ttf")))


def _paragraph(value: str, style: ParagraphStyle) -> Paragraph:
    return Paragraph(escape(value).replace("\n", "<br/>"), style)


def _signature_image(data: str | None) -> Image | None:
    if not data or not data.startswith("data:image/png;base64,"):
        return None
    try:
        image_bytes = base64.b64decode(data.split(",", 1)[1], validate=True)
    except (ValueError, TypeError):
        return None
    if not image_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    image = Image(BytesIO(image_bytes), width=1.8 * inch, height=0.65 * inch, kind="proportional")
    image.hAlign = "LEFT"
    return image


def build_signed_agreement_pdf(booking: Booking) -> bytes:
    if not booking.owner_signed_at or not booking.renter_signed_at or not booking.agreement_hash:
        raise ValueError("A fully signed and hashed agreement is required")

    _register_fonts()
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "RovantaTitle",
        parent=styles["Title"],
        fontName="RovantaSans-Bold",
        fontSize=16,
        leading=20,
        alignment=TA_CENTER,
        textColor=colors.HexColor("#111827"),
    )
    heading_style = ParagraphStyle(
        "RovantaHeading",
        parent=styles["Heading2"],
        fontName="RovantaSans-Bold",
        fontSize=10,
        leading=14,
        spaceBefore=12,
        spaceAfter=5,
    )
    body_style = ParagraphStyle(
        "RovantaBody",
        parent=styles["BodyText"],
        fontName="RovantaSans",
        fontSize=8.5,
        leading=12,
        spaceAfter=4,
    )
    label_style = ParagraphStyle(
        "RovantaLabel",
        parent=body_style,
        fontName="RovantaSans-Bold",
    )

    owner_name = booking.owner.business_name or booking.owner.full_name if booking.owner else "Vehicle Owner"
    renter_name = booking.renter.business_name or booking.renter.full_name if booking.renter else "Renter"
    vehicle = booking.vehicle
    vehicle_label = (
        f"{vehicle.year} {vehicle.make} {vehicle.model} · {vehicle.plate_number}"
        if vehicle
        else "Vehicle"
    )
    route_label = f"{booking.pickup_city} to {booking.dropoff_city}"
    facts = [
        ("Booking reference", booking.booking_ref),
        ("Vehicle", vehicle_label),
        ("Owner", owner_name),
        ("Renter", renter_name),
        ("Rental dates", f"{booking.start_date.isoformat()} to {booking.end_date.isoformat()}"),
        ("Pickup and drop-off", route_label),
        ("Rental mode", booking.rental_mode.replace("_", " ").title()),
        ("Total amount", f"TZS {booking.total_amount_tzs:,}"),
        ("Security deposit", f"TZS {booking.deposit_tzs:,}"),
    ]

    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=0.65 * inch,
        leftMargin=0.65 * inch,
        topMargin=0.55 * inch,
        bottomMargin=0.55 * inch,
        title=f"Rental Agreement {booking.booking_ref}",
        author="MyRydeLink",
    )
    story = [
        _paragraph("MyRydeLink RENTAL AGREEMENT", title_style),
        Spacer(1, 0.18 * inch),
        _paragraph("Booking details", heading_style),
    ]
    rows = [
        [_paragraph(label, label_style), _paragraph(value, body_style)]
        for label, value in facts
    ]
    details_table = Table(rows, colWidths=[1.55 * inch, 5.0 * inch], hAlign="LEFT")
    details_table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F3F4F6")),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#D1D5DB")),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
                ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.extend([details_table, _paragraph("Agreement terms", heading_style)])
    terms = booking.custom_agreement_text or "No agreement terms were recorded."
    story.append(_paragraph(terms, body_style))
    story.append(_paragraph("Digital execution", heading_style))

    signatures = []
    for label, signer_name, signed_at, method, signature_data in (
        ("Owner", owner_name, booking.owner_signed_at, booking.owner_signature_method, booking.owner_signature_data),
        ("Renter", renter_name, booking.renter_signed_at, booking.renter_signature_method, booking.renter_signature_data),
    ):
        cell = [
            _paragraph(f"{label}: {signer_name}", label_style),
            _paragraph(f"Signed {signed_at.isoformat()} using {(method or 'digital').replace('_', ' ')}", body_style),
        ]
        image = _signature_image(signature_data)
        if image:
            cell.append(image)
        signatures.append(cell)
    signature_table = Table(
        [[signatures[0], signatures[1]]],
        colWidths=[3.25 * inch, 3.25 * inch],
    )
    signature_table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#D1D5DB")),
                ("INNERGRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#D1D5DB")),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.extend(
        [
            signature_table,
            Spacer(1, 0.15 * inch),
            _paragraph(f"Agreement SHA-256: {booking.agreement_hash}", body_style),
            _paragraph(
                "This PDF records the agreement terms and digital-signature timestamps stored by MyRydeLink. "
                "The SHA-256 value identifies the executed agreement version.",
                body_style,
            ),
        ]
    )
    document.build(story)
    return buffer.getvalue()


def build_payment_receipt_pdf(booking: Booking, receipt) -> bytes:
    _register_fonts()
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReceiptTitle",
        parent=styles["Title"],
        fontName="RovantaSans-Bold",
        fontSize=16,
        leading=20,
        alignment=TA_CENTER,
        textColor=colors.HexColor("#111827"),
    )
    body_style = ParagraphStyle(
        "ReceiptBody",
        parent=styles["BodyText"],
        fontName="RovantaSans",
        fontSize=9,
        leading=13,
    )
    label_style = ParagraphStyle("ReceiptLabel", parent=body_style, fontName="RovantaSans-Bold")
    facts = [
        ("Receipt number", receipt.receipt_number),
        ("Booking reference", receipt.booking_ref),
        ("Vehicle", receipt.vehicle_summary),
        ("Owner", receipt.owner_name),
        ("Renter", receipt.renter_name),
        ("Amount received", f"{receipt.currency} {receipt.amount_received_tzs:,}"),
        ("Payment method", receipt.payment_method.replace("_", " ").title()),
        ("Transaction reference", receipt.transaction_reference or "Not provided"),
        ("Confirmed by", receipt.confirmed_by_name),
        ("Confirmed at", receipt.confirmed_at.isoformat()),
        ("Generated at", receipt.generated_at.isoformat()),
    ]

    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=0.7 * inch,
        leftMargin=0.7 * inch,
        topMargin=0.7 * inch,
        bottomMargin=0.7 * inch,
        title=f"Payment Receipt {receipt.receipt_number}",
        author="MyRydeLink",
    )
    rows = [
        [_paragraph(label, label_style), _paragraph(str(value), body_style)]
        for label, value in facts
    ]
    details_table = Table(rows, colWidths=[1.65 * inch, 4.9 * inch], hAlign="LEFT")
    details_table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F3F4F6")),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#D1D5DB")),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
                ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story = [
        _paragraph("MyRydeLink PAYMENT RECEIPT", title_style),
        Spacer(1, 0.2 * inch),
        details_table,
        Spacer(1, 0.15 * inch),
        _paragraph(receipt.statement, body_style),
        Spacer(1, 0.12 * inch),
        _paragraph(
            f"Public verification token: {receipt.verification_token}",
            body_style,
        ),
    ]
    document.build(story)
    return buffer.getvalue()
