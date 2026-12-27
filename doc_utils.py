"""Excel/CSV bulk parser and Navy-Gold Invoice/Receipt PDF generator."""

from __future__ import annotations

import csv
import io
import re
from datetime import datetime, timezone
from typing import Any

from openpyxl import Workbook, load_workbook
from openpyxl.styles import Alignment, Font, PatternFill
from PIL import Image, ImageDraw, ImageFont

from security import normalize_phone

_MULTI_NUM_SPLIT_RE = re.compile(r"[,;/|\n&]+")


def split_recipient_cell(raw_value: Any) -> list[str]:
    """Split a single 'To' cell that may contain dual or multiple phone numbers."""
    if raw_value is None:
        return []
    text = str(raw_value).strip()
    if not text:
        return []
    # Excel sometimes formats numeric phone cells as float e.g. 919876543210.0
    if re.fullmatch(r"\d+\.0", text):
        text = text[:-2]
    parts = [p.strip() for p in _MULTI_NUM_SPLIT_RE.split(text) if p.strip()]
    seen: set[str] = set()
    unique: list[str] = []
    for p in parts:
        if re.fullmatch(r"\d+\.0", p):
            p = p[:-2]
        if p not in seen:
            seen.add(p)
            unique.append(p)
    return unique


def _looks_like_header(col1: Any, col2: Any, col3: Any) -> bool:
    joined = f"{col1 or ''} {col2 or ''} {col3 or ''}".lower()
    return ("from" in joined and "to" in joined) or ("content" in joined) or ("message" in joined and "to" in joined)


def parse_bulk_rows(rows: list[list[Any]]) -> dict[str, Any]:
    """Parse 3-column rows: [From, To (single or dual), Content]."""
    if not rows:
        return {"rows": [], "expanded": [], "total_rows": 0, "valid_recipients": 0, "invalid_recipients": 0, "dual_rows": 0}

    start_idx = 0
    first = rows[0] + [None, None, None]
    if _looks_like_header(first[0], first[1], first[2]):
        start_idx = 1

    parsed_rows: list[dict[str, Any]] = []
    expanded: list[dict[str, Any]] = []
    valid_count = 0
    invalid_count = 0
    dual_rows = 0

    for idx, raw_row in enumerate(rows[start_idx:], start=start_idx + 1):
        padded = list(raw_row) + [None, None, None]
        from_val = str(padded[0] or "").strip()
        to_raw = padded[1]
        content = str(padded[2] or "").strip()

        if not from_val and not str(to_raw or "").strip() and not content:
            continue

        raw_numbers = split_recipient_cell(to_raw)
        if len(raw_numbers) >= 2:
            dual_rows += 1

        recipients_info: list[dict[str, Any]] = []
        if not raw_numbers:
            invalid_count += 1
            recipients_info.append({"raw": "", "normalized": None, "valid": False, "error": "Missing recipient number."})
        else:
            for num in raw_numbers:
                digits, err = normalize_phone(num)
                if err or not digits:
                    invalid_count += 1
                    recipients_info.append({"raw": num, "normalized": None, "valid": False, "error": err or "Invalid number."})
                else:
                    valid_count += 1
                    recipients_info.append({"raw": num, "normalized": f"+{digits}", "digits": digits, "valid": True, "error": None})
                    expanded.append({
                        "row_number": idx,
                        "from": from_val,
                        "to": f"+{digits}",
                        "digits": digits,
                        "content": content,
                        "has_content": bool(content),
                    })

        parsed_rows.append({
            "row_number": idx,
            "from": from_val,
            "to_raw": str(to_raw or "").strip(),
            "recipients": recipients_info,
            "is_dual": len(raw_numbers) >= 2,
            "content": content,
            "has_content": bool(content),
        })

    return {
        "rows": parsed_rows,
        "expanded": expanded,
        "total_rows": len(parsed_rows),
        "valid_recipients": valid_count,
        "invalid_recipients": invalid_count,
        "dual_rows": dual_rows,
    }


def parse_bulk_file(filename: str, raw_bytes: bytes) -> dict[str, Any]:
    """Parse an uploaded .xlsx or .csv file into bulk message jobs."""
    lower = (filename or "").lower()
    rows: list[list[Any]] = []
    if lower.endswith(".csv"):
        text = raw_bytes.decode("utf-8-sig", errors="replace")
        reader = csv.reader(io.StringIO(text))
        rows = [list(r) for r in reader]
    elif lower.endswith(".xlsx"):
        wb = load_workbook(io.BytesIO(raw_bytes), data_only=True, read_only=True)
        ws = wb.active
        for r in ws.iter_rows(values_only=True):
            rows.append(list(r))
        wb.close()
    else:
        raise ValueError("Unsupported file type. Upload an Excel (.xlsx) or CSV (.csv) file.")
    return parse_bulk_rows(rows)


def generate_bulk_template_xlsx() -> bytes:
    """Create a sample 3-column Excel template: From | To (supports dual) | Content."""
    wb = Workbook()
    ws = wb.active
    ws.title = "Bulk Messages"

    headers = ["From", "To", "Content"]
    ws.append(headers)

    header_fill = PatternFill(start_color="0A1628", end_color="0A1628", fill_type="solid")
    header_font = Font(name="Calibri", size=11, bold=True, color="E4C982")
    for col_idx in range(1, 4):
        cell = ws.cell(row=1, column=col_idx)
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="left", vertical="center")

    samples = [
        ["Naidu Digital", "+919876543210", "Hello! This is a test bulk message from ND WhatsApp Gateway."],
        ["Naidu Digital", "+919876543210, +919876500001", "Dual-number example: separate two numbers in the To column with a comma."],
        ["City Hospital", "+919876543210", "Reminder: Your appointment is confirmed for tomorrow at 10:30 AM."],
    ]
    for s in samples:
        ws.append(s)

    ws.column_dimensions["A"].width = 22
    ws.column_dimensions["B"].width = 34
    ws.column_dimensions["C"].width = 64
    ws.row_dimensions[1].height = 24

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


# ---------- Invoice / Business Receipt PDF Generator ----------

def _load_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = (
        [
            "C:/Windows/Fonts/arialbd.ttf",
            "C:/Windows/Fonts/segoeuib.ttf",
            "C:/Windows/Fonts/calibrib.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
        ]
        if bold
        else [
            "C:/Windows/Fonts/arial.ttf",
            "C:/Windows/Fonts/segoeui.ttf",
            "C:/Windows/Fonts/calibri.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        ]
    )
    for path in candidates:
        try:
            return ImageFont.truetype(path, size)
        except Exception:
            continue
    return ImageFont.load_default()


def _wrap_text(draw: ImageDraw.ImageDraw, text: str, font: Any, max_width: int) -> list[str]:
    words = (text or "").split()
    if not words:
        return []
    lines: list[str] = []
    cur = words[0]
    for w in words[1:]:
        candidate = f"{cur} {w}"
        bbox = draw.textbbox((0, 0), candidate, font=font)
        if bbox[2] - bbox[0] <= max_width:
            cur = candidate
        else:
            lines.append(cur)
            cur = w
    lines.append(cur)
    return lines


def generate_invoice_pdf(profile: dict[str, Any], invoice: dict[str, Any]) -> tuple[bytes, str]:
    """Generate a clean Navy, Cream & Gold A4 Invoice/Receipt PDF using Pillow.

    Returns (pdf_bytes, suggested_filename).
    """
    # A4 at ~150 DPI
    W, H = 1240, 1754
    NAVY = (10, 22, 40)
    NAVY_SOFT = (23, 49, 87)
    GOLD = (200, 162, 74)
    CREAM = (250, 246, 238)
    CREAM_ALT = (242, 234, 224)
    TEXT = (20, 34, 56)
    MUTED = (91, 107, 130)
    WHITE = (255, 255, 255)
    BORDER = (224, 213, 195)

    img = Image.new("RGB", (W, H), CREAM)
    draw = ImageDraw.Draw(img)

    f_title = _load_font(42, bold=True)
    f_h2 = _load_font(26, bold=True)
    f_sub = _load_font(20, bold=False)
    f_body = _load_font(22, bold=False)
    f_bold = _load_font(22, bold=True)
    f_small = _load_font(18, bold=False)
    f_total = _load_font(30, bold=True)

    business_name = str(profile.get("business_name") or invoice.get("business_name") or "Naidu Digital").strip()
    category = str(profile.get("category") or "business").upper()
    tagline = str(profile.get("tagline") or "").strip()
    address = str(profile.get("address") or "").strip()
    phone = str(profile.get("phone") or "").strip()
    email = str(profile.get("email") or "").strip()
    currency = str(invoice.get("currency") or profile.get("currency") or "₹").strip()
    thank_you = str(invoice.get("thank_you_message") or profile.get("thank_you_note") or "Thank you for your business!").strip()

    inv_no = str(invoice.get("invoice_number") or f"INV-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M')}").strip()
    inv_date = str(invoice.get("date") or datetime.now(timezone.utc).strftime("%Y-%m-%d")).strip()
    customer_name = str(invoice.get("customer_name") or "Valued Customer").strip()
    customer_phone = str(invoice.get("customer_phone") or invoice.get("to") or "").strip()
    doc_title = str(invoice.get("doc_title") or ("RECEIPT / BILL" if category == "HOSPITAL" else "INVOICE")).strip()

    # Header Banner
    draw.rectangle([0, 0, W, 240], fill=NAVY)
    draw.rectangle([0, 232, W, 242], fill=GOLD)
    draw.text((70, 56), business_name, fill=WHITE, font=f_title)
    y_sub = 114
    if tagline:
        draw.text((70, y_sub), tagline, fill=GOLD, font=f_sub)
        y_sub += 32
    contact_bits = [x for x in [phone, email, address] if x]
    if contact_bits:
        draw.text((70, y_sub), "  |  ".join(contact_bits)[:92], fill=(205, 218, 234), font=f_small)

    draw.text((W - 350, 62), doc_title, fill=GOLD, font=f_h2)
    draw.text((W - 350, 108), f"No: {inv_no}", fill=WHITE, font=f_sub)
    draw.text((W - 350, 140), f"Date: {inv_date}", fill=(205, 218, 234), font=f_sub)
    draw.text((W - 350, 172), f"Type: {category}", fill=(205, 218, 234), font=f_small)

    # Bill To Box
    y = 285
    draw.rounded_rectangle([70, y, W - 70, y + 115], radius=12, fill=WHITE, outline=BORDER, width=2)
    draw.text((98, y + 20), "BILLED TO", fill=GOLD, font=f_small)
    draw.text((98, y + 46), customer_name, fill=NAVY, font=f_h2)
    if customer_phone:
        draw.text((98, y + 80), f"Phone: {customer_phone}", fill=MUTED, font=f_small)

    # Items Table Header
    y = 435
    draw.rectangle([70, y, W - 70, y + 54], fill=NAVY_SOFT)
    draw.text((98, y + 15), "ITEM / DESCRIPTION", fill=WHITE, font=f_bold)
    draw.text((700, y + 15), "QTY", fill=WHITE, font=f_bold)
    draw.text((820, y + 15), "PRICE", fill=WHITE, font=f_bold)
    draw.text((1000, y + 15), "AMOUNT", fill=WHITE, font=f_bold)
    y += 54

    items = invoice.get("items") or []
    subtotal = 0.0
    if not isinstance(items, list) or not items:
        items = [{"name": "Service / Order", "qty": 1, "price": float(invoice.get("amount", 0) or 0)}]

    for idx, it in enumerate(items[:18]):
        name = str(it.get("name") or it.get("product") or "Item").strip()
        try:
            qty = float(it.get("qty", 1) or 1)
        except Exception:
            qty = 1.0
        try:
            price = float(it.get("price", 0) or 0)
        except Exception:
            price = 0.0
        amt = qty * price
        subtotal += amt

        row_bg = WHITE if idx % 2 == 0 else CREAM_ALT
        draw.rectangle([70, y, W - 70, y + 56], fill=row_bg, outline=BORDER, width=1)
        draw.text((98, y + 16), name[:42], fill=TEXT, font=f_body)
        draw.text((700, y + 16), f"{qty:g}", fill=TEXT, font=f_body)
        draw.text((820, y + 16), f"{currency}{price:,.2f}", fill=TEXT, font=f_body)
        draw.text((1000, y + 16), f"{currency}{amt:,.2f}", fill=NAVY, font=f_bold)
        y += 56

    try:
        discount = float(invoice.get("discount", 0) or 0)
    except Exception:
        discount = 0.0
    try:
        tax_percent = float(invoice.get("tax_percent", 0) or 0)
    except Exception:
        tax_percent = 0.0

    taxable = max(0.0, subtotal - discount)
    tax_amt = taxable * (tax_percent / 100.0)
    grand_total = taxable + tax_amt

    # Totals Box
    y += 32
    box_x = 690
    draw.rounded_rectangle([box_x, y, W - 70, y + 210], radius=12, fill=WHITE, outline=BORDER, width=2)
    draw.text((box_x + 28, y + 24), "Subtotal:", fill=MUTED, font=f_body)
    draw.text((box_x + 285, y + 24), f"{currency}{subtotal:,.2f}", fill=TEXT, font=f_bold)

    draw.text((box_x + 28, y + 64), "Discount:", fill=MUTED, font=f_body)
    draw.text((box_x + 285, y + 64), f"-{currency}{discount:,.2f}", fill=TEXT, font=f_body)

    draw.text((box_x + 28, y + 104), f"Tax ({tax_percent:g}%):", fill=MUTED, font=f_body)
    draw.text((box_x + 285, y + 104), f"{currency}{tax_amt:,.2f}", fill=TEXT, font=f_body)

    draw.rectangle([box_x + 18, y + 144, W - 88, y + 196], fill=NAVY)
    draw.text((box_x + 30, y + 154), "GRAND TOTAL", fill=GOLD, font=f_bold)
    draw.text((box_x + 255, y + 152), f"{currency}{grand_total:,.2f}", fill=WHITE, font=f_total)

    # Notes & Thank You
    notes = str(invoice.get("notes") or "").strip()
    ny = y + 255
    if notes:
        draw.text((70, ny), "NOTES", fill=GOLD, font=f_small)
        ny += 28
        for line in _wrap_text(draw, notes, f_body, W - 140)[:4]:
            draw.text((70, ny), line, fill=TEXT, font=f_body)
            ny += 30
        ny += 16

    draw.rounded_rectangle([70, max(ny, H - 250), W - 70, max(ny, H - 250) + 92], radius=10, fill=CREAM_ALT, outline=GOLD, width=2)
    ty_y = max(ny, H - 250) + 28
    for line in _wrap_text(draw, thank_you, f_bold, W - 200)[:2]:
        draw.text((100, ty_y), line, fill=NAVY, font=f_bold)
        ty_y += 28

    # Footer
    draw.rectangle([0, H - 64, W, H], fill=NAVY)
    draw.text((70, H - 44), f"Generated by ND WhatsApp Gateway  •  {business_name}", fill=(205, 218, 234), font=f_small)

    pdf_buf = io.BytesIO()
    img.save(pdf_buf, format="PDF", resolution=150.0)
    safe_no = re.sub(r"[^A-Za-z0-9_-]+", "_", inv_no)
    if safe_no.lower().startswith(("inv", "bill", "rec", "invoice", "receipt")):
        filename = f"{safe_no}.pdf"
    else:
        filename = f"Invoice_{safe_no}.pdf"
    return pdf_buf.getvalue(), filename
