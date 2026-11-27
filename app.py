"""
Flask Web Application for Fake Login Page Awareness Detector.

Defensive cybersecurity awareness tool:
- Validates all user inputs and handles errors gracefully.
- Never stores credentials or automatically visits scanned URLs.
- Applies strict HTTP security headers.
"""

from __future__ import annotations

import csv
import io
import json
import os
import textwrap
from typing import Any, Dict, List

from dotenv import load_dotenv
from flask import (
    Flask,
    Response,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)

from database import (
    clear_scans,
    get_all_scans,
    get_scan_by_id,
    get_scan_stats,
    init_db,
    save_scan,
)
from detector import URLValidationError, analyze_url, extract_urls_from_text

MAX_BULK_URLS = 10

load_dotenv()

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("FLASK_SECRET_KEY", os.urandom(24).hex())
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024  # 64 KB max request payload

# Initialize SQLite database at startup
init_db()

SAMPLE_URLS = [
    {
        "label": "Legitimate Login Pattern",
        "url": "https://example.com/login",
        "badge": "Safe Example",
        "badge_class": "success",
    },
    {
        "label": "Shortened URL",
        "url": "http://bit.ly/3xAccountLogin",
        "badge": "Suspicious Example",
        "badge_class": "warning",
    },
    {
        "label": "Brand Spoof + Risky TLD",
        "url": "https://paypa1-secure-verify.tk/signin",
        "badge": "High Risk Example",
        "badge_class": "danger",
    },
    {
        "label": "IP-Based Phishing Lure",
        "url": "http://192.168.1.50/paypal-verify-account/login.php",
        "badge": "High Risk Example",
        "badge_class": "danger",
    },
]


@app.after_request
def add_security_headers(response: Response) -> Response:
    """Attach defensive HTTP security headers to all responses."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.googleapis.com; "
        "font-src 'self' https://cdnjs.cloudflare.com https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none';"
    )
    return response


def _escape_pdf_text(text: str) -> str:
    """Escape special characters and coerce to WinAnsi/ASCII-safe text for PDF 1.4."""
    safe = text.encode("latin-1", errors="replace").decode("latin-1")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def build_scan_pdf(scan: Dict[str, Any]) -> bytes:
    """
    Generate a clean, multi-line PDF 1.4 report for a scan result using pure Python.
    """
    lines: List[str] = [
        "FAKE LOGIN PAGE AWARENESS DETECTOR - SCAN REPORT",
        "=" * 64,
        f"Scan ID          : #{scan.get('id', 'N/A')}",
        f"Scanned At       : {scan.get('scanned_at', 'N/A')}",
        f"Website URL      : {scan.get('url', 'N/A')}",
        f"Registered Domain: {scan.get('domain', 'N/A')}",
        f"Hostname         : {scan.get('hostname', 'N/A')}",
        f"Scheme           : {scan.get('scheme', 'N/A')}",
        f"Risk Score       : {scan.get('risk_score', 0)} / 100",
        f"Classification   : {scan.get('risk_classification', 'N/A')}",
        "",
        "DISCLAIMER:",
        "Heuristic Risk Estimate only. A low-risk result does not guarantee",
        "a website is safe. Always verify official domains independently.",
        "",
        "SECURITY CHECK BREAKDOWN:",
        "-" * 64,
    ]

    for chk in scan.get("checks", []):
        header = (
            f"[{chk.get('status', 'INFO')}] {chk.get('name', '')} "
            f"(Risk: {chk.get('risk', 'Low')}, Impact: +{chk.get('score_impact', 0)})"
        )
        lines.append(header)
        for wrapped in textwrap.wrap(chk.get("details", ""), width=78):
            lines.append(f"    {wrapped}")
        lines.append("")

    lines.append("RECOMMENDATIONS:")
    lines.append("-" * 64)
    for idx, rec in enumerate(scan.get("recommendations", []), start=1):
        for w_idx, wrapped in enumerate(textwrap.wrap(rec, width=76)):
            prefix = f"{idx}. " if w_idx == 0 else "   "
            lines.append(f"{prefix}{wrapped}")

    # Paginate into ~46 lines per Letter page (612 x 792)
    lines_per_page = 46
    pages_lines = [
        lines[i : i + lines_per_page] for i in range(0, len(lines), lines_per_page)
    ] or [["No scan data available."]]

    objects: List[bytes] = []
    # Object 1: Catalog, Object 2: Pages, Object 3: Font (Courier)
    page_obj_ids: List[int] = []
    next_obj_id = 4

    content_streams: List[bytes] = []
    for page in pages_lines:
        stream_cmds = ["BT", "/F1 9.5 Tf", "45 745 Td", "14 TL"]
        for line_idx, line in enumerate(page):
            escaped = _escape_pdf_text(line)
            if line_idx == 0:
                stream_cmds.append(f"({escaped}) Tj")
            else:
                stream_cmds.append(f"T* ({escaped}) Tj")
        stream_cmds.append("ET")
        stream_bytes = "\n".join(stream_cmds).encode("latin-1")
        content_streams.append(stream_bytes)

    # Build page + content objects
    page_and_content_objs: List[tuple[int, bytes]] = []
    for stream_bytes in content_streams:
        page_id = next_obj_id
        content_id = next_obj_id + 1
        next_obj_id += 2
        page_obj_ids.append(page_id)

        page_dict = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"
        ).encode("latin-1")
        content_obj = (
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("latin-1")
            + stream_bytes
            + b"\nendstream"
        )
        page_and_content_objs.append((page_id, page_dict))
        page_and_content_objs.append((content_id, content_obj))

    kids_str = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(f"<< /Type /Pages /Kids [{kids_str}] /Count {len(page_obj_ids)} >>".encode("latin-1"))
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")
    for _, obj_bytes in page_and_content_objs:
        objects.append(obj_bytes)

    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: List[int] = [0]
    for idx, obj_body in enumerate(objects, start=1):
        offsets.append(buf.tell())
        buf.write(f"{idx} 0 obj\n".encode("latin-1"))
        buf.write(obj_body)
        buf.write(b"\nendobj\n")

    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(objects) + 1}\n".encode("latin-1"))
    buf.write(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        buf.write(f"{offset:010d} 00000 n \n".encode("latin-1"))

    buf.write(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF"
        ).encode("latin-1")
    )
    return buf.getvalue()


@app.route("/", methods=["GET"])
def index() -> str:
    """Render the cybersecurity landing page and URL scanner."""
    stats = get_scan_stats()
    return render_template("index.html", stats=stats, sample_urls=SAMPLE_URLS)


@app.route("/scan", methods=["POST"])
def scan_url() -> Any:
    """Validate and analyze a submitted URL, save to SQLite, and show results."""
    raw_url = request.form.get("url", "")
    try:
        result = analyze_url(raw_url)
    except URLValidationError as exc:
        flash(str(exc), "danger")
        stats = get_scan_stats()
        return (
            render_template(
                "index.html",
                stats=stats,
                sample_urls=SAMPLE_URLS,
                entered_url=raw_url,
            ),
            400,
        )

    scan_id = save_scan(result)
    return redirect(url_for("view_result", scan_id=scan_id))


@app.route("/result/<int:scan_id>", methods=["GET"])
def view_result(scan_id: int) -> Any:
    """Render the detailed scan analysis page for a stored scan."""
    scan = get_scan_by_id(scan_id)
    if not scan:
        flash("Requested scan report was not found.", "warning")
        return redirect(url_for("history"))
    return render_template("result.html", scan=scan)


@app.route("/report/<int:scan_id>/pdf", methods=["GET"])
def download_pdf(scan_id: int) -> Any:
    """Download a PDF scan report for the specified scan ID."""
    scan = get_scan_by_id(scan_id)
    if not scan:
        flash("Scan report not found for PDF export.", "warning")
        return redirect(url_for("history"))

    pdf_bytes = build_scan_pdf(scan)
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="phishguard-scan-{scan_id}.pdf"'
        },
    )


@app.route("/report/<int:scan_id>/json", methods=["GET"])
def download_json(scan_id: int) -> Any:
    """Download a structured JSON scan report for the specified scan ID."""
    scan = get_scan_by_id(scan_id)
    if not scan:
        flash("Scan report not found for JSON export.", "warning")
        return redirect(url_for("history"))

    payload = json.dumps(scan, indent=2)
    return Response(
        payload,
        mimetype="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="phishguard-scan-{scan_id}.json"'
        },
    )


@app.route("/bulk-scan", methods=["POST"])
def bulk_scan() -> Any:
    """Analyze up to MAX_BULK_URLS newline-separated URLs and display comparative results."""
    raw_block = request.form.get("urls", "")
    lines = [line.strip() for line in raw_block.splitlines() if line.strip()]
    if not lines:
        flash("Please enter at least one URL (one per line) for bulk analysis.", "danger")
        return redirect(url_for("index"))

    truncated = len(lines) > MAX_BULK_URLS
    targets = lines[:MAX_BULK_URLS]

    results: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []
    for item in targets:
        try:
            res = analyze_url(item)
            scan_id = save_scan(res)
            res["id"] = scan_id
            results.append(res)
        except URLValidationError as exc:
            errors.append({"input": item, "error": str(exc)})

    summary = {
        "submitted": len(targets),
        "analyzed": len(results),
        "failed": len(errors),
        "low_risk": sum(1 for r in results if r["risk_classification"] == "LOW RISK"),
        "suspicious": sum(1 for r in results if r["risk_classification"] == "SUSPICIOUS"),
        "high_risk": sum(1 for r in results if r["risk_classification"] == "HIGH RISK"),
        "truncated": truncated,
    }
    return render_template(
        "bulk_result.html", results=results, errors=errors, summary=summary
    )


@app.route("/api/extract-links", methods=["POST"])
def api_extract_links() -> Any:
    """Safely extract http(s) links from pasted email or SMS text."""
    payload = request.get_json(silent=True) or {}
    raw_text = payload.get("text", "")
    if not isinstance(raw_text, str) or not raw_text.strip():
        return jsonify({"error": "Please paste message text to extract links."}), 400
    if len(raw_text) > 15000:
        return jsonify({"error": "Message text exceeds 15,000 character limit."}), 400

    urls = extract_urls_from_text(raw_text, max_urls=MAX_BULK_URLS)
    return jsonify({"urls": urls, "count": len(urls)}), 200


def _csv_safe(value: Any) -> str:
    """Neutralize CSV formula injection (Excel/Sheets) for string cells."""
    text = str(value if value is not None else "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


@app.route("/history/export.csv", methods=["GET"])
def export_history_csv() -> Response:
    """Export stored scan history to a sanitized CSV file."""
    scans = get_all_scans(limit=500)
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "ID",
            "URL",
            "Domain",
            "Risk Score",
            "Risk Classification",
            "HTTPS Status",
            "IP Status",
            "Keyword Status",
            "Scanned At",
        ]
    )
    for row in scans:
        writer.writerow(
            [
                row["id"],
                _csv_safe(row["url"]),
                _csv_safe(row["domain"]),
                row["risk_score"],
                _csv_safe(row["risk_classification"]),
                _csv_safe(row["https_status"]),
                _csv_safe(row["ip_status"]),
                _csv_safe(row["keyword_status"]),
                _csv_safe(row["scanned_at"]),
            ]
        )

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": 'attachment; filename="phishguard-history.csv"'},
    )


@app.route("/quiz", methods=["GET"])
def quiz() -> str:
    """Render the interactive Spot-the-Fake-Login phishing awareness quiz."""
    return render_template("quiz.html")


@app.route("/history", methods=["GET"])
def history() -> str:
    """Display stored scan history from SQLite."""
    scans = get_all_scans(limit=100)
    stats = get_scan_stats()
    return render_template("history.html", scans=scans, stats=stats)


@app.route("/history/clear", methods=["POST"])
def clear_history() -> Any:
    """Clear all saved scan history records."""
    deleted = clear_scans()
    flash(f"Cleared {deleted} scan record(s) from history.", "info")
    return redirect(url_for("history"))


@app.route("/awareness", methods=["GET"])
def awareness() -> str:
    """Render the cybersecurity education & phishing awareness guide."""
    return render_template("awareness.html")


@app.route("/about", methods=["GET"])
def about() -> str:
    """Render the project overview, architecture, limitations, and future scope."""
    return render_template("about.html")


@app.route("/api/scan", methods=["POST"])
def api_scan() -> Any:
    """JSON API endpoint for URL phishing analysis."""
    payload = request.get_json(silent=True) or {}
    raw_url = payload.get("url", "")
    try:
        result = analyze_url(raw_url)
    except URLValidationError as exc:
        return jsonify({"error": str(exc)}), 400

    scan_id = save_scan(result)
    result["id"] = scan_id
    return jsonify(result), 200


@app.errorhandler(404)
def not_found(_err: Any) -> Any:
    """Handle 404 errors gracefully."""
    if request.path.startswith("/api/"):
        return jsonify({"error": "Endpoint not found."}), 404
    flash("The requested page does not exist.", "warning")
    return redirect(url_for("index"))


@app.errorhandler(500)
def internal_error(_err: Any) -> Any:
    """Handle unexpected server errors safely without leaking stack traces."""
    if request.path.startswith("/api/"):
        return jsonify({"error": "Internal server error."}), 500
    flash("An unexpected error occurred while processing your request.", "danger")
    return redirect(url_for("index"))


if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    debug_mode = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    app.run(host="127.0.0.1", port=port, debug=debug_mode)
