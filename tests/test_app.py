import os
import sys

import pytest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import app as flask_app_module
import database
from detector import URLValidationError, analyze_url, extract_urls_from_text


@pytest.fixture()
def client(tmp_path, monkeypatch):
    test_db = str(tmp_path / "test_scans.db")
    monkeypatch.setattr(database, "DB_PATH", test_db)

    # Patch default parameter lookup inside app module wrappers
    def _save_scan(res):
        return database.save_scan(res, db_path=test_db)

    def _get_all_scans(limit=100):
        return database.get_all_scans(limit=limit, db_path=test_db)

    def _get_scan_by_id(scan_id):
        return database.get_scan_by_id(scan_id, db_path=test_db)

    def _clear_scans():
        return database.clear_scans(db_path=test_db)

    def _get_scan_stats():
        return database.get_scan_stats(db_path=test_db)

    monkeypatch.setattr(flask_app_module, "save_scan", _save_scan)
    monkeypatch.setattr(flask_app_module, "get_all_scans", _get_all_scans)
    monkeypatch.setattr(flask_app_module, "get_scan_by_id", _get_scan_by_id)
    monkeypatch.setattr(flask_app_module, "clear_scans", _clear_scans)
    monkeypatch.setattr(flask_app_module, "get_scan_stats", _get_scan_stats)

    database.init_db(db_path=test_db)
    flask_app_module.app.config["TESTING"] = True
    with flask_app_module.app.test_client() as test_client:
        yield test_client


def test_validation_rejects_unsafe_and_malformed_urls():
    invalid_inputs = [
        "",
        "   ",
        "javascript:alert(1)",
        "file:///C:/Windows/win.ini",
        "data:text/html,<script>alert(1)</script>",
        "not a valid url with spaces",
        "justoneword",
        "https://" + ("a" * 2050) + ".com",
    ]
    for bad in invalid_inputs:
        with pytest.raises(URLValidationError):
            analyze_url(bad)


def test_legitimate_login_url_scores_low_risk():
    res = analyze_url("https://example.com/login")
    assert res["risk_classification"] == "LOW RISK"
    assert 0 <= res["risk_score"] <= 29
    assert res["domain"] == "example.com"


def test_shortened_http_url_scores_suspicious():
    res = analyze_url("http://bit.ly/3xAccountLogin")
    assert res["risk_classification"] == "SUSPICIOUS"
    assert 30 <= res["risk_score"] <= 59


def test_ip_based_phishing_url_scores_high_risk():
    res = analyze_url("http://192.168.1.50/paypal-verify-account/login.php")
    assert res["risk_classification"] == "HIGH RISK"
    assert 60 <= res["risk_score"] <= 100


def test_typosquat_and_risky_tld_scores_high_risk():
    res = analyze_url("https://paypa1-secure-verify.tk/signin")
    assert res["risk_classification"] == "HIGH RISK"
    assert res["risk_score"] >= 60


def test_userinfo_at_trick_flagged():
    res = analyze_url("https://accounts.google.com@evil-login-verify.xyz/auth")
    assert res["risk_score"] >= 60
    assert res["risk_classification"] == "HIGH RISK"


def test_credential_redaction_in_database(tmp_path):
    db_file = str(tmp_path / "redact.db")
    res = analyze_url("https://alice:MySecretPassword123@example.com/login")
    scan_id = database.save_scan(res, db_path=db_file)
    stored = database.get_scan_by_id(scan_id, db_path=db_file)
    assert stored is not None
    assert "MySecretPassword123" not in stored["url"]
    assert "[REDACTED]" in stored["url"]


def test_flask_pages_and_security_headers(client):
    for route in ("/", "/awareness", "/about", "/history"):
        resp = client.get(route)
        assert resp.status_code == 200
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert "Content-Security-Policy" in resp.headers


def test_scan_workflow_history_and_pdf_export(client):
    # Submit scan via form
    resp = client.post("/scan", data={"url": "https://example.com/login"}, follow_redirects=True)
    assert resp.status_code == 200
    assert b"LOW RISK" in resp.data
    assert b"https://example.com/login" in resp.data

    # Verify history contains the scan
    hist_resp = client.get("/history")
    assert hist_resp.status_code == 200
    assert b"example.com" in hist_resp.data

    # Verify PDF export generates valid PDF bytes
    pdf_resp = client.get("/report/1/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.mimetype == "application/pdf"
    assert pdf_resp.data.startswith(b"%PDF-1.4")
    assert pdf_resp.data.rstrip().endswith(b"%%EOF")

    # Clear history
    clear_resp = client.post("/history/clear", follow_redirects=True)
    assert clear_resp.status_code == 200
    assert b"No Scans Recorded Yet" in clear_resp.data


def test_scan_rejects_invalid_input_gracefully(client):
    resp = client.post("/scan", data={"url": "javascript:alert(1)"})
    assert resp.status_code == 400
    assert b"Unsupported or unsafe URL scheme" in resp.data


def test_api_scan_endpoint(client):
    ok = client.post("/api/scan", json={"url": "https://paypa1-secure-verify.tk/signin"})
    assert ok.status_code == 200
    data = ok.get_json()
    assert data["risk_classification"] == "HIGH RISK"
    assert len(data["checks"]) == 8

    bad = client.post("/api/scan", json={"url": ""})
    assert bad.status_code == 400
    assert "error" in bad.get_json()


def test_extract_links_and_bulk_scan(client):
    sample_msg = (
        "Alert! Visit https://example.com/login, or http://bit.ly/3xAccountLogin. "
        "Ignore https://example.com/login duplicate."
    )
    extracted = extract_urls_from_text(sample_msg)
    assert extracted == ["https://example.com/login", "http://bit.ly/3xAccountLogin"]

    api_resp = client.post("/api/extract-links", json={"text": sample_msg})
    assert api_resp.status_code == 200
    assert api_resp.get_json()["count"] == 2

    bulk_resp = client.post(
        "/bulk-scan",
        data={
            "urls": "https://example.com/login\nhttps://paypa1-secure-verify.tk/signin\njavascript:alert(1)"
        },
    )
    assert bulk_resp.status_code == 200
    assert b"Bulk URL Analysis Results" in bulk_resp.data
    assert b"Skipped Invalid Entries (1)" in bulk_resp.data


def test_json_csv_export_and_quiz_page(client):
    client.post("/scan", data={"url": "https://example.com/login"})

    json_resp = client.get("/report/1/json")
    assert json_resp.status_code == 200
    assert json_resp.mimetype == "application/json"
    assert json_resp.get_json()["domain"] == "example.com"

    csv_resp = client.get("/history/export.csv")
    assert csv_resp.status_code == 200
    assert csv_resp.mimetype == "text/csv"
    assert b"URL,Domain,Risk Score" in csv_resp.data
    assert b"example.com" in csv_resp.data

    quiz_resp = client.get("/quiz")
    assert quiz_resp.status_code == 200
    assert b"Spot the Fake Login URL" in quiz_resp.data
