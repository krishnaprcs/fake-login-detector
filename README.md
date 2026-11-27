# Fake Login Page Awareness Detector (PhishGuard)

A defensive cybersecurity awareness web application built with **Python, Flask, SQLite, HTML5, CSS3, JavaScript, and Bootstrap 5**. It evaluates suspicious login URLs using passive multi-factor heuristics without ever visiting target websites or storing credentials.

## Features
- **Passive Phishing Detection Engine (`detector.py`)**: Checks HTTPS usage, raw/obfuscated IP addresses, credential-lure keywords, brand impersonation, URL shorteners, excessive subdomains, suspicious URL characters (`@`, Punycode `xn--`, hyphens), risky TLDs, typosquatting, local threat intelligence, and optional Google Safe Browsing API.
- **Weighted Risk Scoring (0–100)**:
  - `0–29`: **LOW RISK** (still reminds users to verify domains manually)
  - `30–59`: **SUSPICIOUS**
  - `60–100`: **HIGH RISK**
- **SQLite Scan History (`database.py`)**: Stores scan metadata in `database/scans.db` with automatic password redaction and one-click Clear History.
- **Export & Reporting**: Copy structured reports to clipboard or download a generated `.pdf` report (`/report/<id>/pdf`).
- **Cybersecurity Education**: Dedicated Awareness Guide (`/awareness`) and About Project (`/about`) pages.

## Quick Setup (Windows 11 / VS Code PowerShell)

```powershell
cd "C:\Users\KRISHNA PRASAD\OneDrive\Desktop\NTTF\WEEKEND PROJECT\MINI PROJECT\fake-login-detector"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

## Running Tests

```powershell
.\.venv\Scripts\pytest.exe -v
```
