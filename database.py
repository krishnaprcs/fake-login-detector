"""
Database module for Fake Login Page Awareness Detector.
Manages SQLite persistence for URL scan history without storing any credentials.
"""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse, urlunparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_DIR = os.path.join(BASE_DIR, "database")
DB_PATH = os.path.join(DB_DIR, "scans.db")


def get_connection(db_path: str = DB_PATH) -> sqlite3.Connection:
    """Create and return a SQLite connection with row dictionary access."""
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str = DB_PATH) -> None:
    """Initialize the SQLite database schema if it does not already exist."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                domain TEXT NOT NULL,
                risk_score INTEGER NOT NULL CHECK(risk_score >= 0 AND risk_score <= 100),
                risk_classification TEXT NOT NULL,
                https_status TEXT NOT NULL,
                ip_status TEXT NOT NULL,
                keyword_status TEXT NOT NULL,
                details_json TEXT NOT NULL,
                scanned_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_scans_scanned_at
            ON scans (scanned_at DESC)
            """
        )
        conn.commit()


def sanitize_url_for_storage(raw_url: str) -> str:
    """
    Remove any embedded password from URL userinfo before storing in the database.
    Ensures credentials are never persisted even if accidentally pasted by a user.
    """
    try:
        parsed = urlparse(raw_url)
        if parsed.username or parsed.password:
            user_part = parsed.username or ""
            netloc = parsed.hostname or ""
            if ":" in netloc:
                netloc = f"[{netloc}]"
            if parsed.port:
                netloc = f"{netloc}:{parsed.port}"
            if parsed.password is not None:
                netloc = f"{user_part}:[REDACTED]@{netloc}"
            elif user_part:
                netloc = f"{user_part}@{netloc}"
            return urlunparse(
                (parsed.scheme, netloc, parsed.path, parsed.params, parsed.query, "")
            )
        # Strip fragments as well
        return urlunparse(
            (parsed.scheme, parsed.netloc, parsed.path, parsed.params, parsed.query, "")
        )
    except Exception:
        return raw_url[:500]


def save_scan(result: Dict[str, Any], db_path: str = DB_PATH) -> int:
    """
    Persist a completed URL scan result to SQLite and return the inserted row ID.
    """
    init_db(db_path)
    safe_url = sanitize_url_for_storage(result["url"])
    scanned_at = result.get("scanned_at") or datetime.now(timezone.utc).strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )

    payload = dict(result)
    payload["url"] = safe_url

    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (
                url,
                domain,
                risk_score,
                risk_classification,
                https_status,
                ip_status,
                keyword_status,
                details_json,
                scanned_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                safe_url,
                result.get("domain", "unknown"),
                int(result.get("risk_score", 0)),
                result.get("risk_classification", "LOW RISK"),
                result.get("https_summary", "Unknown"),
                result.get("ip_summary", "Unknown"),
                result.get("keyword_summary", "Unknown"),
                json.dumps(payload),
                scanned_at,
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)


def get_all_scans(limit: int = 100, db_path: str = DB_PATH) -> List[Dict[str, Any]]:
    """Retrieve recent scan records ordered newest-first."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, url, domain, risk_score, risk_classification,
                   https_status, ip_status, keyword_status, scanned_at
            FROM scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]


def get_scan_by_id(scan_id: int, db_path: str = DB_PATH) -> Optional[Dict[str, Any]]:
    """Retrieve full scan details for a given scan ID."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM scans WHERE id = ?",
            (scan_id,),
        ).fetchone()
        if not row:
            return None
        record = dict(row)
        try:
            details = json.loads(record["details_json"])
        except (json.JSONDecodeError, TypeError):
            details = {}
        details["id"] = record["id"]
        details["scanned_at"] = record["scanned_at"]
        return details


def clear_scans(db_path: str = DB_PATH) -> int:
    """Delete all scan history records and return the number of deleted rows."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.execute("DELETE FROM scans")
        conn.commit()
        return cursor.rowcount


def get_scan_stats(db_path: str = DB_PATH) -> Dict[str, int]:
    """Return aggregate counts of stored scans by risk classification."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN risk_classification = 'LOW RISK' THEN 1 ELSE 0 END) AS low_risk,
                SUM(CASE WHEN risk_classification = 'SUSPICIOUS' THEN 1 ELSE 0 END) AS suspicious,
                SUM(CASE WHEN risk_classification = 'HIGH RISK' THEN 1 ELSE 0 END) AS high_risk
            FROM scans
            """
        ).fetchone()
        return {
            "total": int(row["total"] or 0),
            "low_risk": int(row["low_risk"] or 0),
            "suspicious": int(row["suspicious"] or 0),
            "high_risk": int(row["high_risk"] or 0),
        }
