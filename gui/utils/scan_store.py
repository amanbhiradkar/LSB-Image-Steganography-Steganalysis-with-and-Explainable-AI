"""
utils/scan_store.py
====================

Persistent scan history store.

Why this exists
----------------
This module stores actual completed scans in a JSON file under
``gui/data/scan_history.json``. A new installation starts with an empty
history; no sample or synthetic scan results are seeded.

The GUI pages import ONLY this module for history data — never the
backend or ``dummy_data`` directly — preserving the existing
GUI → Controller → Bridge → Service architecture boundary.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

log = logging.getLogger("stegdetect.scan_store")

_DATA_DIR = Path(__file__).resolve().parent.parent / "data"
_STORE_PATH = _DATA_DIR / "scan_history.json"

_lock = threading.RLock()
_cache: Optional[List[Dict[str, Any]]] = None


def _ensure_loaded() -> List[Dict[str, Any]]:
    """Load existing history, or initialize an empty store on first use."""
    global _cache
    if _cache is not None:
        return _cache

    with _lock:
        if _cache is not None:
            return _cache

        if _STORE_PATH.exists():
            try:
                with open(_STORE_PATH, "r", encoding="utf-8") as fh:
                    _cache = json.load(fh)
                if not isinstance(_cache, list):
                    raise ValueError("scan_history.json did not contain a list")
            except Exception as exc:
                log.warning(
                    "Could not read %s (%s) — starting with an empty history.",
                    _STORE_PATH, exc,
                )
                _cache = []
        else:
            _cache = []
            _save()

        return _cache


def _save() -> None:
    """Persist the in-memory cache to disk."""
    try:
        _DATA_DIR.mkdir(parents=True, exist_ok=True)
        tmp_path = _STORE_PATH.with_suffix(".json.tmp")
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(_cache, fh, indent=2, default=str)
        os.replace(tmp_path, _STORE_PATH)
    except Exception as exc:
        log.error("Failed to persist scan history to %s: %s", _STORE_PATH, exc)


# ---------------------------------------------------------------------------
# Public API — mirrors the functions pages previously called on dummy_data
# ---------------------------------------------------------------------------

def get_all_scans() -> List[Dict[str, Any]]:
    """Return every stored scan, newest last."""
    return list(_ensure_loaded())


def get_stats() -> Dict[str, int]:
    """Compute dashboard card metrics from real, persisted scan data."""
    scans = _ensure_loaded()
    total = len(scans)
    threats = sum(1 for s in scans if s.get("status") == "Threat")
    suspicious = sum(1 for s in scans if s.get("status") == "Suspicious")
    safe = sum(1 for s in scans if s.get("status") == "Safe")
    reports = sum(1 for s in scans if s.get("report_path"))

    return {
        "total_scanned": total,
        "threats_detected": threats,
        "suspicious_detected": suspicious,
        "safe_detected": safe,
        "reports_generated": reports,
    }


def get_recent_scans(limit: int = 6) -> List[Dict[str, Any]]:
    """Return the most recent scans, sorted newest-first by date string."""
    scans = _ensure_loaded()
    sorted_scans = sorted(scans, key=lambda s: s.get("date", ""), reverse=True)
    return sorted_scans[:limit]


def add_scan(scan_record: Dict[str, Any]) -> None:
    """Append a completed Unified Result Object and persist it immediately."""
    with _lock:
        scans = _ensure_loaded()
        scans.append(dict(scan_record))
        _save()


def delete_scan(sha256: str) -> None:
    """Remove a scan (matched by SHA-256) and persist the change."""
    global _cache
    with _lock:
        scans = _ensure_loaded()
        _cache = [s for s in scans if s.get("sha256") != sha256]
        _save()


def clear_all() -> None:
    """Remove every stored scan. Not wired to any button; available for tests."""
    global _cache
    with _lock:
        _cache = []
        _save()


def get_daily_scan_counts(days: int = 7) -> Dict[str, int]:
    """
    Aggregate scan counts by date for the last N days.
    Returns a dict with date strings as keys and scan counts as values.
    """
    from datetime import datetime, timedelta

    scans = _ensure_loaded()
    if not scans:
        return {}

    # Calculate date range
    today = datetime.now()
    date_counts = {}

    # Initialize all days with 0
    for i in range(days):
        date = today - timedelta(days=days - 1 - i)
        date_str = date.strftime("%Y-%m-%d")
        date_counts[date_str] = 0

    # Count scans per date
    for scan in scans:
        date_str = scan.get("date", "")
        if date_str:
            # Extract just the date part (YYYY-MM-DD)
            scan_date = date_str.split()[0] if " " in date_str else date_str
            if scan_date in date_counts:
                date_counts[scan_date] += 1

    return date_counts


def get_entropy_values() -> Dict[str, list]:
    """
    Extract entropy values from all scans, separated by status.
    Returns {"clean": [...], "stego": [...]} with actual entropy values.
    """
    scans = _ensure_loaded()
    clean_entropies = []
    stego_entropies = []

    for scan in scans:
        entropy = scan.get("entropy")
        if isinstance(entropy, (int, float)):
            status = scan.get("status", "").lower()
            if status == "safe":
                clean_entropies.append(float(entropy))
            elif status in ("threat", "suspicious"):
                stego_entropies.append(float(entropy))

    return {"clean": clean_entropies, "stego": stego_entropies}
