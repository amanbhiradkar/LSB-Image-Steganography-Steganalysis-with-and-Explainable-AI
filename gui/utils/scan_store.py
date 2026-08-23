"""
utils/scan_store.py
====================

Persistent scan history store.

Why this exists
----------------
``utils/dummy_data.py`` is an in-memory-only mock database: every entry
disappears the moment the app closes, and it was never meant to hold
real detection results. ``ScanningPage`` was already appending real
Unified Result Objects (see ``services/backend_bridge.py``) into that
same in-memory list, which meant:

  * real scans vanished on restart
  * real scans were permanently mixed in with 6 hardcoded demo rows
  * Dashboard / History stats were computed from that mixed, volatile list

This module replaces that role. It is a thin, dependency-free JSON-file
store that:

  1. Seeds itself once from ``dummy_data.MOCK_SCANS_BASE`` so the UI
     still looks populated on a completely fresh install (nice for demos).
  2. Persists every real completed scan to disk (``data/scan_history.json``
     next to the project root) so history survives app restarts.
  3. Exposes the same shape of helper functions the pages already expect
     (``get_stats``, ``get_recent_scans``, ``add_scan``, ``delete_scan``)
     so page code changes are minimal.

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

from utils import dummy_data

log = logging.getLogger("stegdetect.scan_store")

# Store the history file inside the frontend project's own "data" folder,
# next to (not inside) the backend, so it works regardless of where the
# backend lives on this machine.
_DATA_DIR = Path(__file__).resolve().parent.parent / "data"
_STORE_PATH = _DATA_DIR / "scan_history.json"

_lock = threading.Lock()
_cache: Optional[List[Dict[str, Any]]] = None


def _ensure_loaded() -> List[Dict[str, Any]]:
    """Load the store from disk on first use, seeding demo data if needed."""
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
            # First run: seed with the existing demo rows so the UI isn't
            # empty, and so this remains visually identical to before.
            _cache = [dict(row) for row in dummy_data.MOCK_SCANS_BASE]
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
    """Return every stored scan (real + any seeded demo rows), newest last."""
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
