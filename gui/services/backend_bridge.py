"""
services/backend_bridge.py
===========================

Low-level adapter between the CustomTkinter frontend and the
SteganographyDetector backend.

Responsibilities
----------------
1. Inject the backend root directory onto sys.path so that the
   backend's bare-name imports (e.g. ``from detection_service import``)
   resolve correctly — then restore sys.path afterward.
2. Run the full detection pipeline in a single callable (`execute`).
3. Report granular progress via a caller-supplied callback so the
   scanning page can update its progress ring and labels in real time
   without ever blocking the Tkinter event loop.
4. Translate every backend result dict into one *Unified Result Object*
   whose keys exactly match what ``results.py``, ``history.py``, and
   ``dashboard.py`` already expect.

The GUI must never import any backend module directly — only this
bridge is allowed to do so.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sys
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, Optional

# ---------------------------------------------------------------------------
# Backend path resolution
# ---------------------------------------------------------------------------

BACKEND_ROOT = Path(__file__).resolve().parents[2]

log = logging.getLogger("stegdetect.bridge")


@contextmanager
def _backend_on_path():
    """Context manager that temporarily prepends the backend root to sys.path."""
    backend_str = str(BACKEND_ROOT)
    if backend_str not in sys.path:
        sys.path.insert(0, backend_str)
        inserted = True
    else:
        inserted = False
    try:
        yield
    finally:
        if inserted and backend_str in sys.path:
            sys.path.remove(backend_str)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _compute_sha256(file_path: str) -> str:
    """Return the hex SHA-256 digest of a file without reading it all at once."""
    h = hashlib.sha256()
    with open(file_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _format_size(size_bytes: int) -> str:
    """Human-readable file size string."""
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    if size_bytes < 1024 * 1024 * 1024:
        return f"{size_bytes / (1024 * 1024):.1f} MB"
    return f"{size_bytes / (1024 * 1024 * 1024):.2f} GB"


# Map backend file_type strings to the frontend display category
_TYPE_MAP: Dict[str, str] = {
    "image":  "Images",
    "audio":  "Audio",
    "video":  "Video",
    "pdf":    "Documents",
    "office": "Documents",
    "text":   "Text",
}


def _derive_status(
    steganography_detected: bool,
    confidence: float,
    overall_verdict: str,
) -> tuple[str, str]:
    """
    Return (status, threat_level) strings that the GUI badge/history use.

    Rules
    -----
    * "Threat"      if steganography detected AND confidence >= 65
    * "Suspicious"  if detected but confidence < 65, OR verdict flags it
    * "Safe"        otherwise
    """
    verdict_upper = (overall_verdict or "").upper()

    if steganography_detected and confidence >= 65.0:
        status = "Threat"
        if confidence >= 85.0:
            threat_level = "Critical"
        elif confidence >= 75.0:
            threat_level = "High"
        else:
            threat_level = "Medium"
    elif steganography_detected or "POSSIBLE" in verdict_upper:
        status = "Suspicious"
        threat_level = "Low"
    else:
        status = "Safe"
        threat_level = "None"

    return status, threat_level


def _build_metadata_summary(analysis: Dict[str, Any], file_type: str) -> str:
    """Build a human-readable metadata summary string from the analysis dict."""
    if not isinstance(analysis, dict):
        return "No metadata available."

    parts: list[str] = []

    # Image-specific
    if file_type == "image":
        w = analysis.get("width", 0)
        h = analysis.get("height", 0)
        ch = analysis.get("channels", 0)
        fs = analysis.get("file_size", 0)
        if w or h:
            parts.append(f"Dimensions: {w}×{h}px, {ch} channel(s), {_format_size(fs)}")

    # Audio-specific
    elif file_type == "audio":
        sr = analysis.get("sample_rate", 0)
        ch = analysis.get("channels", 0)
        dur = analysis.get("duration_seconds", 0.0)
        fmt = analysis.get("audio_format", "")
        if sr:
            parts.append(f"Format: {fmt or 'Unknown'}, {sr} Hz, {ch} ch, {dur:.2f}s duration")

    # Video-specific
    elif file_type == "video":
        fc = analysis.get("frame_count", 0)
        fps = analysis.get("fps", 0.0)
        dur = analysis.get("duration", 0.0)
        w = analysis.get("width", 0)
        h = analysis.get("height", 0)
        parts.append(f"{w}×{h}px, {fps:.1f} fps, {fc} frames, {dur:.2f}s")

    # PDF-specific
    elif file_type == "pdf":
        pc = analysis.get("page_count", 0)
        title = analysis.get("title") or "N/A"
        author = analysis.get("author") or "N/A"
        parts.append(f"{pc} page(s), Title: {title}, Author: {author}")

    # Office-specific
    elif file_type == "office":
        ft = analysis.get("file_type", "")
        title = analysis.get("title") or "N/A"
        author = analysis.get("author") or "N/A"
        parts.append(f"Type: {ft.upper()}, Title: {title}, Author: {author}")

    # Text-specific
    elif file_type == "text":
        enc = analysis.get("encoding", "utf-8")
        wc = analysis.get("word_count", 0)
        lc = analysis.get("line_count", 0)
        parts.append(f"Encoding: {enc}, {wc} words, {lc} lines")

    msg = analysis.get("message", "")
    if msg:
        parts.append(f"Detector: {msg}")

    return " | ".join(parts) if parts else "Metadata extracted successfully."


def _build_lsb_summary(analysis: Dict[str, Any], file_type: str) -> str:
    """Format the LSB analysis fields into a display string."""
    if not isinstance(analysis, dict):
        return "N/A"

    if file_type in ("pdf", "office"):
        emb = analysis.get("embedded_object_count", 0)
        ann = analysis.get("annotations_count", 0)
        zwc = analysis.get("zero_width_character_count", 0)
        hid = analysis.get("hidden_text_runs", 0)
        parts = []
        if emb:
            parts.append(f"{emb} embedded object(s)")
        if ann:
            parts.append(f"{ann} annotation(s)")
        if zwc:
            parts.append(f"{zwc} zero-width character(s) — SUSPICIOUS")
        if hid:
            parts.append(f"{hid} hidden text run(s) — SUSPICIOUS")
        return " | ".join(parts) if parts else "No embedded objects or hidden markup detected."

    if file_type == "text":
        zwc = analysis.get("zero_width_character_count", 0)
        trail = analysis.get("trailing_whitespace_count", 0)
        unusual = analysis.get("unusual_unicode_character_count", 0)
        parts = []
        if zwc:
            parts.append(f"{zwc} zero-width character(s) found — SUSPICIOUS")
        if unusual:
            parts.append(f"{unusual} unusual Unicode character(s)")
        if trail:
            parts.append(f"{trail} trailing whitespace occurrence(s)")
        return " | ".join(parts) if parts else "No whitespace or Unicode anomalies detected."

    if file_type == "video":
        fa = analysis.get("frames_analyzed", 0)
        sf = analysis.get("suspicious_frames", 0)
        ac = analysis.get("average_frame_confidence", 0.0)
        return (
            f"{fa} frames sampled, {sf} flagged as suspicious. "
            f"Average frame confidence: {ac:.1f}%"
        )

    # Image / Audio — real LSB data
    lsb_0 = analysis.get("lsb_zero_percentage", 0.0)
    lsb_1 = analysis.get("lsb_one_percentage", 0.0)
    entropy = analysis.get("lsb_entropy", 0.0)

    if lsb_0 == 0.0 and lsb_1 == 0.0:
        return "LSB data not available for this file type."

    balance = abs(lsb_0 - lsb_1)
    verdict = "ANOMALOUS — possible LSB substitution" if balance < 5.0 and entropy > 0.9 else "Normal distribution"
    return (
        f"LSB-0: {lsb_0:.2f}%  LSB-1: {lsb_1:.2f}%  "
        f"Entropy: {entropy:.4f}  —  {verdict}"
    )


def _build_noise_summary(analysis: Dict[str, Any], file_type: str) -> str:
    """Format noise / histogram / amplitude fields into a display string."""
    if not isinstance(analysis, dict):
        return "N/A"

    if file_type == "image":
        hist_score = analysis.get("histogram_anomaly_score", 0.0)
        verdict = "ELEVATED — histogram irregularities detected" if hist_score > 0.4 else "Normal"
        return f"Histogram anomaly score: {hist_score:.4f}  —  {verdict}"

    if file_type == "audio":
        rms = analysis.get("rms_energy", 0.0)
        dom = analysis.get("dominant_frequency_hz", 0.0)
        mag = analysis.get("average_spectrum_magnitude", 0.0)
        return (
            f"RMS Energy: {rms:.4f}  |  Dominant Freq: {dom:.1f} Hz  |  "
            f"Spectrum Magnitude: {mag:.2f}"
        )

    if file_type == "video":
        mc = analysis.get("maximum_frame_confidence", 0.0)
        return f"Peak frame confidence: {mc:.1f}%"

    return "N/A for this file type."


def _build_ai_summary(
    ml_prediction: Dict[str, Any],
    confidence: float,
    status: str,
) -> str:
    """Format the ML prediction block into a display string."""
    if not isinstance(ml_prediction, dict):
        return "ML model not available."

    label = ml_prediction.get("prediction_label") or ml_prediction.get("label")
    ml_conf = ml_prediction.get("confidence")
    msg = ml_prediction.get("message", "")

    if label is None and msg:
        return f"ML Predictor: {msg}"

    if label:
        conf_str = f"{float(ml_conf):.1f}%" if ml_conf is not None else f"{confidence:.1f}%"
        return f"ML Classification: {label}  —  Confidence: {conf_str}"

    # Fallback: use detector-level confidence
    prob_str = f"{confidence:.1f}%"
    if status == "Safe":
        return f"ML Predictor: {prob_str} probability — Clean (no steganography payload)"
    else:
        return f"ML Predictor: {prob_str} probability — Possible steganographic content"


def _build_dl_summary(raw_analysis: Dict[str, Any], confidence: float, status: str) -> str:
    """
    Format the deep-learning model prediction block into a display string.

    The current detection service does not provide a separate deep-learning
    prediction. Keep the explicit fallback until such a model is implemented.
    """
    dl_prediction = (
        raw_analysis.get("dl_prediction")
        or raw_analysis.get("deep_learning_prediction")
        or raw_analysis.get("cnn_prediction")
    )
    if not isinstance(dl_prediction, dict):
        return "DL model output not provided by backend for this file type."

    label = dl_prediction.get("prediction_label") or dl_prediction.get("label")
    dl_conf = dl_prediction.get("confidence")
    msg = dl_prediction.get("message", "")

    if label is None and msg:
        return f"DL Predictor: {msg}"

    if label:
        conf_str = f"{float(dl_conf) * 100:.1f}%" if dl_conf is not None else f"{confidence:.1f}%"
        return f"DL Classification: {label}  —  Confidence: {conf_str}"

    return "DL model output not provided by backend for this file type."


def _build_recommendation(
    status: str,
    file_type: str,
    analysis: Dict[str, Any],
    confidence: float,
) -> str:
    """Produce a human-readable action recommendation."""
    if status == "Safe":
        return (
            "SAFE: File displays clean statistical characteristics across all detection layers. "
            "No steganographic payload indicators found. Suitable for distribution."
        )

    category_map = {
        "image":  "image",
        "audio":  "audio file",
        "video":  "video",
        "pdf":    "PDF document",
        "office": "Office document",
        "text":   "text file",
    }
    cat = category_map.get(file_type, "file")

    if status == "Threat":
        specific = ""
        if file_type == "image":
            hist_score = analysis.get("histogram_anomaly_score", 0.0)
            if hist_score > 0.4:
                specific = " Histogram analysis confirms channel-level anomalies."
        elif file_type in ("pdf", "office"):
            zwc = analysis.get("zero_width_character_count", 0)
            hid = analysis.get("hidden_text_runs", 0)
            if zwc:
                specific = f" {zwc} zero-width character(s) detected — classic text steganography indicator."
            elif hid:
                specific = f" {hid} hidden text run(s) found in document structure."
        elif file_type == "text":
            zwc = analysis.get("zero_width_character_count", 0)
            if zwc:
                specific = f" {zwc} zero-width character(s) identified (SNOW / whitespace steganography)."

        return (
            f"CRITICAL: Steganographic payload detected in {cat} with {confidence:.1f}% confidence.{specific} "
            "Quarantine the file immediately and initiate forensic analysis. "
            "Do not execute or distribute."
        )

    # Suspicious
    return (
        f"WARNING: Anomalous statistical patterns detected in {cat} ({confidence:.1f}% suspicion score). "
        "Manual review is recommended. Monitor file provenance and restrict access until cleared."
    )


def _build_unified_result(
    file_path: str,
    sha256: str,
    raw_analysis: Dict[str, Any],
    report_path: str,
    detector_label: str = "Universal Detector",
    execution_time_seconds: float = 0.0,
) -> Dict[str, Any]:
    """
    Translate the raw backend ``analyze_file()`` result dict into the
    Unified Result Object expected by every frontend page.
    """
    path = Path(file_path)
    file_size_bytes = path.stat().st_size if path.exists() else 0
    file_type_raw = raw_analysis.get("file_type", "unknown")          # e.g. "image"
    file_type_display = _TYPE_MAP.get(file_type_raw, file_type_raw.capitalize())

    analysis_result = raw_analysis.get("analysis_result", {})
    if not isinstance(analysis_result, dict):
        analysis_result = {}

    inner_analysis = analysis_result.get("analysis", {})
    if not isinstance(inner_analysis, dict):
        inner_analysis = {}

    ml_prediction = raw_analysis.get("ml_prediction", {})
    if not isinstance(ml_prediction, dict):
        ml_prediction = {}

    steg_detected = bool(analysis_result.get("steganography_detected", False))
    raw_confidence = float(analysis_result.get("confidence", 0.0))
    overall_verdict = ""
    # Try the report-level overall_verdict if present
    if "overall_verdict" in raw_analysis:
        overall_verdict = raw_analysis["overall_verdict"]

    status, threat_level = _derive_status(steg_detected, raw_confidence, overall_verdict)
    confidence_str = f"{raw_confidence:.1f}%"

    # Entropy — prefer lsb_entropy, fall back to 0
    entropy_val = round(
        float(inner_analysis.get("lsb_entropy", 0.0)),
        4,
    )

    metadata_status = _build_metadata_summary(inner_analysis, file_type_raw)
    lsb_analysis    = _build_lsb_summary(inner_analysis, file_type_raw)
    noise_analysis   = _build_noise_summary(inner_analysis, file_type_raw)
    ai_prediction    = _build_ai_summary(ml_prediction, raw_confidence, status)
    dl_prediction    = _build_dl_summary(raw_analysis, raw_confidence, status)
    recommendation   = _build_recommendation(status, file_type_raw, inner_analysis, raw_confidence)

    return {
        # Identity
        "file_name":       path.name,
        "file_path":       str(path),
        "file_size":       _format_size(file_size_bytes),
        "file_type":       file_type_display,
        "sha256":          sha256,
        "date":            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        # Verdict
        "status":          status,
        "threat_level":    threat_level,
        "confidence":      confidence_str,
        "entropy":         entropy_val,
        # Detailed analysis strings (exactly what results.py expects)
        "metadata_status": metadata_status,
        "lsb_analysis":    lsb_analysis,
        "noise_analysis":  noise_analysis,
        "ai_prediction":   ai_prediction,   # kept for backward compatibility
        "ml_prediction":   ai_prediction,
        "dl_prediction":   dl_prediction,
        "recommendation":  recommendation,
        # Engine metadata
        "detector_used":     detector_label,
        "execution_time":    f"{execution_time_seconds:.2f}s",
        # Report
        "report_path":     report_path,
        # Raw data for advanced use
        "_raw_analysis":   raw_analysis,
    }


# ---------------------------------------------------------------------------
# Public execute function
# ---------------------------------------------------------------------------

class BackendBridge:
    """
    Executes the full steganography detection pipeline.

    All progress callbacks are invoked on the **calling thread** (which
    is a background thread managed by DetectionController).  The
    controller is responsible for marshalling those callbacks to the
    Tkinter main thread via ``widget.after(0, ...)``.

    Parameters
    ----------
    stop_event : threading.Event
        Set this from the GUI thread to request cancellation.
    """

    def __init__(self, stop_event=None):
        self._stop = stop_event

    # ------------------------------------------------------------------
    def _cancelled(self) -> bool:
        return self._stop is not None and self._stop.is_set()

    # ------------------------------------------------------------------
    def execute(
        self,
        file_path: str,
        progress_callback: Callable[[float, str], None],
        complete_callback: Callable[[Dict[str, Any]], None],
        error_callback:    Callable[[str], None],
    ) -> None:
        """
        Run the complete detection pipeline.

        Progress stages and their percentages
        --------------------------------------
        5%   Validating file
        15%  Computing SHA-256
        25%  Identifying file type
        35%  Selecting detector
        80%  Running detector  (long step — backend does the work here)
        88%  Generating report
        95%  Building result object
        100% Done
        """
        pipeline_start = time.monotonic()
        try:
            log.info("BackendBridge.execute started for: %s", file_path)

            # ── Stage 1: Validate ─────────────────────────────────────
            progress_callback(5.0, "Validating file integrity...")
            if self._cancelled():
                return

            with _backend_on_path():
                from file_validator import validate_all  # type: ignore
                from exceptions import (                 # type: ignore
                    FileMissingError,
                    EmptyFileError,
                    UnsupportedExtensionError,
                    FileTooLargeError,
                )
                try:
                    validate_all(file_path)
                except (FileMissingError, EmptyFileError,
                        UnsupportedExtensionError, FileTooLargeError) as exc:
                    error_callback(str(exc))
                    return
                except Exception as exc:
                    error_callback(f"Validation error: {exc}")
                    return

            log.info("File validation passed.")

            # ── Stage 2: SHA-256 ──────────────────────────────────────
            progress_callback(15.0, "Computing SHA-256 cryptographic hash...")
            if self._cancelled():
                return

            try:
                sha256 = _compute_sha256(file_path)
            except Exception as exc:
                error_callback(f"Hash computation failed: {exc}")
                return

            log.info("SHA-256: %s", sha256)

            # ── Stage 3: Identify file type ───────────────────────────
            progress_callback(25.0, "Identifying file type via magic bytes...")
            if self._cancelled():
                return

            with _backend_on_path():
                from file_identifier import identify_file_type  # type: ignore
                try:
                    file_type = identify_file_type(file_path)
                except Exception as exc:
                    error_callback(f"File type identification failed: {exc}")
                    return

            log.info("File type identified: %s", file_type)

            # ── Stage 4: Select detector ──────────────────────────────
            detector_label = {
                "image":  "Image Steganography Detector",
                "audio":  "Audio Steganography Detector",
                "video":  "Video Frame Analyser",
                "pdf":    "PDF Document Analyser",
                "office": "Office Document Analyser",
                "text":   "Text / Unicode Analyser",
            }.get(file_type, "Universal Detector")

            progress_callback(35.0, f"Selecting detector → {detector_label}...")
            if self._cancelled():
                return

            # ── Stage 5: Run detection ────────────────────────────────
            progress_callback(40.0, f"Running {detector_label}...")
            if self._cancelled():
                return

            with _backend_on_path():
                from detection_service import analyze_file  # type: ignore

                # Extra intermediate progress updates for long detectors
                import threading as _threading

                def _pulse():
                    """Bump progress from 40→80% in small steps during detection."""
                    pct = 40.0
                    while not self._cancelled() and pct < 80.0:
                        time.sleep(0.4)
                        pct = min(pct + 2.0, 79.0)
                        progress_callback(pct, f"Running {detector_label}...")

                pulse_thread = _threading.Thread(target=_pulse, daemon=True)
                pulse_thread.start()

                try:
                    raw_analysis = analyze_file(file_path)
                    if not isinstance(raw_analysis, dict):
                        raise ValueError("Detection service returned an invalid result")
                    if not raw_analysis.get("success"):
                        analysis_result = raw_analysis.get("analysis_result")
                        message = (
                            analysis_result.get("message")
                            if isinstance(analysis_result, dict)
                            else None
                        )
                        raise ValueError(message or "Detection service reported failure")
                except Exception as exc:
                    self._stop and self._stop.set()  # stop pulse
                    error_callback(f"Detection failed: {exc}")
                    return
                finally:
                    if self._stop:
                        self._stop.set()
                    pulse_thread.join(timeout=2.0)
                    # Reset stop event so cancel still works post-detection
                    if self._stop:
                        self._stop.clear()

            if self._cancelled():
                return

            progress_callback(82.0, "Analysing ML predictions...")
            log.info("Detection complete. success=%s", raw_analysis.get("success"))

            # ── Stage 6: Generate report ──────────────────────────────
            progress_callback(88.0, "Generating security report...")
            if self._cancelled():
                return

            report_path = ""
            with _backend_on_path():
                import report_generator as rg  # type: ignore
                try:
                    report_data = rg.generate_report(raw_analysis)
                    # Build a meaningful filename
                    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
                    safe_name = Path(file_path).stem.replace(" ", "_")
                    report_filename = f"stegdetect_{safe_name}_{ts}.json"
                    saved = rg.save_json_report(report_data, output_path=None)
                    # Re-save with better name in same folder
                    better_path = saved.parent / report_filename
                    saved.rename(better_path)
                    report_path = str(better_path)
                    log.info("Report saved: %s", report_path)
                except Exception as exc:
                    log.warning("Report generation failed (non-fatal): %s", exc)
                    report_path = ""

            # ── Stage 7: Build Unified Result ─────────────────────────
            progress_callback(95.0, "Preparing analysis results...")
            if self._cancelled():
                return

            elapsed_seconds = time.monotonic() - pipeline_start
            unified = _build_unified_result(
                file_path, sha256, raw_analysis, report_path,
                detector_label=detector_label,
                execution_time_seconds=elapsed_seconds,
            )

            progress_callback(100.0, "Analysis complete!")
            log.info("BackendBridge.execute finished. Status: %s", unified["status"])

            complete_callback(unified)

        except Exception as exc:
            log.exception("Unexpected error in BackendBridge.execute")
            if isinstance(exc, ModuleNotFoundError):
                error_callback(
                    f"Required backend module '{exc.name}' is unavailable from {BACKEND_ROOT}."
                )
            else:
                error_callback(f"Unexpected error during analysis:\n{exc}")


def analyze_image_security(file_path: str) -> Dict[str, Any]:
    """Run the existing image detector through the backend bridge boundary."""
    with _backend_on_path():
        from image_detector import analyze_image  # type: ignore

        return analyze_image(file_path)
