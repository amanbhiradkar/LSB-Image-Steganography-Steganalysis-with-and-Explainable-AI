"""
controllers/detection_controller.py
=====================================

GUI-facing entry point for the detection pipeline.

This controller:
  * Accepts a file path from the GUI
  * Spawns a single daemon background thread
  * Marshals all BackendBridge callbacks back to the Tkinter main
    thread using ``widget.after(0, ...)`` so the UI never freezes
  * Exposes a ``cancel()`` method that signals the bridge to stop
    processing as soon as possible

Architecture
------------
  ScanningPage (CTk widget)
       │
       ▼
  DetectionController.run_detection(...)
       │
       ├─ background thread
       │        │
       │        ▼
       │  BackendBridge.execute(...)
       │        │
       │        ├─ progress_callback  ─→  after(0, ...)  ─→  GUI update
       │        ├─ complete_callback  ─→  after(0, ...)  ─→  finish_scan()
       │        └─ error_callback     ─→  after(0, ...)  ─→  show error dialog
       │
       └─ cancel() → sets stop_event → bridge checks between stages
"""

from __future__ import annotations

import logging
import threading
from typing import Any, Callable, Dict, Optional

from services.backend_bridge import BackendBridge

log = logging.getLogger("stegdetect.controller")


class DetectionController:
    """
    Thread manager for the detection pipeline.

    Create one instance per application lifetime and call
    ``run_detection()`` for each scan the user initiates.
    """

    def __init__(self, root_widget):
        """
        Parameters
        ----------
        root_widget
            Any Tkinter widget that is alive for the application lifetime
            (typically the root ``StegDetectApp`` instance).  Used to
            schedule thread-safe callbacks via ``.after()``.
        """
        self._root = root_widget
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

    # ------------------------------------------------------------------
    def run_detection(
        self,
        file_path: str,
        progress_callback: Callable[[float, str], None],
        complete_callback: Callable[[Dict[str, Any]], None],
        error_callback: Callable[[str], None],
    ) -> None:
        """
        Start the detection pipeline in a background thread.

        All three callbacks are guaranteed to be invoked on the Tkinter
        main thread (via ``after``), so they may safely call any CTk
        widget method.

        Parameters
        ----------
        file_path        : Absolute path to the file to analyse.
        progress_callback: Called with ``(pct: float, step_text: str)``
                           multiple times during analysis.
        complete_callback: Called once with the Unified Result dict when
                           analysis succeeds.
        error_callback   : Called once with a human-readable error
                           message string if anything goes wrong.
        """
        # Safety: cancel any running scan first
        self.cancel()

        self._stop_event.clear()
        bridge = BackendBridge(stop_event=self._stop_event)

        def _safe_progress(pct: float, step: str) -> None:
            try:
                self._root.after(0, lambda p=pct, s=step: progress_callback(p, s))
            except Exception:
                pass

        def _safe_complete(result: Dict[str, Any]) -> None:
            try:
                self._root.after(0, lambda r=result: complete_callback(r))
            except Exception:
                pass

        def _safe_error(msg: str) -> None:
            try:
                self._root.after(0, lambda m=msg: error_callback(m))
            except Exception:
                pass

        def _worker():
            log.info("Detection thread started for: %s", file_path)
            bridge.execute(
                file_path=file_path,
                progress_callback=_safe_progress,
                complete_callback=_safe_complete,
                error_callback=_safe_error,
            )
            log.info("Detection thread finished.")

        self._thread = threading.Thread(target=_worker, name="StegDetect-Worker", daemon=True)
        self._thread.start()

    # ------------------------------------------------------------------
    def cancel(self) -> None:
        """
        Signal the current detection to stop as soon as possible.

        This sets a threading.Event that ``BackendBridge`` checks between
        pipeline stages.  The thread will exit cleanly; no callbacks will
        be fired after ``cancel()`` returns.
        """
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            log.info("Cancellation requested — waiting for worker thread...")
            self._thread.join(timeout=2.0)
        self._thread = None

    # ------------------------------------------------------------------
    @property
    def is_running(self) -> bool:
        """True if a detection thread is currently active."""
        return self._thread is not None and self._thread.is_alive()
