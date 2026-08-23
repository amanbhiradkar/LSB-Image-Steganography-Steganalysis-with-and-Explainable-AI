"""
pages/scanning.py
==================

Real scanning page.  Connects to the DetectionController which runs
the backend in a background thread.  All progress callbacks arrive on
the Tkinter main thread (marshalled by DetectionController), so every
widget update here is safe.
"""

import customtkinter as ctk
from tkinter import messagebox
from styles import colors, fonts
from widgets.progress_ring import ProgressRing
from widgets.buttons import CyberButton
from utils.constants import SCANNING_STEPS
from utils import scan_store


class ScanningPage(ctk.CTkFrame):
    """
    Live scanning view with a progress ring, linear bar, and step labels.
    Drives the DetectionController which runs the backend in a thread.
    """

    def __init__(self, master, on_complete=None, on_cancel=None,
                 detection_controller=None, **kwargs):
        super().__init__(master=master, fg_color="transparent", **kwargs)
        self.on_complete = on_complete
        self.on_cancel = on_cancel
        self.detection_controller = detection_controller

        # State
        self.file_details = None
        self.current_progress = 0.0
        self.running = False

        # Grid settings
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure((0, 4), weight=1)

        # ── Main card ────────────────────────────────────────────────
        self.card = ctk.CTkFrame(
            self,
            fg_color=colors.CARD,
            border_color=colors.CARD_BORDER,
            border_width=1,
            corner_radius=8,
            width=520,
            height=420,
        )
        self.card.grid(row=1, column=0, pady=20)
        self.card.grid_propagate(False)
        self.card.grid_columnconfigure(0, weight=1)

        # Header label
        self.status_header = ctk.CTkLabel(
            self.card,
            text="ENGINE INITIALIZATION...",
            font=fonts.SUBTITLE_FONT,
            text_color=colors.PRIMARY,
        )
        self.status_header.pack(pady=(20, 10))

        # Target file preview
        self.target_label = ctk.CTkLabel(
            self.card,
            text="Scanning: —",
            font=fonts.SMALL_BOLD_FONT,
            text_color=colors.TEXT_SECONDARY,
        )
        self.target_label.pack(pady=(0, 15))

        # Circular progress ring
        self.ring = ProgressRing(self.card, size=150, thickness=10, color=colors.PRIMARY)
        self.ring.pack(pady=10)

        # Linear progress bar
        self.bar_frame = ctk.CTkFrame(self.card, fg_color="transparent")
        self.bar_frame.pack(fill="x", padx=40, pady=10)

        self.progress_bar = ctk.CTkProgressBar(
            self.bar_frame,
            progress_color=colors.PRIMARY,
            fg_color=("EE1E4E8", "#1E293B"),
            height=6,
            corner_radius=3,
        )
        self.progress_bar.set(0)
        self.progress_bar.pack(fill="x", pady=2)

        # Step description label
        self.step_label = ctk.CTkLabel(
            self.card,
            text="Initializing analyzer engines...",
            font=fonts.SMALL_FONT,
            text_color=colors.TEXT_SECONDARY,
        )
        self.step_label.pack(pady=4)

        # Elapsed time label
        self.time_label = ctk.CTkLabel(
            self.card,
            text="Elapsed: 0s",
            font=fonts.MONO_SMALL_FONT,
            text_color=colors.TEXT_SECONDARY,
        )
        self.time_label.pack(pady=4)

        # Cancel button
        self.btn_cancel = CyberButton(
            self.card,
            text="🛑 ABORT SECURITY SCAN",
            variant="danger",
            command=self.cancel_scan,
            height=36,
            width=180,
        )
        self.btn_cancel.pack(pady=(15, 20))

        # Timer for elapsed time display
        self._elapsed_seconds = 0
        self._timer_id = None

    # ── Public API ────────────────────────────────────────────────────

    def start_scan(self, file_details: dict) -> None:
        """
        Called by the app when the user clicks Analyze.

        Resets all indicators and delegates to DetectionController.
        """
        self.file_details = file_details
        self.current_progress = 0.0
        self.running = True
        self._elapsed_seconds = 0

        # Reset UI
        fname = file_details.get("name", "unknown")
        fsize = file_details.get("size", "")
        self.target_label.configure(text=f"Scanning: {fname}  ({fsize})")
        self.status_header.configure(text="ENGINE INITIALIZATION...")
        self.step_label.configure(text="Starting detection pipeline...")
        self.time_label.configure(text="Elapsed: 0s")
        self.progress_bar.set(0.0)
        self.ring.refresh_theme()
        self.ring.set_value(0, "STARTING")
        self.btn_cancel.configure(state="normal")

        # Kick off elapsed-time counter
        self._tick_elapsed()

        # Start real backend detection
        if self.detection_controller:
            full_path = file_details.get("full_path", "")
            self.detection_controller.run_detection(
                file_path=full_path,
                progress_callback=self._on_progress,
                complete_callback=self._on_complete,
                error_callback=self._on_error,
            )
        else:
            # Fallback: should never happen in production
            self._on_error("Detection controller not initialised.")

    # ── Callbacks (called on Tkinter main thread by DetectionController) ──

    def _on_progress(self, pct: float, step_text: str) -> None:
        """Receives (pct: 0-100, step_text: str) from the backend thread."""
        if not self.running:
            return

        self.current_progress = pct
        self.progress_bar.set(pct / 100.0)
        self.ring.set_value(pct, "RUNNING")
        self.status_header.configure(text=f"SCANNING IN PROGRESS...  {int(pct)}%")
        self.step_label.configure(text=step_text)

    def _on_complete(self, unified_result: dict) -> None:
        """Called by the controller when detection succeeds."""
        if not self.running:
            return

        # Final UI state
        self.progress_bar.set(1.0)
        self.ring.set_value(100, "COMPLETE")
        self.status_header.configure(text="SCAN COMPLETE  ✓  100%")
        self.step_label.configure(text="Analysis finished — preparing report...")
        self.btn_cancel.configure(state="disabled")
        self._stop_timer()

        # Persist to history database (real, disk-backed scan store)
        scan_store.add_scan(unified_result)

        # Navigate to Results after a short pause (feels polished)
        self.after(700, lambda: self._finish(unified_result))

    def _on_error(self, message: str) -> None:
        """Called by the controller when detection encounters an error."""
        self.running = False
        self._stop_timer()
        self.btn_cancel.configure(state="disabled")
        self.ring.set_value(0, "ERROR")

        messagebox.showerror(
            "StegDetect AI — Analysis Error",
            f"The detection pipeline encountered an error:\n\n{message}\n\n"
            "Please check the file and try again.",
        )

        if self.on_cancel:
            self.on_cancel()

    def _finish(self, unified_result: dict) -> None:
        self.running = False
        if self.on_complete:
            self.on_complete(unified_result)

    # ── Cancel ───────────────────────────────────────────────────────

    def cancel_scan(self) -> None:
        """User pressed Abort — cancel detection and navigate back."""
        self.running = False
        self._stop_timer()
        if self.detection_controller:
            self.detection_controller.cancel()
        if self.on_cancel:
            self.on_cancel()

    # ── Elapsed timer ────────────────────────────────────────────────

    def _tick_elapsed(self) -> None:
        if not self.running:
            return
        self._elapsed_seconds += 1
        self.time_label.configure(text=f"Elapsed: {self._elapsed_seconds}s")
        self._timer_id = self.after(1000, self._tick_elapsed)

    def _stop_timer(self) -> None:
        if self._timer_id is not None:
            try:
                self.after_cancel(self._timer_id)
            except Exception:
                pass
            self._timer_id = None

    # ── Lifecycle ────────────────────────────────────────────────────

    def refresh_page(self) -> None:
        """Called when navigating away from this page."""
        self.running = False
        self._stop_timer()
