"""GUI page for security evaluation of LSB steganography."""

from pathlib import Path
import sys
import threading
from tkinter import filedialog, messagebox

import customtkinter as ctk

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from security_evaluation import SecurityEvaluator, calculate_security_summary
from styles import colors, fonts
from widgets.buttons import CyberButton


class SecurityEvaluationPage(ctk.CTkFrame):
    """GUI for Phase 8 security evaluation."""

    def __init__(self, master, **kwargs):
        super().__init__(master=master, fg_color="transparent", **kwargs)
        self.cover_path = None
        self.secret_path = None
        self.output_dir = None
        self.evaluator = None
        self.results_csv = None
        self.summary = None
        self.is_running = False

        self.grid_columnconfigure(0, weight=1)
        self.scroll = ctk.CTkScrollableFrame(
            self,
            fg_color=colors.CARD,
            border_color=colors.CARD_BORDER,
            border_width=1,
            corner_radius=8,
        )
        self.scroll.grid(row=0, column=0, sticky="nsew", padx=18, pady=12)
        self.scroll.grid_columnconfigure(0, weight=1)

        self._section_title("SECURITY EVALUATION")

        # Cover image selection
        cover_row = ctk.CTkFrame(self.scroll, fg_color="transparent")
        cover_row.grid(row=1, column=0, sticky="ew", padx=12, pady=6)
        CyberButton(
            cover_row,
            text="Browse",
            variant="outline",
            command=self.select_cover,
        ).pack(side="left", padx=(0, 10))
        self.cover_label = self._label(cover_row, "Cover Image: not selected")
        self.cover_label.pack(side="left", fill="x", expand=True)

        # Secret image selection
        secret_row = ctk.CTkFrame(self.scroll, fg_color="transparent")
        secret_row.grid(row=2, column=0, sticky="ew", padx=12, pady=6)
        CyberButton(
            secret_row,
            text="Browse",
            variant="outline",
            command=self.select_secret,
        ).pack(side="left", padx=(0, 10))
        self.secret_label = self._label(secret_row, "Secret Image: not selected")
        self.secret_label.pack(side="left", fill="x", expand=True)

        # Output directory selection
        output_row = ctk.CTkFrame(self.scroll, fg_color="transparent")
        output_row.grid(row=3, column=0, sticky="ew", padx=12, pady=6)
        CyberButton(
            output_row,
            text="Browse",
            variant="outline",
            command=self.select_output,
        ).pack(side="left", padx=(0, 10))
        self.output_label = self._label(output_row, "Output Directory: not selected")
        self.output_label.pack(side="left", fill="x", expand=True)

        # Run security test button
        run_row = ctk.CTkFrame(self.scroll, fg_color="transparent")
        run_row.grid(row=4, column=0, sticky="ew", padx=12, pady=8)
        self.run_button = CyberButton(
            run_row,
            text="RUN SECURITY TEST",
            variant="success",
            command=self.run_security_test,
        )
        self.run_button.pack(side="left")

        # Progress
        progress_title = ctk.CTkLabel(
            self.scroll,
            text="PROGRESS",
            font=fonts.SUBTITLE_FONT,
            text_color=colors.PRIMARY,
            anchor="w",
        )
        progress_title.grid(row=5, column=0, sticky="ew", padx=12, pady=(12, 6))
        self.progress_label = self._label(self.scroll, "Status: Ready")
        self.progress_label.grid(row=6, column=0, sticky="ew", padx=12, pady=3)

        # Security test results
        results_title = ctk.CTkLabel(
            self.scroll,
            text="SECURITY TEST RESULTS",
            font=fonts.SUBTITLE_FONT,
            text_color=colors.PRIMARY,
            anchor="w",
        )
        results_title.grid(row=7, column=0, sticky="ew", padx=12, pady=(12, 6))

        results_frame = ctk.CTkFrame(self.scroll, fg_color="transparent")
        results_frame.grid(row=8, column=0, sticky="ew", padx=12, pady=4)
        results_frame.grid_columnconfigure((0, 1), weight=1)

        # Left column: Test results
        left_frame = ctk.CTkFrame(results_frame, fg_color=colors.CARD, border_color=colors.CARD_BORDER, border_width=1, corner_radius=8)
        left_frame.grid(row=0, column=0, padx=(0, 8), pady=4, sticky="nsew")
        ctk.CTkLabel(left_frame, text="INDIVIDUAL TESTS", font=fonts.SECTION_FONT, text_color=colors.PRIMARY).pack(pady=(8, 4))
        self.test_integrity = self._label(left_frame, "Payload Integrity: --")
        self.test_integrity.pack(anchor="w", padx=8, pady=2)
        self.test_capacity = self._label(left_frame, "Capacity Safety: --")
        self.test_capacity.pack(anchor="w", padx=8, pady=2)
        self.test_extraction = self._label(left_frame, "Extraction Safety: --")
        self.test_extraction.pack(anchor="w", padx=8, pady=2)
        self.test_corruption = self._label(left_frame, "Corruption Handling: --")
        self.test_corruption.pack(anchor="w", padx=8, pady=2)
        self.test_reopening = self._label(left_frame, "PNG Reopening: --")
        self.test_reopening.pack(anchor="w", padx=8, pady=(2, 8))

        # Right column: Steganalysis
        right_frame = ctk.CTkFrame(results_frame, fg_color=colors.CARD, border_color=colors.CARD_BORDER, border_width=1, corner_radius=8)
        right_frame.grid(row=0, column=1, padx=(8, 0), pady=4, sticky="nsew")
        ctk.CTkLabel(right_frame, text="STEGANALYSIS", font=fonts.SECTION_FONT, text_color=colors.PRIMARY).pack(pady=(8, 4))
        self.stego_confidence = self._label(right_frame, "Detection Confidence: --")
        self.stego_confidence.pack(anchor="w", padx=8, pady=2)
        self.stego_entropy = self._label(right_frame, "LSB Entropy: --")
        self.stego_entropy.pack(anchor="w", padx=8, pady=2)
        self.stego_anomaly = self._label(right_frame, "Histogram Anomaly: --")
        self.stego_anomaly.pack(anchor="w", padx=8, pady=(2, 8))

        # Security summary
        summary_title = ctk.CTkLabel(
            self.scroll,
            text="SECURITY SUMMARY",
            font=fonts.SUBTITLE_FONT,
            text_color=colors.PRIMARY,
            anchor="w",
        )
        summary_title.grid(row=9, column=0, sticky="ew", padx=12, pady=(12, 6))

        summary_frame = ctk.CTkFrame(self.scroll, fg_color=colors.CARD, border_color=colors.CARD_BORDER, border_width=1, corner_radius=8)
        summary_frame.grid(row=10, column=0, sticky="ew", padx=12, pady=4)
        summary_frame.grid_columnconfigure((0, 1), weight=1)

        self.stat_total = self._label(summary_frame, "Total Tests: --")
        self.stat_total.grid(row=0, column=0, padx=8, pady=2, sticky="w")
        self.stat_passed = self._label(summary_frame, "Passed: --")
        self.stat_passed.grid(row=0, column=1, padx=8, pady=2, sticky="w")
        self.stat_failed = self._label(summary_frame, "Failed: --")
        self.stat_failed.grid(row=1, column=0, padx=8, pady=2, sticky="w")
        self.stat_rate = self._label(summary_frame, "Pass Rate: --")
        self.stat_rate.grid(row=1, column=1, padx=8, pady=2, sticky="w")
        self.stat_integrity = self._label(summary_frame, "Integrity Rate: --")
        self.stat_integrity.grid(row=2, column=0, padx=8, pady=2, sticky="w")
        self.stat_extraction = self._label(summary_frame, "Extraction Rate: --")
        self.stat_extraction.grid(row=2, column=1, padx=8, pady=(2, 8), sticky="w")

        # Export button
        export_row = ctk.CTkFrame(self.scroll, fg_color="transparent")
        export_row.grid(row=11, column=0, sticky="ew", padx=12, pady=8)
        self.export_button = CyberButton(
            export_row,
            text="EXPORT SECURITY RESULTS",
            variant="primary",
            command=self.export_results,
            state="disabled",
        )
        self.export_button.pack(side="left")

    def _label(self, master, text):
        return ctk.CTkLabel(
            master,
            text=text,
            font=fonts.BODY_FONT,
            text_color=colors.TEXT_PRIMARY,
            anchor="w",
            justify="left",
            wraplength=800,
        )

    def _section_title(self, title):
        ctk.CTkLabel(
            self.scroll,
            text=title,
            font=fonts.SUBTITLE_FONT,
            text_color=colors.PRIMARY,
            anchor="w",
        ).grid(row=0, column=0, sticky="ew", padx=12, pady=(12, 4))

    def select_cover(self):
        path = filedialog.askopenfilename(
            title="Select Cover Image",
            filetypes=[("PNG images", "*.png"), ("BMP images", "*.bmp"), ("JPEG images", "*.jpg *.jpeg"), ("TIFF images", "*.tif *.tiff")],
        )
        if not path:
            return
        self.cover_path = Path(path)
        self.cover_label.configure(text=f"Cover Image: {path}")

    def select_secret(self):
        path = filedialog.askopenfilename(
            title="Select Secret Image",
            filetypes=[("PNG images", "*.png"), ("BMP images", "*.bmp"), ("JPEG images", "*.jpg *.jpeg"), ("TIFF images", "*.tif *.tiff")],
        )
        if not path:
            return
        self.secret_path = Path(path)
        self.secret_label.configure(text=f"Secret Image: {path}")

    def select_output(self):
        path = filedialog.askdirectory(title="Select Output Directory")
        if not path:
            return
        self.output_dir = Path(path)
        self.output_label.configure(text=f"Output Directory: {path}")

    def run_security_test(self):
        if self.is_running:
            messagebox.showwarning("Test Running", "A security test is already running.", parent=self)
            return

        if not self.cover_path:
            messagebox.showerror("Missing Input", "Please select a cover image.", parent=self)
            return
        if not self.secret_path:
            messagebox.showerror("Missing Input", "Please select a secret image.", parent=self)
            return
        if not self.output_dir:
            messagebox.showerror("Missing Input", "Please select an output directory.", parent=self)
            return

        self.is_running = True
        self.run_button.configure(state="disabled", text="RUNNING...")
        self.progress_label.configure(text="Status: Starting security evaluation...")

        # Run security test in background thread
        thread = threading.Thread(target=self._run_security_test_thread)
        thread.daemon = True
        thread.start()

    def _run_security_test_thread(self):
        try:
            self.evaluator = SecurityEvaluator(self.output_dir)
            self.evaluator.run_full_security_evaluation(self.cover_path, self.secret_path)

            self.results_csv = self.evaluator.save_results()
            self.summary = calculate_security_summary(self.evaluator.results)

            # Update GUI on main thread
            self.after(0, self._update_results_display)
            self.after(0, self._update_summary_display)
            self.after(0, lambda: self.progress_label.configure(
                text=f"Status: Complete - {self.summary['total_tests']} tests completed"
            ))
            self.after(0, lambda: self.export_button.configure(state="normal"))
        except Exception as exc:
            self.after(0, lambda: messagebox.showerror("Security Test Failed", str(exc), parent=self))
            self.after(0, lambda: self.progress_label.configure(text=f"Status: Failed - {exc}"))
        finally:
            self.after(0, self._reset_run_button)

    def _reset_run_button(self):
        self.is_running = False
        self.run_button.configure(state="normal", text="RUN SECURITY TEST")

    def _update_results_display(self):
        if not self.evaluator or not self.evaluator.results:
            return

        # Update individual test results
        for result in self.evaluator.results:
            test_type = result["test_type"]
            status = result["security_status"]

            if test_type == "normal_embedding_extraction":
                self.test_integrity.configure(
                    text=f"Payload Integrity: {status.upper()}",
                    text_color=colors.SUCCESS if status == "passed" else colors.DANGER
                )
            elif test_type == "corrupted_stego_rejection":
                self.test_corruption.configure(
                    text=f"Corruption Handling: {status.upper()}",
                    text_color=colors.SUCCESS if status == "passed" else colors.DANGER
                )
            elif test_type == "capacity_overflow_rejection":
                self.test_capacity.configure(
                    text=f"Capacity Safety: {status.upper()}",
                    text_color=colors.SUCCESS if status == "passed" else colors.DANGER
                )
            elif test_type == "png_reopening_safety":
                self.test_reopening.configure(
                    text=f"PNG Reopening: {status.upper()}",
                    text_color=colors.SUCCESS if status == "passed" else colors.DANGER
                )

        # Update extraction (from normal test)
        normal_result = next((r for r in self.evaluator.results if r["test_type"] == "normal_embedding_extraction"), None)
        if normal_result:
            self.test_extraction.configure(
                text=f"Extraction Safety: {'PASSED' if normal_result['extraction_success'] else 'FAILED'}",
                text_color=colors.SUCCESS if normal_result['extraction_success'] else colors.DANGER
            )

        # Update steganalysis (from normal test)
        if normal_result:
            self.stego_confidence.configure(text=f"Detection Confidence: {normal_result['detection_confidence']:.2f}%")
            self.stego_entropy.configure(text=f"LSB Entropy: {normal_result['lsb_entropy']:.6f}")
            self.stego_anomaly.configure(text=f"Histogram Anomaly: {normal_result['histogram_anomaly']:.6f}")

    def _update_summary_display(self):
        if not self.summary:
            return

        stats = self.summary
        self.stat_total.configure(text=f"Total Tests: {stats['total_tests']}")
        self.stat_passed.configure(text=f"Passed: {stats['passed_tests']}")
        self.stat_failed.configure(text=f"Failed: {stats['failed_tests']}")
        self.stat_rate.configure(text=f"Pass Rate: {stats['pass_rate']:.2%}")
        self.stat_integrity.configure(text=f"Integrity Rate: {stats['integrity_success_rate']:.2%}")
        self.stat_extraction.configure(text=f"Extraction Rate: {stats['extraction_success_rate']:.2%}")

    def export_results(self):
        if not self.results_csv or not self.results_csv.exists():
            messagebox.showerror("Export Failed", "No results CSV available.", parent=self)
            return

        save_path = filedialog.asksaveasfilename(
            title="Save Security Results",
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")],
            initialfile="security_results.csv",
        )
        if not save_path:
            return

        import shutil
        shutil.copy2(self.results_csv, save_path)
        messagebox.showinfo("Export Successful", f"Results saved to {save_path}", parent=self)
