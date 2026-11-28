"""GUI page for comparative analysis of LSB steganography methods."""

from pathlib import Path
import sys
import threading
from tkinter import filedialog, messagebox

import customtkinter as ctk
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from comparative_analysis import ComparisonEngine, calculate_comparison_summary
from styles import colors, fonts
from widgets.buttons import CyberButton


class ComparativeAnalysisPage(ctk.CTkFrame):
    """GUI for Phase 7 comparative analysis."""

    def __init__(self, master, **kwargs):
        super().__init__(master=master, fg_color="transparent", **kwargs)
        self.cover_dir = None
        self.secret_dir = None
        self.output_dir = None
        self.engine = None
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

        self._section_title("COMPARATIVE ANALYSIS")

        # Cover directory selection
        cover_row = ctk.CTkFrame(self.scroll, fg_color="transparent")
        cover_row.grid(row=1, column=0, sticky="ew", padx=12, pady=6)
        CyberButton(
            cover_row,
            text="Browse",
            variant="outline",
            command=self.select_cover_dir,
        ).pack(side="left", padx=(0, 10))
        self.cover_label = self._label(cover_row, "Cover Images Directory: not selected")
        self.cover_label.pack(side="left", fill="x", expand=True)

        # Secret directory selection
        secret_row = ctk.CTkFrame(self.scroll, fg_color="transparent")
        secret_row.grid(row=2, column=0, sticky="ew", padx=12, pady=6)
        CyberButton(
            secret_row,
            text="Browse",
            variant="outline",
            command=self.select_secret_dir,
        ).pack(side="left", padx=(0, 10))
        self.secret_label = self._label(secret_row, "Cover Images Directory: not selected")
        self.secret_label.pack(side="left", fill="x", expand=True)

        # Output directory selection
        output_row = ctk.CTkFrame(self.scroll, fg_color="transparent")
        output_row.grid(row=3, column=0, sticky="ew", padx=12, pady=6)
        CyberButton(
            output_row,
            text="Browse",
            variant="outline",
            command=self.select_output_dir,
        ).pack(side="left", padx=(0, 10))
        self.output_label = self._label(output_row, "Output Directory: not selected")
        self.output_label.pack(side="left", fill="x", expand=True)

        # Run comparison button
        run_row = ctk.CTkFrame(self.scroll, fg_color="transparent")
        run_row.grid(row=4, column=0, sticky="ew", padx=12, pady=8)
        self.run_button = CyberButton(
            run_row,
            text="RUN COMPARISON",
            variant="success",
            command=self.run_comparison,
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

        # Method comparison summary
        summary_title = ctk.CTkLabel(
            self.scroll,
            text="METHOD COMPARISON",
            font=fonts.SUBTITLE_FONT,
            text_color=colors.PRIMARY,
            anchor="w",
        )
        summary_title.grid(row=7, column=0, sticky="ew", padx=12, pady=(12, 6))

        summary_frame = ctk.CTkFrame(self.scroll, fg_color="transparent")
        summary_frame.grid(row=8, column=0, sticky="ew", padx=12, pady=4)
        summary_frame.grid_columnconfigure((0, 1), weight=1)

        # Proposed LSB summary
        proposed_frame = ctk.CTkFrame(summary_frame, fg_color=colors.CARD, border_color=colors.CARD_BORDER, border_width=1, corner_radius=8)
        proposed_frame.grid(row=0, column=0, padx=(0, 8), pady=4, sticky="nsew")
        ctk.CTkLabel(proposed_frame, text="PROPOSED LSB", font=fonts.SECTION_FONT, text_color=colors.PRIMARY).pack(pady=(8, 4))
        self.proposed_mse = self._label(proposed_frame, "Average MSE: --")
        self.proposed_mse.pack(anchor="w", padx=8, pady=2)
        self.proposed_psnr = self._label(proposed_frame, "Average PSNR: --")
        self.proposed_psnr.pack(anchor="w", padx=8, pady=2)
        self.proposed_ssim = self._label(proposed_frame, "Average SSIM: --")
        self.proposed_ssim.pack(anchor="w", padx=8, pady=2)
        self.proposed_capacity = self._label(proposed_frame, "Avg Capacity Utilization: --")
        self.proposed_capacity.pack(anchor="w", padx=8, pady=2)
        self.proposed_confidence = self._label(proposed_frame, "Avg Detection Confidence: --")
        self.proposed_confidence.pack(anchor="w", padx=8, pady=(2, 8))

        # Baseline LSB summary
        baseline_frame = ctk.CTkFrame(summary_frame, fg_color=colors.CARD, border_color=colors.CARD_BORDER, border_width=1, corner_radius=8)
        baseline_frame.grid(row=0, column=1, padx=(8, 0), pady=4, sticky="nsew")
        ctk.CTkLabel(baseline_frame, text="BASELINE LSB", font=fonts.SECTION_FONT, text_color=colors.PRIMARY).pack(pady=(8, 4))
        self.baseline_mse = self._label(baseline_frame, "Average MSE: --")
        self.baseline_mse.pack(anchor="w", padx=8, pady=2)
        self.baseline_psnr = self._label(baseline_frame, "Average PSNR: --")
        self.baseline_psnr.pack(anchor="w", padx=8, pady=2)
        self.baseline_ssim = self._label(baseline_frame, "Average SSIM: --")
        self.baseline_ssim.pack(anchor="w", padx=8, pady=2)
        self.baseline_capacity = self._label(baseline_frame, "Avg Capacity Utilization: --")
        self.baseline_capacity.pack(anchor="w", padx=8, pady=2)
        self.baseline_confidence = self._label(baseline_frame, "Avg Detection Confidence: --")
        self.baseline_confidence.pack(anchor="w", padx=8, pady=(2, 8))

        # Differences
        diff_title = ctk.CTkLabel(
            self.scroll,
            text="DIFFERENCES (Proposed - Baseline)",
            font=fonts.SUBTITLE_FONT,
            text_color=colors.PRIMARY,
            anchor="w",
        )
        diff_title.grid(row=9, column=0, sticky="ew", padx=12, pady=(12, 6))

        diff_frame = ctk.CTkFrame(self.scroll, fg_color=colors.CARD, border_color=colors.CARD_BORDER, border_width=1, corner_radius=8)
        diff_frame.grid(row=10, column=0, sticky="ew", padx=12, pady=4)
        diff_frame.grid_columnconfigure((0, 1), weight=1)

        self.diff_psnr = self._label(diff_frame, "PSNR Difference: --")
        self.diff_psnr.grid(row=0, column=0, padx=8, pady=2, sticky="w")
        self.diff_ssim = self._label(diff_frame, "SSIM Difference: --")
        self.diff_ssim.grid(row=0, column=1, padx=8, pady=2, sticky="w")
        self.diff_mse = self._label(diff_frame, "MSE Difference: --")
        self.diff_mse.grid(row=1, column=0, padx=8, pady=2, sticky="w")
        self.diff_capacity = self._label(diff_frame, "Capacity Utilization Difference: --")
        self.diff_capacity.grid(row=1, column=1, padx=8, pady=2, sticky="w")
        self.diff_confidence = self._label(diff_frame, "Detection Confidence Difference: --")
        self.diff_confidence.grid(row=2, column=0, padx=8, pady=(2, 8), sticky="w")

        # Graphs section
        graphs_title = ctk.CTkLabel(
            self.scroll,
            text="COMPARISON GRAPHS",
            font=fonts.SUBTITLE_FONT,
            text_color=colors.PRIMARY,
            anchor="w",
        )
        graphs_title.grid(row=11, column=0, sticky="ew", padx=12, pady=(12, 6))

        self.graphs_frame = ctk.CTkFrame(self.scroll, fg_color=colors.CARD, border_color=colors.CARD_BORDER, border_width=1, corner_radius=8)
        self.graphs_frame.grid(row=12, column=0, sticky="ew", padx=12, pady=4)
        self.graphs_frame.grid_columnconfigure((0, 1), weight=1)

        # Export button
        export_row = ctk.CTkFrame(self.scroll, fg_color="transparent")
        export_row.grid(row=13, column=0, sticky="ew", padx=12, pady=8)
        self.export_button = CyberButton(
            export_row,
            text="EXPORT CSV RESULTS",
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

    def select_cover_dir(self):
        path = filedialog.askdirectory(title="Select Cover Images Directory")
        if not path:
            return
        self.cover_dir = Path(path)
        self.cover_label.configure(text=f"Cover Images Directory: {path}")

    def select_secret_dir(self):
        path = filedialog.askdirectory(title="Select Secret Images Directory")
        if not path:
            return
        self.secret_dir = Path(path)
        self.secret_label.configure(text=f"Secret Images Directory: {path}")

    def select_output_dir(self):
        path = filedialog.askdirectory(title="Select Output Directory")
        if not path:
            return
        self.output_dir = Path(path)
        self.output_label.configure(text=f"Output Directory: {path}")

    def run_comparison(self):
        if self.is_running:
            messagebox.showwarning("Comparison Running", "A comparison is already running.", parent=self)
            return

        if not self.cover_dir:
            messagebox.showerror("Missing Input", "Please select a cover images directory.", parent=self)
            return
        if not self.secret_dir:
            messagebox.showerror("Missing Input", "Please select a secret images directory.", parent=self)
            return
        if not self.output_dir:
            messagebox.showerror("Missing Input", "Please select an output directory.", parent=self)
            return

        self.is_running = True
        self.run_button.configure(state="disabled", text="RUNNING...")
        self.progress_label.configure(text="Status: Starting comparison...")

        # Run comparison in background thread
        thread = threading.Thread(target=self._run_comparison_thread)
        thread.daemon = True
        thread.start()

    def _run_comparison_thread(self):
        try:
            self.engine = ComparisonEngine(self.cover_dir, self.secret_dir, self.output_dir)
            successful, failed = self.engine.run()

            if successful > 0:
                self.results_csv = self.engine.save_results()
                self.summary = calculate_comparison_summary(self.engine.results)

                # Update GUI on main thread
                self.after(0, self._update_results_display)
                self.after(0, self._update_summary_display)
                self.after(0, self._generate_graphs)
                self.after(0, lambda: self.progress_label.configure(
                    text=f"Status: Complete - {successful} successful, {failed} failed"
                ))
                self.after(0, lambda: self.export_button.configure(state="normal"))
            else:
                self.after(0, lambda: self.progress_label.configure(
                    text=f"Status: Failed - No successful comparisons ({failed} failures)"
                ))

        except Exception as exc:
            self.after(0, lambda: messagebox.showerror("Comparison Failed", str(exc), parent=self))
            self.after(0, lambda: self.progress_label.configure(text=f"Status: Failed - {exc}"))
        finally:
            self.after(0, self._reset_run_button)

    def _reset_run_button(self):
        self.is_running = False
        self.run_button.configure(state="normal", text="RUN COMPARISON")

    def _update_results_display(self):
        if self.engine and self.engine.results:
            self.progress_label.configure(
                text=f"Status: {len(self.engine.results)} comparisons completed"
            )

    def _update_summary_display(self):
        if not self.summary:
            return

        proposed = self.summary["proposed_lsb"]
        baseline = self.summary["baseline_lsb"]
        diffs = self.summary["differences"]

        self.proposed_mse.configure(text=f"Average MSE: {proposed['average_mse']:.8f}")
        self.proposed_psnr.configure(text=f"Average PSNR: {proposed['average_psnr']:.4f} dB")
        self.proposed_ssim.configure(text=f"Average SSIM: {proposed['average_ssim']:.8f}")
        self.proposed_capacity.configure(text=f"Avg Capacity Utilization: {proposed['average_capacity_utilization']:.2f}%")
        self.proposed_confidence.configure(text=f"Avg Detection Confidence: {proposed['average_detection_confidence']:.2f}%")

        self.baseline_mse.configure(text=f"Average MSE: {baseline['average_mse']:.8f}")
        self.baseline_psnr.configure(text=f"Average PSNR: {baseline['average_psnr']:.4f} dB")
        self.baseline_ssim.configure(text=f"Average SSIM: {baseline['average_ssim']:.8f}")
        self.baseline_capacity.configure(text=f"Avg Capacity Utilization: {baseline['average_capacity_utilization']:.2f}%")
        self.baseline_confidence.configure(text=f"Avg Detection Confidence: {baseline['average_detection_confidence']:.2f}%")

        self.diff_psnr.configure(text=f"PSNR Difference: {diffs['psnr_difference']:+.4f} dB")
        self.diff_ssim.configure(text=f"SSIM Difference: {diffs['ssim_difference']:+.8f}")
        self.diff_mse.configure(text=f"MSE Difference: {diffs['mse_difference']:+.8f}")
        self.diff_capacity.configure(text=f"Capacity Utilization Difference: {diffs['capacity_utilization_difference']:+.2f}%")
        self.diff_confidence.configure(text=f"Detection Confidence Difference: {diffs['detection_confidence_difference']:+.2f}%")

    def _generate_graphs(self):
        if not self.engine or not self.engine.results:
            return

        df = pd.DataFrame(self.engine.results)

        # Clear existing graphs
        for widget in self.graphs_frame.winfo_children():
            widget.destroy()

        # PSNR by Method
        self._create_bar_plot(df, "psnr", "method", 0, 0, "PSNR by Method", "Method", "PSNR (dB)")

        # SSIM by Method
        self._create_bar_plot(df, "ssim", "method", 0, 1, "SSIM by Method", "Method", "SSIM")

        # MSE by Method
        self._create_bar_plot(df, "mse", "method", 1, 0, "MSE by Method", "Method", "MSE")

        # Capacity Utilization by Method
        self._create_bar_plot(df, "capacity_utilization", "method", 1, 1, "Capacity Utilization by Method", "Method", "Utilization (%)")

        # Detection Confidence by Method
        self._create_bar_plot(df, "detection_confidence", "method", 2, 0, "Detection Confidence by Method", "Method", "Confidence (%)")

        # Extraction Success Rate by Method
        self._create_success_rate_plot(df, 2, 1, "Extraction Success Rate by Method")

    def _create_bar_plot(self, df, y_col, group_col, row, col, title, xlabel, ylabel):
        if len(df) < 1:
            return

        fig, ax = plt.subplots(figsize=(4, 3))
        method_groups = df.groupby(group_col)[y_col].mean()
        method_groups.plot(kind='bar', ax=ax, alpha=0.7)
        ax.set_xlabel(xlabel, fontsize=8)
        ax.set_ylabel(ylabel, fontsize=8)
        ax.set_title(title, fontsize=9)
        ax.tick_params(labelsize=7, rotation=45)
        fig.tight_layout()

        canvas = FigureCanvasTkAgg(fig, master=self.graphs_frame)
        canvas.draw()
        canvas.get_tk_widget().grid(row=row, column=col, padx=4, pady=4, sticky="nsew")
        plt.close(fig)

    def _create_success_rate_plot(self, df, row, col, title):
        if len(df) < 1:
            return

        fig, ax = plt.subplots(figsize=(4, 3))
        method_groups = df.groupby("method")["extraction_success"].mean()
        method_groups.plot(kind='bar', ax=ax, alpha=0.7, color=['green' if v > 0.9 else 'orange' for v in method_groups])
        ax.set_xlabel("Method", fontsize=8)
        ax.set_ylabel("Success Rate", fontsize=8)
        ax.set_title(title, fontsize=9)
        ax.set_ylim(0, 1.1)
        ax.tick_params(labelsize=7, rotation=45)
        fig.tight_layout()

        canvas = FigureCanvasTkAgg(fig, master=self.graphs_frame)
        canvas.draw()
        canvas.get_tk_widget().grid(row=row, column=col, padx=4, pady=4, sticky="nsew")
        plt.close(fig)

    def export_results(self):
        if not self.results_csv or not self.results_csv.exists():
            messagebox.showerror("Export Failed", "No results CSV available.", parent=self)
            return

        save_path = filedialog.asksaveasfilename(
            title="Save Comparison Results",
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")],
            initialfile="comparison_results.csv",
        )
        if not save_path:
            return

        import shutil
        shutil.copy2(self.results_csv, save_path)
        messagebox.showinfo("Export Successful", f"Results saved to {save_path}", parent=self)
