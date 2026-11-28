"""GUI page for experimental evaluation of LSB steganography."""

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

from experiments import ExperimentRunner, calculate_summary_statistics
from styles import colors, fonts
from widgets.buttons import CyberButton


class ExperimentalEvaluationPage(ctk.CTkFrame):
    """GUI for Phase 6 experimental evaluation."""

    def __init__(self, master, **kwargs):
        super().__init__(master=master, fg_color="transparent", **kwargs)
        self.cover_dir = None
        self.secret_dir = None
        self.output_dir = None
        self.runner = None
        self.results_csv = None
        self.statistics = None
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

        self._section_title("EXPERIMENTAL EVALUATION")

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
        self.secret_label = self._label(secret_row, "Secret Images Directory: not selected")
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

        # Run experiment button
        run_row = ctk.CTkFrame(self.scroll, fg_color="transparent")
        run_row.grid(row=4, column=0, sticky="ew", padx=12, pady=8)
        self.run_button = CyberButton(
            run_row,
            text="RUN EXPERIMENT",
            variant="success",
            command=self.run_experiment,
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

        # Summary statistics
        summary_title = ctk.CTkLabel(
            self.scroll,
            text="EXPERIMENT SUMMARY",
            font=fonts.SUBTITLE_FONT,
            text_color=colors.PRIMARY,
            anchor="w",
        )
        summary_title.grid(row=7, column=0, sticky="ew", padx=12, pady=(12, 6))

        summary_frame = ctk.CTkFrame(self.scroll, fg_color="transparent")
        summary_frame.grid(row=8, column=0, sticky="ew", padx=12, pady=4)
        summary_frame.grid_columnconfigure((0, 1), weight=1)

        left_summary = ctk.CTkFrame(summary_frame, fg_color=colors.CARD, border_color=colors.CARD_BORDER, border_width=1, corner_radius=8)
        left_summary.grid(row=0, column=0, padx=(0, 8), pady=4, sticky="nsew")

        self.stat_total = self._label(left_summary, "Total Experiments: --")
        self.stat_total.pack(anchor="w", padx=8, pady=2)
        self.stat_success = self._label(left_summary, "Successful Extractions: --")
        self.stat_success.pack(anchor="w", padx=8, pady=2)
        self.stat_rate = self._label(left_summary, "Extraction Success Rate: --")
        self.stat_rate.pack(anchor="w", padx=8, pady=2)
        self.stat_mse = self._label(left_summary, "Average MSE: --")
        self.stat_mse.pack(anchor="w", padx=8, pady=2)
        self.stat_psnr = self._label(left_summary, "Average PSNR: --")
        self.stat_psnr.pack(anchor="w", padx=8, pady=2)
        self.stat_ssim = self._label(left_summary, "Average SSIM: --")
        self.stat_ssim.pack(anchor="w", padx=8, pady=(2, 8))

        right_summary = ctk.CTkFrame(summary_frame, fg_color=colors.CARD, border_color=colors.CARD_BORDER, border_width=1, corner_radius=8)
        right_summary.grid(row=0, column=1, padx=(8, 0), pady=4, sticky="nsew")

        self.stat_payload = self._label(right_summary, "Average Payload Size: --")
        self.stat_payload.pack(anchor="w", padx=8, pady=2)
        self.stat_capacity = self._label(right_summary, "Average Capacity Utilization: --")
        self.stat_capacity.pack(anchor="w", padx=8, pady=2)
        self.stat_cover_conf = self._label(right_summary, "Cover Detection Confidence: --")
        self.stat_cover_conf.pack(anchor="w", padx=8, pady=2)
        self.stat_stego_conf = self._label(right_summary, "Stego Detection Confidence: --")
        self.stat_stego_conf.pack(anchor="w", padx=8, pady=2)
        self.stat_conf_diff = self._label(right_summary, "Confidence Difference: --")
        self.stat_conf_diff.pack(anchor="w", padx=8, pady=2)
        self.stat_entropy_diff = self._label(right_summary, "Entropy Difference: --")
        self.stat_entropy_diff.pack(anchor="w", padx=8, pady=(2, 8))

        # Graphs section
        graphs_title = ctk.CTkLabel(
            self.scroll,
            text="EXPERIMENTAL GRAPHS",
            font=fonts.SUBTITLE_FONT,
            text_color=colors.PRIMARY,
            anchor="w",
        )
        graphs_title.grid(row=9, column=0, sticky="ew", padx=12, pady=(12, 6))

        self.graphs_frame = ctk.CTkFrame(self.scroll, fg_color=colors.CARD, border_color=colors.CARD_BORDER, border_width=1, corner_radius=8)
        self.graphs_frame.grid(row=10, column=0, sticky="ew", padx=12, pady=4)
        self.graphs_frame.grid_columnconfigure((0, 1), weight=1)

        # Export button
        export_row = ctk.CTkFrame(self.scroll, fg_color="transparent")
        export_row.grid(row=11, column=0, sticky="ew", padx=12, pady=8)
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

    def run_experiment(self):
        if self.is_running:
            messagebox.showwarning("Experiment Running", "An experiment is already running.", parent=self)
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
        self.progress_label.configure(text="Status: Starting experiment...")

        # Run experiment in background thread
        thread = threading.Thread(target=self._run_experiment_thread)
        thread.daemon = True
        thread.start()

    def _run_experiment_thread(self):
        try:
            self.runner = ExperimentRunner(self.cover_dir, self.secret_dir, self.output_dir)
            successful, failed = self.runner.run()

            if successful > 0:
                self.results_csv = self.runner.save_results()
                self.statistics = calculate_summary_statistics(self.runner.results)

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
                    text=f"Status: Failed - No successful experiments ({failed} failures)"
                ))

        except Exception as exc:
            self.after(0, lambda: messagebox.showerror("Experiment Failed", str(exc), parent=self))
            self.after(0, lambda: self.progress_label.configure(text=f"Status: Failed - {exc}"))
        finally:
            self.after(0, self._reset_run_button)

    def _reset_run_button(self):
        self.is_running = False
        self.run_button.configure(state="normal", text="RUN EXPERIMENT")

    def _update_results_display(self):
        if self.runner and self.runner.results:
            self.progress_label.configure(
                text=f"Status: {len(self.runner.results)} experiments completed"
            )

    def _update_summary_display(self):
        if not self.statistics:
            return

        stats = self.statistics
        self.stat_total.configure(text=f"Total Experiments: {stats['total_experiments']}")
        self.stat_success.configure(text=f"Successful Extractions: {stats['successful_extractions']}")
        self.stat_rate.configure(text=f"Extraction Success Rate: {stats['extraction_success_rate']:.2%}")
        self.stat_mse.configure(text=f"Average MSE: {stats['average_mse']:.8f}")
        self.stat_psnr.configure(text=f"Average PSNR: {stats['average_psnr']:.4f} dB")
        self.stat_ssim.configure(text=f"Average SSIM: {stats['average_ssim']:.8f}")
        self.stat_payload.configure(text=f"Average Payload Size: {stats['average_payload_size']:.0f} bytes")
        self.stat_capacity.configure(text=f"Average Capacity Utilization: {stats['average_capacity_utilization']:.2f}%")
        self.stat_cover_conf.configure(text=f"Cover Detection Confidence: {stats['average_cover_detection_confidence']:.2f}%")
        self.stat_stego_conf.configure(text=f"Stego Detection Confidence: {stats['average_stego_detection_confidence']:.2f}%")
        self.stat_conf_diff.configure(text=f"Confidence Difference: {stats['average_detection_confidence_difference']:+.2f}%")
        self.stat_entropy_diff.configure(text=f"Entropy Difference: {stats['average_entropy_difference']:+.6f}")

    def _generate_graphs(self):
        if not self.runner or not self.runner.results:
            return

        df = pd.DataFrame(self.runner.results)

        # Clear existing graphs
        for widget in self.graphs_frame.winfo_children():
            widget.destroy()

        # PSNR vs Payload Size
        self._create_scatter_plot(df, "payload_size", "psnr", 0, 0, "PSNR vs Payload Size", "Payload Size (bytes)", "PSNR (dB)")

        # SSIM vs Payload Size
        self._create_scatter_plot(df, "payload_size", "ssim", 0, 1, "SSIM vs Payload Size", "Payload Size (bytes)", "SSIM")

        # MSE vs Payload Size
        self._create_scatter_plot(df, "payload_size", "mse", 1, 0, "MSE vs Payload Size", "Payload Size (bytes)", "MSE")

        # Capacity Utilization
        self._create_histogram(df, "capacity_utilization", 1, 1, "Capacity Utilization Distribution", "Capacity Utilization (%)")

        # Cover vs Stego Detection Confidence
        self._create_scatter_plot(df, "cover_detection_confidence", "stego_detection_confidence", 2, 0, "Cover vs Stego Detection Confidence", "Cover Confidence (%)", "Stego Confidence (%)")

        # Cover vs Stego LSB Entropy
        self._create_scatter_plot(df, "cover_lsb_entropy", "stego_lsb_entropy", 2, 1, "Cover vs Stego LSB Entropy", "Cover Entropy", "Stego Entropy")

    def _create_scatter_plot(self, df, x_col, y_col, row, col, title, xlabel, ylabel):
        if len(df) < 2:
            return

        fig, ax = plt.subplots(figsize=(4, 3))
        ax.scatter(df[x_col], df[y_col], alpha=0.6)
        ax.set_xlabel(xlabel, fontsize=8)
        ax.set_ylabel(ylabel, fontsize=8)
        ax.set_title(title, fontsize=9)
        ax.tick_params(labelsize=7)
        fig.tight_layout()

        canvas = FigureCanvasTkAgg(fig, master=self.graphs_frame)
        canvas.draw()
        canvas.get_tk_widget().grid(row=row, column=col, padx=4, pady=4, sticky="nsew")
        plt.close(fig)

    def _create_histogram(self, df, col, row, col_pos, title, xlabel):
        if len(df) < 1:
            return

        fig, ax = plt.subplots(figsize=(4, 3))
        ax.hist(df[col], bins=10, alpha=0.7, edgecolor='black')
        ax.set_xlabel(xlabel, fontsize=8)
        ax.set_ylabel("Frequency", fontsize=8)
        ax.set_title(title, fontsize=9)
        ax.tick_params(labelsize=7)
        fig.tight_layout()

        canvas = FigureCanvasTkAgg(fig, master=self.graphs_frame)
        canvas.draw()
        canvas.get_tk_widget().grid(row=row, column=col_pos, padx=4, pady=4, sticky="nsew")
        plt.close(fig)

    def export_results(self):
        if not self.results_csv or not self.results_csv.exists():
            messagebox.showerror("Export Failed", "No results CSV available.", parent=self)
            return

        save_path = filedialog.asksaveasfilename(
            title="Save Experiment Results",
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")],
            initialfile="experiment_results.csv",
        )
        if not save_path:
            return

        import shutil
        shutil.copy2(self.results_csv, save_path)
        messagebox.showinfo("Export Successful", f"Results saved to {save_path}", parent=self)
