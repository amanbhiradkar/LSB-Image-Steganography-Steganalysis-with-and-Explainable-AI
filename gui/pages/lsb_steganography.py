"""Dedicated GUI page for the image LSB workflow."""

from pathlib import Path
import sys
from tkinter import filedialog, messagebox

import customtkinter as ctk
from PIL import Image, ImageOps

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from image_detector import analyze_image
from steganography import embed_image, evaluate_steganography, extract_image
from steganography.validation import validate_cover_image, validate_secret_image
from styles import colors, fonts
from widgets.buttons import CyberButton


class LSBSteganographyPage(ctk.CTkFrame):
    """GUI for Phase 2/Phase 3 image LSB embedding and recovery."""

    def __init__(self, master, **kwargs):
        super().__init__(master=master, fg_color="transparent", **kwargs)
        self.cover_path = None
        self.secret_path = None
        self.stego_path = None
        self.recovered_path = None
        self.cover_detection = None
        self.stego_detection = None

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

        self._section_title("LSB STEGANOGRAPHY")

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

        embed_row = ctk.CTkFrame(self.scroll, fg_color="transparent")
        embed_row.grid(row=3, column=0, sticky="ew", padx=12, pady=8)
        CyberButton(
            embed_row,
            text="EMBED SECRET IMAGE",
            variant="success",
            command=self.embed_secret_image,
        ).pack(side="left")

        preview_title = ctk.CTkLabel(
            self.scroll,
            text="IMAGE PREVIEW",
            font=fonts.SUBTITLE_FONT,
            text_color=colors.PRIMARY,
            anchor="w",
        )
        preview_title.grid(row=4, column=0, sticky="ew", padx=12, pady=(12, 6))

        preview_frame = ctk.CTkFrame(self.scroll, fg_color="transparent")
        preview_frame.grid(row=5, column=0, sticky="ew", padx=12, pady=4)
        preview_frame.grid_columnconfigure((0, 1, 2, 3), weight=1)

        self.preview_cover = self._preview_placeholder(preview_frame, "Cover")
        self.preview_cover.grid(row=0, column=0, padx=(0, 8), pady=4, sticky="nsew")

        self.preview_secret = self._preview_placeholder(preview_frame, "Secret")
        self.preview_secret.grid(row=0, column=1, padx=8, pady=4, sticky="nsew")

        self.preview_stego = self._preview_placeholder(preview_frame, "Stego")
        self.preview_stego.grid(row=0, column=2, padx=8, pady=4, sticky="nsew")

        self.preview_recovered = self._preview_placeholder(preview_frame, "Recovered")
        self.preview_recovered.grid(row=0, column=3, padx=(8, 0), pady=4, sticky="nsew")

        stego_row = ctk.CTkFrame(self.scroll, fg_color="transparent")
        stego_row.grid(row=6, column=0, sticky="ew", padx=12, pady=8)
        CyberButton(
            stego_row,
            text="Browse",
            variant="outline",
            command=self.select_stego,
        ).pack(side="left", padx=(0, 10))
        self.stego_label = self._label(stego_row, "Stego Image: not selected")
        self.stego_label.pack(side="left", fill="x", expand=True)

        extract_row = ctk.CTkFrame(self.scroll, fg_color="transparent")
        extract_row.grid(row=7, column=0, sticky="ew", padx=12, pady=6)
        CyberButton(
            extract_row,
            text="EXTRACT SECRET IMAGE",
            variant="primary",
            command=self.extract_secret_image,
        ).pack(side="left")

        metric_title = ctk.CTkLabel(
            self.scroll,
            text="STEGANOGRAPHY METRICS",
            font=fonts.SUBTITLE_FONT,
            text_color=colors.PRIMARY,
            anchor="w",
        )
        metric_title.grid(row=8, column=0, sticky="ew", padx=12, pady=(12, 6))

        self.metric_mse = self._label(self.scroll, "MSE: --")
        self.metric_mse.grid(row=9, column=0, sticky="ew", padx=12, pady=3)
        self.metric_psnr = self._label(self.scroll, "PSNR: --")
        self.metric_psnr.grid(row=10, column=0, sticky="ew", padx=12, pady=3)
        self.metric_ssim = self._label(self.scroll, "SSIM: --")
        self.metric_ssim.grid(row=11, column=0, sticky="ew", padx=12, pady=3)
        self.metric_payload = self._label(self.scroll, "Payload Size: --")
        self.metric_payload.grid(row=12, column=0, sticky="ew", padx=12, pady=3)
        self.metric_capacity = self._label(self.scroll, "Maximum Hiding Capacity: --")
        self.metric_capacity.grid(row=13, column=0, sticky="ew", padx=12, pady=3)
        self.metric_utilization = self._label(self.scroll, "Capacity Utilization: --")
        self.metric_utilization.grid(row=14, column=0, sticky="ew", padx=12, pady=3)

        status_title = ctk.CTkLabel(
            self.scroll,
            text="STATUS",
            font=fonts.SUBTITLE_FONT,
            text_color=colors.PRIMARY,
            anchor="w",
        )
        status_title.grid(row=15, column=0, sticky="ew", padx=12, pady=(12, 6))
        self.status_label = self._label(self.scroll, "Status: waiting for input")
        self.status_label.grid(row=16, column=0, sticky="ew", padx=12, pady=(0, 12))

        steganalysis_title = ctk.CTkLabel(
            self.scroll,
            text="STEGANALYSIS / DETECTION",
            font=fonts.SUBTITLE_FONT,
            text_color=colors.PRIMARY,
            anchor="w",
        )
        steganalysis_title.grid(row=17, column=0, sticky="ew", padx=12, pady=(12, 6))

        cover_analysis_row = ctk.CTkFrame(self.scroll, fg_color="transparent")
        cover_analysis_row.grid(row=18, column=0, sticky="ew", padx=12, pady=6)
        CyberButton(
            cover_analysis_row,
            text="Analyze Cover",
            variant="outline",
            command=self.analyze_cover_image,
        ).pack(side="left", padx=(0, 10))
        self.cover_analysis_label = self._label(cover_analysis_row, "Cover Image: not analyzed")
        self.cover_analysis_label.pack(side="left", fill="x", expand=True)

        stego_analysis_row = ctk.CTkFrame(self.scroll, fg_color="transparent")
        stego_analysis_row.grid(row=19, column=0, sticky="ew", padx=12, pady=6)
        CyberButton(
            stego_analysis_row,
            text="Analyze Stego",
            variant="outline",
            command=self.analyze_stego_image,
        ).pack(side="left", padx=(0, 10))
        self.stego_analysis_label = self._label(stego_analysis_row, "Stego Image: not analyzed")
        self.stego_analysis_label.pack(side="left", fill="x", expand=True)

        auto_analyze_row = ctk.CTkFrame(self.scroll, fg_color="transparent")
        auto_analyze_row.grid(row=20, column=0, sticky="ew", padx=12, pady=8)
        CyberButton(
            auto_analyze_row,
            text="ANALYZE STEGO IMAGE",
            variant="primary",
            command=self.auto_analyze_stego,
        ).pack(side="left")

        detection_results_title = ctk.CTkLabel(
            self.scroll,
            text="DETECTION RESULTS",
            font=fonts.SUBTITLE_FONT,
            text_color=colors.PRIMARY,
            anchor="w",
        )
        detection_results_title.grid(row=21, column=0, sticky="ew", padx=12, pady=(12, 6))

        results_frame = ctk.CTkFrame(self.scroll, fg_color="transparent")
        results_frame.grid(row=22, column=0, sticky="ew", padx=12, pady=4)
        results_frame.grid_columnconfigure((0, 1, 2), weight=1)

        cover_results_frame = ctk.CTkFrame(results_frame, fg_color=colors.CARD, border_color=colors.CARD_BORDER, border_width=1, corner_radius=8)
        cover_results_frame.grid(row=0, column=0, padx=(0, 8), pady=4, sticky="nsew")
        ctk.CTkLabel(cover_results_frame, text="COVER IMAGE", font=fonts.SECTION_FONT, text_color=colors.PRIMARY).pack(pady=(8, 4))
        self.cover_lsb0 = self._label(cover_results_frame, "LSB-0: --")
        self.cover_lsb0.pack(anchor="w", padx=8, pady=2)
        self.cover_lsb1 = self._label(cover_results_frame, "LSB-1: --")
        self.cover_lsb1.pack(anchor="w", padx=8, pady=2)
        self.cover_entropy = self._label(cover_results_frame, "LSB Entropy: --")
        self.cover_entropy.pack(anchor="w", padx=8, pady=2)
        self.cover_anomaly = self._label(cover_results_frame, "Histogram Anomaly: --")
        self.cover_anomaly.pack(anchor="w", padx=8, pady=2)
        self.cover_confidence = self._label(cover_results_frame, "Detection Confidence: --")
        self.cover_confidence.pack(anchor="w", padx=8, pady=(2, 8))

        stego_results_frame = ctk.CTkFrame(results_frame, fg_color=colors.CARD, border_color=colors.CARD_BORDER, border_width=1, corner_radius=8)
        stego_results_frame.grid(row=0, column=1, padx=8, pady=4, sticky="nsew")
        ctk.CTkLabel(stego_results_frame, text="STEGO IMAGE", font=fonts.SECTION_FONT, text_color=colors.PRIMARY).pack(pady=(8, 4))
        self.stego_lsb0 = self._label(stego_results_frame, "LSB-0: --")
        self.stego_lsb0.pack(anchor="w", padx=8, pady=2)
        self.stego_lsb1 = self._label(stego_results_frame, "LSB-1: --")
        self.stego_lsb1.pack(anchor="w", padx=8, pady=2)
        self.stego_entropy = self._label(stego_results_frame, "LSB Entropy: --")
        self.stego_entropy.pack(anchor="w", padx=8, pady=2)
        self.stego_anomaly = self._label(stego_results_frame, "Histogram Anomaly: --")
        self.stego_anomaly.pack(anchor="w", padx=8, pady=2)
        self.stego_confidence = self._label(stego_results_frame, "Detection Confidence: --")
        self.stego_confidence.pack(anchor="w", padx=8, pady=(2, 8))

        diff_results_frame = ctk.CTkFrame(results_frame, fg_color=colors.CARD, border_color=colors.CARD_BORDER, border_width=1, corner_radius=8)
        diff_results_frame.grid(row=0, column=2, padx=(8, 0), pady=4, sticky="nsew")
        ctk.CTkLabel(diff_results_frame, text="DIFFERENCE", font=fonts.SECTION_FONT, text_color=colors.PRIMARY).pack(pady=(8, 4))
        self.diff_lsb0 = self._label(diff_results_frame, "LSB-0: --")
        self.diff_lsb0.pack(anchor="w", padx=8, pady=2)
        self.diff_lsb1 = self._label(diff_results_frame, "LSB-1: --")
        self.diff_lsb1.pack(anchor="w", padx=8, pady=2)
        self.diff_entropy = self._label(diff_results_frame, "LSB Entropy: --")
        self.diff_entropy.pack(anchor="w", padx=8, pady=2)
        self.diff_anomaly = self._label(diff_results_frame, "Histogram Anomaly: --")
        self.diff_anomaly.pack(anchor="w", padx=8, pady=2)
        self.diff_confidence = self._label(diff_results_frame, "Detection Confidence: --")
        self.diff_confidence.pack(anchor="w", padx=8, pady=(2, 8))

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

    def _preview_placeholder(self, master, text):
        label = ctk.CTkLabel(
            master,
            text=text,
            width=200,
            height=180,
            corner_radius=8,
            fg_color=colors.BG,
            border_color=colors.CARD_BORDER,
            border_width=1,
            font=fonts.SMALL_BOLD_FONT,
            text_color=colors.TEXT_SECONDARY,
            compound="top",
        )
        return label

    def _show_preview(self, image_path, target_label, fallback_text):
        if not image_path:
            target_label.configure(image=None, text=fallback_text)
            return
        try:
            with Image.open(image_path) as image:
                preview_image = ImageOps.exif_transpose(image).convert("RGBA")
                preview_image.thumbnail((200, 180), Image.Resampling.LANCZOS)
                ctk_image = ctk.CTkImage(dark_image=preview_image, size=preview_image.size)
                target_label.configure(image=ctk_image, text="")
                target_label.image = ctk_image
        except Exception:
            target_label.configure(image=None, text=fallback_text)

    def _set_status(self, message):
        self.status_label.configure(text=f"Status: {message}")

    def select_cover(self):
        path = filedialog.askopenfilename(
            title="Select cover image",
            filetypes=[("PNG images", "*.png"), ("BMP images", "*.bmp"), ("JPEG images", "*.jpg *.jpeg"), ("TIFF images", "*.tif *.tiff")],
        )
        if not path:
            return
        try:
            validate_cover_image(path)
            self.cover_path = path
            self.cover_label.configure(text=f"Cover Image: {path}")
            self._show_preview(path, self.preview_cover, "Cover Image")
            self._set_status("Cover image validated")
        except ValueError as exc:
            messagebox.showerror("Invalid cover image", str(exc), parent=self)
            self._set_status("Cover image rejected")

    def select_secret(self):
        path = filedialog.askopenfilename(
            title="Select secret image",
            filetypes=[("PNG images", "*.png"), ("BMP images", "*.bmp"), ("JPEG images", "*.jpg *.jpeg"), ("TIFF images", "*.tif *.tiff")],
        )
        if not path:
            return
        try:
            validate_secret_image(path)
            self.secret_path = path
            self.secret_label.configure(text=f"Secret Image: {path}")
            self._show_preview(path, self.preview_secret, "Secret Image")
            self._set_status("Secret image validated")
        except ValueError as exc:
            messagebox.showerror("Invalid secret image", str(exc), parent=self)
            self._set_status("Secret image rejected")

    def select_stego(self):
        path = filedialog.askopenfilename(
            title="Select stego image",
            filetypes=[("PNG images", "*.png")],
        )
        if not path:
            return
        self.stego_path = path
        self.stego_label.configure(text=f"Stego Image: {path}")
        self._show_preview(path, self.preview_stego, "Stego Image")
        self._set_status("Stego image selected")

    def embed_secret_image(self):
        try:
            if not self.cover_path:
                raise ValueError("Please select a cover image first.")
            if not self.secret_path:
                raise ValueError("Please select a secret image first.")

            output_path = filedialog.asksaveasfilename(
                title="Choose stego output path",
                defaultextension=".png",
                filetypes=[("PNG images", "*.png")],
                initialfile=f"{Path(self.cover_path).stem}_stego.png",
            )
            if not output_path:
                return
            if not output_path.lower().endswith(".png"):
                output_path = f"{output_path}.png"

            result = embed_image(self.cover_path, self.secret_path, output_path)
            self.stego_path = result["output_path"]
            self.stego_label.configure(text=f"Stego Image: {self.stego_path}")
            self._show_preview(self.stego_path, self.preview_stego, "Stego Image")

            metrics = evaluate_steganography(
                self.cover_path,
                self.stego_path,
                self.secret_path,
            )
            self.metric_mse.configure(text=f"MSE: {metrics['mse']:.8f}")
            self.metric_psnr.configure(text=f"PSNR: {metrics['psnr']:.4f} dB")
            self.metric_ssim.configure(text=f"SSIM: {metrics['ssim']:.8f}")
            self.metric_payload.configure(
                text=f"Payload Size: {metrics['payload_bytes']} bytes ({metrics['payload_kb']:.4f} KB)"
            )
            self.metric_capacity.configure(
                text=f"Maximum Hiding Capacity: {metrics['capacity_bytes']} bytes ({metrics['capacity_kb']:.4f} KB)"
            )
            self.metric_utilization.configure(
                text=f"Capacity Utilization: {metrics['capacity_percentage']:.4f}%"
            )
            self._set_status(f"Embedding successful: {self.stego_path}")
        except Exception as exc:
            messagebox.showerror("Embedding failed", str(exc), parent=self)
            self._set_status("Embedding failed")

    def extract_secret_image(self):
        try:
            if not self.stego_path:
                stego_path = filedialog.askopenfilename(
                    title="Select stego image",
                    filetypes=[("PNG images", "*.png")],
                )
                if not stego_path:
                    return
                self.stego_path = stego_path
                self.stego_label.configure(text=f"Stego Image: {self.stego_path}")
                self._show_preview(self.stego_path, self.preview_stego, "Stego Image")

            output_path = filedialog.asksaveasfilename(
                title="Choose recovered secret image output",
                defaultextension=".png",
                filetypes=[("PNG images", "*.png")],
                initialfile="recovered_secret.png",
            )
            if not output_path:
                return
            if not output_path.lower().endswith(".png"):
                output_path = f"{output_path}.png"

            result = extract_image(self.stego_path, output_path)
            self.recovered_path = result["output_path"]
            self._show_preview(self.recovered_path, self.preview_recovered, "Recovered Secret")
            self._set_status(f"Extraction successful: {self.recovered_path}")
        except Exception as exc:
            messagebox.showerror("Extraction failed", str(exc), parent=self)
            self._set_status("Extraction failed")

    def analyze_cover_image(self):
        try:
            if not self.cover_path:
                raise ValueError("Please select a cover image first.")
            self._set_status("Analyzing cover image...")
            result = analyze_image(self.cover_path)
            self.cover_detection = result
            self.cover_analysis_label.configure(text=f"Cover Image: analyzed")
            self._update_detection_results("cover", result)
            self._update_comparison()
            self._set_status("Cover image analysis complete")
        except Exception as exc:
            messagebox.showerror("Cover analysis failed", str(exc), parent=self)
            self._set_status("Cover analysis failed")

    def analyze_stego_image(self):
        try:
            if not self.stego_path:
                raise ValueError("Please select or generate a stego image first.")
            self._set_status("Analyzing stego image...")
            result = analyze_image(self.stego_path)
            self.stego_detection = result
            self.stego_analysis_label.configure(text=f"Stego Image: analyzed")
            self._update_detection_results("stego", result)
            self._update_comparison()
            self._set_status("Stego image analysis complete")
        except Exception as exc:
            messagebox.showerror("Stego analysis failed", str(exc), parent=self)
            self._set_status("Stego analysis failed")

    def auto_analyze_stego(self):
        try:
            if not self.stego_path:
                raise ValueError("No stego image available. Please embed a secret image first.")
            self.analyze_stego_image()
        except Exception as exc:
            messagebox.showerror("Auto analysis failed", str(exc), parent=self)
            self._set_status("Auto analysis failed")

    def _update_detection_results(self, image_type, result):
        analysis = result.get("analysis", {})
        if image_type == "cover":
            self.cover_lsb0.configure(text=f"LSB-0: {analysis.get('lsb_zero_percentage', 0):.4f}%")
            self.cover_lsb1.configure(text=f"LSB-1: {analysis.get('lsb_one_percentage', 0):.4f}%")
            self.cover_entropy.configure(text=f"LSB Entropy: {analysis.get('lsb_entropy', 0):.6f}")
            self.cover_anomaly.configure(text=f"Histogram Anomaly: {analysis.get('histogram_anomaly_score', 0):.6f}")
            self.cover_confidence.configure(text=f"Detection Confidence: {result.get('confidence', 0):.2f}%")
        elif image_type == "stego":
            self.stego_lsb0.configure(text=f"LSB-0: {analysis.get('lsb_zero_percentage', 0):.4f}%")
            self.stego_lsb1.configure(text=f"LSB-1: {analysis.get('lsb_one_percentage', 0):.4f}%")
            self.stego_entropy.configure(text=f"LSB Entropy: {analysis.get('lsb_entropy', 0):.6f}")
            self.stego_anomaly.configure(text=f"Histogram Anomaly: {analysis.get('histogram_anomaly_score', 0):.6f}")
            self.stego_confidence.configure(text=f"Detection Confidence: {result.get('confidence', 0):.2f}%")

    def _update_comparison(self):
        if self.cover_detection and self.stego_detection:
            cover_analysis = self.cover_detection.get("analysis", {})
            stego_analysis = self.stego_detection.get("analysis", {})

            diff_lsb0 = stego_analysis.get('lsb_zero_percentage', 0) - cover_analysis.get('lsb_zero_percentage', 0)
            diff_lsb1 = stego_analysis.get('lsb_one_percentage', 0) - cover_analysis.get('lsb_one_percentage', 0)
            diff_entropy = stego_analysis.get('lsb_entropy', 0) - cover_analysis.get('lsb_entropy', 0)
            diff_anomaly = stego_analysis.get('histogram_anomaly_score', 0) - cover_analysis.get('histogram_anomaly_score', 0)
            diff_confidence = self.stego_detection.get('confidence', 0) - self.cover_detection.get('confidence', 0)

            self.diff_lsb0.configure(text=f"LSB-0: {diff_lsb0:+.4f}%")
            self.diff_lsb1.configure(text=f"LSB-1: {diff_lsb1:+.4f}%")
            self.diff_entropy.configure(text=f"LSB Entropy: {diff_entropy:+.6f}")
            self.diff_anomaly.configure(text=f"Histogram Anomaly: {diff_anomaly:+.6f}")
            self.diff_confidence.configure(text=f"Detection Confidence: {diff_confidence:+.2f}%")
        else:
            self.diff_lsb0.configure(text="LSB-0: --")
            self.diff_lsb1.configure(text="LSB-1: --")
            self.diff_entropy.configure(text="LSB Entropy: --")
            self.diff_anomaly.configure(text="Histogram Anomaly: --")
            self.diff_confidence.configure(text="Detection Confidence: --")
