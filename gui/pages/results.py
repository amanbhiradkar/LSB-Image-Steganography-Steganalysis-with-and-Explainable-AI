import json
import sys
from pathlib import Path
import customtkinter as ctk
from tkinter import messagebox, filedialog

GUI_ROOT = Path(__file__).resolve().parents[1]
if str(GUI_ROOT) not in sys.path:
    sys.path.insert(0, str(GUI_ROOT))

from styles import colors, fonts
from widgets.buttons import CyberButton
from widgets.chart_placeholder import ChartPlaceholder
from utils import scan_store
from utils import file_actions

class ResultsPage(ctk.CTkFrame):
    """
    Scan findings view showcasing threat meters, metadata details, and LSB visual graphs.
    """
    def __init__(self, master, navigate_to=None, **kwargs):
        super().__init__(master=master, fg_color="transparent", **kwargs)
        self.navigate_to = navigate_to
        self.active_result = None
        
        # Grid settings
        self.grid_columnconfigure(0, weight=2)  # Summary pane
        self.grid_columnconfigure(1, weight=3)  # Tabs / plots pane
        self.grid_rowconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=0)

        # 1. LEFT COLUMN: Summary Card
        self.left_pane = ctk.CTkFrame(
            self,
            fg_color=colors.CARD,
            border_color=colors.CARD_BORDER,
            border_width=1,
            corner_radius=8
        )
        self.left_pane.grid(row=0, column=0, sticky="nsew", padx=(0, 10), pady=10)
        self.setup_left_pane()

        # 2. RIGHT COLUMN: Visual plots Tabs
        self.right_pane = ctk.CTkFrame(
            self,
            fg_color=colors.CARD,
            border_color=colors.CARD_BORDER,
            border_width=1,
            corner_radius=8
        )
        self.right_pane.grid(row=0, column=1, sticky="nsew", padx=(10, 0), pady=10)
        self.setup_right_pane()
        
        # 3. BOTTOM PANEL: Recommendations and buttons
        self.bottom_pane = ctk.CTkFrame(self, fg_color=colors.CARD, border_color=colors.CARD_BORDER, border_width=1, corner_radius=8)
        self.bottom_pane.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(10, 10))
        self.setup_bottom_pane()

    def setup_left_pane(self):
        self.left_pane.grid_columnconfigure(0, weight=1)
        self.left_pane.grid_columnconfigure(1, weight=1)
        
        self.sum_title = ctk.CTkLabel(
            self.left_pane,
            text="DETECTION SUMMARY",
            font=fonts.SUBTITLE_FONT,
            text_color=colors.PRIMARY
        )
        self.sum_title.grid(row=0, column=0, columnspan=2, sticky="w", padx=20, pady=(20, 15))
        
        # Threat Status Badge
        self.status_header = ctk.CTkLabel(
            self.left_pane,
            text="THREAT LEVEL STATUS",
            font=fonts.SMALL_BOLD_FONT,
            text_color=colors.TEXT_SECONDARY
        )
        self.status_header.grid(row=1, column=0, sticky="w", padx=20, pady=(5, 2))
        
        self.badge_lbl = ctk.CTkLabel(
            self.left_pane,
            text="PENDING",
            font=(fonts.FONT_FAMILY, 16, "bold"),
            height=35,
            corner_radius=4
        )
        self.badge_lbl.grid(row=2, column=0, columnspan=2, sticky="ew", padx=20, pady=(0, 15))
        
        # Technical attributes grid
        fields = [
            ("File Target:", "lbl_filename"),
            ("Format Category:", "lbl_format"),
            ("File Weight:", "lbl_size"),
            ("Confidence Ratio:", "lbl_confidence"),
            ("Shannon Entropy:", "lbl_entropy"),
            ("SHA-256 Hash ID:", "lbl_sha"),
            ("File Path:", "lbl_filepath"),
            ("Detector Used:", "lbl_detector"),
            ("Execution Time:", "lbl_exectime"),
        ]
        
        self.summary_labels = {}
        for idx, (label_txt, var_name) in enumerate(fields, start=3):
            # Left label title
            t_lbl = ctk.CTkLabel(
                self.left_pane,
                text=label_txt,
                font=fonts.SMALL_BOLD_FONT,
                text_color=colors.TEXT_SECONDARY,
                anchor="w"
            )
            t_lbl.grid(row=idx, column=0, sticky="w", padx=20, pady=5)
            
            # Right value variable
            f_use = fonts.MONO_SMALL_FONT if var_name in ("lbl_sha", "lbl_filepath") else fonts.BODY_BOLD_FONT
            v_lbl = ctk.CTkLabel(
                self.left_pane,
                text="-",
                font=f_use,
                text_color=colors.TEXT_PRIMARY,
                anchor="w",
                justify="left",
                wraplength=180
            )
            v_lbl.grid(row=idx, column=1, sticky="w", padx=20, pady=5)
            self.summary_labels[var_name] = v_lbl

    def setup_right_pane(self):
        self.right_pane.grid_columnconfigure(0, weight=1)
        self.right_pane.grid_rowconfigure(0, weight=1)
        
        # CustomTkinter Tabview
        self.tabview = ctk.CTkTabview(
            self.right_pane,
            fg_color="transparent",
            segmented_button_selected_color=colors.PRIMARY,
            segmented_button_unselected_color=colors.SIDEBAR,
            segmented_button_selected_hover_color=colors.PRIMARY_HOVER,
            text_color=colors.TEXT_PRIMARY,
            corner_radius=6
        )
        self.tabview.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        
        # Create Tabs
        self.tab_telemetry = self.tabview.add("Analysis Details")
        self.tab_entropy = self.tabview.add("Entropy Distribution")
        self.tab_noise = self.tabview.add("Bitplane Visualizer")
        
        # 1. Telemetry Details Tab content
        self.setup_telemetry_tab()
        
        # 2. Entropy Graph Tab content
        self.entropy_chart_box = ctk.CTkFrame(self.tab_entropy, fg_color="transparent")
        self.entropy_chart_box.pack(fill="both", expand=True)
        
        # 3. Noise Analysis Graph Tab content
        self.noise_chart_box = ctk.CTkFrame(self.tab_noise, fg_color="transparent")
        self.noise_chart_box.pack(fill="both", expand=True)

    def setup_telemetry_tab(self):
        self.tab_telemetry.grid_columnconfigure(0, weight=1)
        
        scroll = ctk.CTkScrollableFrame(self.tab_telemetry, fg_color="transparent")
        scroll.grid(row=0, column=0, sticky="nsew")
        scroll.grid_columnconfigure(0, weight=1)
        
        telemetry_fields = [
            ("Metadata Analysis Headers:", "telemetry_metadata"),
            ("Least Significant Bit (LSB) Extraction:", "telemetry_lsb"),
            ("Noise Variance Profiler:", "telemetry_noise"),
            ("ML Predictor Convolution Model:", "telemetry_ml"),
            ("Deep Learning Prediction:", "telemetry_dl"),
        ]
        
        self.telemetry_labels = {}
        for idx, (label_txt, var_name) in enumerate(telemetry_fields):
            box = ctk.CTkFrame(scroll, fg_color=colors.SIDEBAR, border_color=colors.CARD_BORDER, border_width=1, corner_radius=6)
            box.pack(fill="x", pady=5, padx=5)
            box.grid_columnconfigure(0, weight=1)
            
            lbl_title = ctk.CTkLabel(
                box,
                text=label_txt,
                font=fonts.SMALL_BOLD_FONT,
                text_color=colors.PRIMARY
            )
            lbl_title.pack(anchor="w", padx=12, pady=(8, 2))
            
            lbl_content = ctk.CTkLabel(
                box,
                text="-",
                font=fonts.BODY_FONT,
                text_color=colors.TEXT_PRIMARY,
                justify="left",
                wraplength=380,
                anchor="w"
            )
            lbl_content.pack(anchor="w", padx=12, pady=(2, 8))
            self.telemetry_labels[var_name] = lbl_content

    def setup_bottom_pane(self):
        self.bottom_pane.grid_columnconfigure(0, weight=1)
        
        # Recommendation alert box
        self.rec_box = ctk.CTkFrame(self.bottom_pane, fg_color=colors.SIDEBAR, border_color=colors.CARD_BORDER, border_width=1, corner_radius=6)
        self.rec_box.pack(fill="x", padx=15, pady=(15, 10))
        
        self.rec_title = ctk.CTkLabel(
            self.rec_box,
            text="ENGINE RECOMMENDATIONS & COUNTERMEASURES",
            font=fonts.SMALL_BOLD_FONT,
            text_color=colors.TEXT_SECONDARY
        )
        self.rec_title.pack(anchor="w", padx=15, pady=(8, 2))
        
        self.rec_text = ctk.CTkLabel(
            self.rec_box,
            text="-",
            font=fonts.BODY_BOLD_FONT,
            text_color=colors.TEXT_PRIMARY,
            justify="left",
            wraplength=650,
            anchor="w"
            # We will color this dynamic depending on status
        )
        self.rec_text.pack(anchor="w", padx=15, pady=(2, 10))
        
        # Buttons Row
        self.btns_row = ctk.CTkFrame(self.bottom_pane, fg_color="transparent")
        self.btns_row.pack(fill="x", padx=15, pady=(5, 15))
        
        self.btn_report = CyberButton(
            self.btns_row,
            text="📋 OPEN REPORT",
            variant="primary",
            command=self.open_report_action,
            height=38
        )
        self.btn_report.pack(side="left", padx=(0, 10))
        
        self.btn_folder = CyberButton(
            self.btns_row,
            text="📁 OPEN OUTPUT FOLDER",
            variant="outline",
            command=self.open_output_folder_action,
            height=38
        )
        self.btn_folder.pack(side="left", padx=5)
        
        self.btn_export = CyberButton(
            self.btns_row,
            text="📤 EXPORT TELEMETRY JSON",
            variant="outline",
            command=self.export_json_action,
            height=38
        )
        self.btn_export.pack(side="left", padx=5)
        
        self.btn_scan_new = CyberButton(
            self.btns_row,
            text="Scan Another File",
            variant="secondary",
            command=self.scan_another_file,
            height=38
        )
        self.btn_scan_new.pack(side="right")

    def display_results(self, result_dict):
        """
        Sets UI labels, colors, and plots charts based on scan output.
        """
        self.active_result = result_dict
        
        status = result_dict["status"].upper()
        threat = result_dict["threat_level"].upper()
        
        # Badge Configuration
        if status == "SAFE":
            badge_color = colors.SUCCESS
            badge_bg = ("#D1E7DD", "#1b3b22")
            rec_color = colors.SUCCESS
        elif status == "SUSPICIOUS":
            badge_color = colors.WARNING
            badge_bg = ("#FFF3CD", "#3a301a")
            rec_color = colors.WARNING
        else: # THREAT
            badge_color = colors.DANGER
            badge_bg = ("#F8D7DA", "#3d1b1a")
            rec_color = colors.DANGER
            
        self.badge_lbl.configure(
            text=f"{status}  |  THREAT LEVEL: {threat}",
            text_color=badge_color,
            fg_color=badge_bg
        )
        
        # Summary variables
        self.summary_labels["lbl_filename"].configure(text=self.truncate(result_dict["file_name"], 24))
        self.summary_labels["lbl_format"].configure(text=result_dict["file_type"])
        self.summary_labels["lbl_size"].configure(text=result_dict["file_size"])
        self.summary_labels["lbl_confidence"].configure(text=result_dict["confidence"])
        self.summary_labels["lbl_entropy"].configure(text=str(result_dict["entropy"]))
        self.summary_labels["lbl_sha"].configure(text=result_dict["sha256"])
        self.summary_labels["lbl_filepath"].configure(text=self.truncate(result_dict.get("file_path", "-"), 40))
        self.summary_labels["lbl_detector"].configure(text=result_dict.get("detector_used", "-"))
        self.summary_labels["lbl_exectime"].configure(text=result_dict.get("execution_time", "-"))
        
        # Telemetry descriptions
        self.telemetry_labels["telemetry_metadata"].configure(text=result_dict["metadata_status"])
        self.telemetry_labels["telemetry_lsb"].configure(text=result_dict["lsb_analysis"])
        self.telemetry_labels["telemetry_noise"].configure(text=result_dict["noise_analysis"])
        # ML and DL predictions are shown as separate rows so both are visible
        # side by side; ml_prediction falls back to the legacy ai_prediction
        # key so older/seeded history rows (which predate this field) still work.
        self.telemetry_labels["telemetry_ml"].configure(
            text=result_dict.get("ml_prediction", result_dict.get("ai_prediction", "-"))
        )
        self.telemetry_labels["telemetry_dl"].configure(
            text=result_dict.get("dl_prediction", "DL model output not provided by backend for this file type.")
        )
        
        # Recommendations
        self.rec_text.configure(text=result_dict["recommendation"], text_color=rec_color)
        
        # Report action buttons — grey out non-fatally when no report was
        # generated for this scan (report_path is "" per backend_bridge's
        # own try/except around report_generator).
        report_path = result_dict.get("report_path", "")
        has_report = bool(report_path)
        self.btn_report.configure(state="normal" if has_report else "disabled")
        self.btn_folder.configure(state="normal" if has_report else "disabled")
        
        # Draw Matplotlib Graphs inside Tabs
        # Tab 2: Entropy Histogram plot - use real entropy data from scan_store
        for child in self.entropy_chart_box.winfo_children():
            child.destroy()
        entropy_data = scan_store.get_entropy_values()
        entropy_plot = ChartPlaceholder(
            self.entropy_chart_box,
            chart_type="entropy_hist",
            data=entropy_data
        )
        entropy_plot.pack(fill="both", expand=True)
        
        # Tab 3: Noise pattern plot
        for child in self.noise_chart_box.winfo_children():
            child.destroy()
        # Show standard line/radar matching noise variance
        noise_plot = ChartPlaceholder(self.noise_chart_box, chart_type="radar")
        noise_plot.pack(fill="both", expand=True)

    def open_report_action(self):
        if not self.active_result:
            return
        file_actions.open_report(self.active_result.get("report_path", ""))

    def open_output_folder_action(self):
        if not self.active_result:
            return
        file_actions.open_output_folder(self.active_result.get("report_path", ""))

    def export_json_action(self):
        """
        Writes the full Unified Result Object (everything currently shown
        on this page, including the raw backend analysis) to a
        user-chosen .json file. This is real data already held in memory
        on self.active_result — nothing is generated or simulated here.
        """
        if not self.active_result:
            return

        target_path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json")],
            initialfile=f"stegdetect_report_{self.active_result['file_name'].replace('.', '_')}.json"
        )

        if not target_path:
            return

        try:
            with open(target_path, "w", encoding="utf-8") as fh:
                json.dump(self.active_result, fh, indent=2, default=str)
            messagebox.showinfo(
                "Export Successful",
                f"Telemetry details successfully written to:\n\n{target_path}"
            )
        except Exception as exc:
            messagebox.showerror("Export Failed", f"Could not write the JSON file:\n\n{exc}")
            
    def scan_another_file(self):
        if self.navigate_to:
            self.navigate_to("Upload File")
            
    def truncate(self, text, limit):
        return text[:limit-3] + "..." if len(text) > limit else text
        
    def refresh_page(self):
        # Fallback view check if they navigate from sidebar directly before scanning a file
        if not self.active_result:
            # Pick a threat scan from real history so it looks occupied
            all_scans = scan_store.get_all_scans()
            threats = [s for s in all_scans if s.get("status") == "Threat"]
            if threats:
                self.display_results(threats[0])
            elif all_scans:
                self.display_results(all_scans[0])
            else:
                pass # Empty default state
        else:
            # Refresh standard views
            self.display_results(self.active_result)
