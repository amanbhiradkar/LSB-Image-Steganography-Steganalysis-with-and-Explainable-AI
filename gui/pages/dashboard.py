import os
import subprocess
import sys
from pathlib import Path
import customtkinter as ctk
from tkinter import messagebox

GUI_ROOT = Path(__file__).resolve().parents[1]
if str(GUI_ROOT) not in sys.path:
    sys.path.insert(0, str(GUI_ROOT))

from styles import colors, fonts
from widgets.stat_card import StatCard
from widgets.chart_placeholder import ChartPlaceholder
from widgets.buttons import CyberButton
from utils import scan_store

class DashboardPage(ctk.CTkFrame):
    """
    Main dashboard page showing telemetry status, charts, and activity.
    """
    def __init__(self, master, navigate_to=None, **kwargs):
        super().__init__(master=master, fg_color="transparent", **kwargs)
        self.navigate_to = navigate_to
        
        # Configure layout rows/cols
        self.grid_columnconfigure(0, weight=3)
        self.grid_columnconfigure(1, weight=2)
        self.grid_rowconfigure(0, weight=0)
        self.grid_rowconfigure(1, weight=1)

        # Refresh stats data
        stats = scan_store.get_stats()
        
        # 1. Top Section: Stats Cards Grid
        self.stats_grid = ctk.CTkFrame(self, fg_color="transparent")
        self.stats_grid.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(10, 15))
        
        # Four column layout for stat cards
        for i in range(4):
            self.stats_grid.grid_columnconfigure(i, weight=1)
            
        self.card_total = StatCard(
            self.stats_grid, 
            title="Total Scans", 
            value=stats["total_scanned"], 
            trend="From history",
            trend_direction="none",
            icon="🔎"
        )
        self.card_total.grid(row=0, column=0, padx=5, sticky="ew")
        
        self.card_threats = StatCard(
            self.stats_grid, 
            title="Threats Found", 
            value=stats["threats_detected"], 
            trend="Recorded",
            trend_direction="none",
            icon="🚨"
        )
        self.card_threats.grid(row=0, column=1, padx=5, sticky="ew")
        
        self.card_reports = StatCard(
            self.stats_grid, 
            title="Reports Generated", 
            value=stats["reports_generated"], 
            trend="Recorded",
            trend_direction="none",
            icon="📋"
        )
        self.card_reports.grid(row=0, column=2, padx=5, sticky="ew")
        
        self.card_safe = StatCard(
            self.stats_grid, 
            title="Safe Files", 
            value=stats["safe_detected"], 
            trend="Recorded",
            trend_direction="none",
            icon="✅"
        )
        self.card_safe.grid(row=0, column=3, padx=5, sticky="ew")

        # 2. Main Area Split
        self.left_column = ctk.CTkFrame(self, fg_color="transparent")
        self.left_column.grid(row=1, column=0, sticky="nsew", padx=(0, 10))
        self.left_column.grid_columnconfigure(0, weight=1)
        self.left_column.grid_rowconfigure(1, weight=1)
        
        self.right_column = ctk.CTkFrame(self, fg_color="transparent")
        self.right_column.grid(row=1, column=1, sticky="nsew", padx=(10, 0))
        self.right_column.grid_columnconfigure(0, weight=1)
        self.right_column.grid_rowconfigure(0, weight=1)
        self.right_column.grid_rowconfigure(1, weight=1)
        
        # Left Side: Recent Scans Table Container
        self.table_card = ctk.CTkFrame(self.left_column, fg_color=colors.CARD, border_color=colors.CARD_BORDER, border_width=1, corner_radius=8)
        self.table_card.grid(row=1, column=0, sticky="nsew", pady=(0, 10))
        self.table_card.grid_columnconfigure(0, weight=1)
        self.table_card.grid_rowconfigure(1, weight=1)
        
        self.table_title = ctk.CTkLabel(
            self.table_card,
            text="RECENT SECURITY SCANS",
            font=("Segoe UI", 12, "bold"),
            text_color=colors.TEXT_SECONDARY
        )
        self.table_title.grid(row=0, column=0, sticky="w", padx=15, pady=(15, 10))
        
        # Render Table Rows inside a scrollable frame
        self.table_scroll = ctk.CTkScrollableFrame(self.table_card, fg_color="transparent")
        self.table_scroll.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 15))
        self.table_scroll.grid_columnconfigure((0, 1, 2, 3, 4), weight=1)
        
        self.populate_recent_table()

        # Right Side: Matplotlib charts
        # Chart 1: Threat distribution - pass real stats from scan_store
        self.donut_chart = ChartPlaceholder(
            self.right_column,
            chart_type="donut",
            data={
                "safe": stats["safe_detected"],
                "suspicious": stats["suspicious_detected"],
                "threat": stats["threats_detected"]
            }
        )
        self.donut_chart.grid(row=0, column=0, sticky="nsew", pady=(0, 8))

        # Chart 2: Daily scan history - use real data from scan_store
        daily_counts = scan_store.get_daily_scan_counts(days=7)
        if daily_counts:
            # Convert to lists for chart
            days = list(daily_counts.keys())
            scans = list(daily_counts.values())
            self.bar_chart = ChartPlaceholder(
                self.right_column,
                chart_type="bar",
                data={"days": days, "scans": scans}
            )
        else:
            # No scan history available - show empty state
            self.bar_chart = ChartPlaceholder(self.right_column, chart_type="bar")
        self.bar_chart.grid(row=1, column=0, sticky="nsew", pady=(8, 10))

    def populate_recent_table(self):
        # Table Header
        headers = ["File Name", "Date/Time", "Status", "Confidence", "Report"]
        for col_idx, h_text in enumerate(headers):
            lbl = ctk.CTkLabel(
                self.table_scroll, 
                text=h_text, 
                font=fonts.SMALL_BOLD_FONT, 
                text_color=colors.TEXT_SECONDARY,
                anchor="w"
            )
            lbl.grid(row=0, column=col_idx, padx=10, pady=8, sticky="ew")
            
        # Draw separator line
        sep = ctk.CTkFrame(self.table_scroll, height=2, fg_color=colors.CARD_BORDER)
        sep.grid(row=1, column=0, columnspan=5, sticky="ew", pady=2)
        
        # Get data
        recent_scans = scan_store.get_recent_scans(6)
        
        for row_idx, scan in enumerate(recent_scans, start=2):
            # Name
            name_lbl = ctk.CTkLabel(
                self.table_scroll, 
                text=self.truncate_filename(scan["file_name"]), 
                font=fonts.SMALL_BOLD_FONT, 
                text_color=colors.TEXT_PRIMARY,
                anchor="w"
            )
            name_lbl.grid(row=row_idx, column=0, padx=10, pady=6, sticky="ew")
            
            # Date
            date_lbl = ctk.CTkLabel(
                self.table_scroll, 
                text=scan["date"], 
                font=fonts.MONO_SMALL_FONT, 
                text_color=colors.TEXT_SECONDARY,
                anchor="w"
            )
            date_lbl.grid(row=row_idx, column=1, padx=10, pady=6, sticky="ew")
            
            # Status Badge
            status_text = scan["status"].upper()
            if status_text == "SAFE":
                status_color = colors.SUCCESS
                badge_bg = ("#D1E7DD", "#1b3b22")
            elif status_text == "SUSPICIOUS":
                status_color = colors.WARNING
                badge_bg = ("#FFF3CD", "#3a301a")
            else:
                status_color = colors.DANGER
                badge_bg = ("#F8D7DA", "#3d1b1a")
                
            status_lbl = ctk.CTkLabel(
                self.table_scroll, 
                text=status_text, 
                font=fonts.SMALL_BOLD_FONT, 
                text_color=status_color,
                fg_color=badge_bg,
                corner_radius=4,
                width=80,
                height=22
            )
            status_lbl.grid(row=row_idx, column=2, padx=10, pady=6)
            
            # Confidence
            conf_lbl = ctk.CTkLabel(
                self.table_scroll, 
                text=scan["confidence"], 
                font=fonts.MONO_SMALL_FONT, 
                text_color=colors.TEXT_PRIMARY,
                anchor="center"
            )
            conf_lbl.grid(row=row_idx, column=3, padx=10, pady=6)

            # Report action — opens the real report generated for this scan
            report_path = scan.get("report_path", "")
            btn_report = ctk.CTkButton(
                self.table_scroll,
                text="📄 Open" if report_path else "—",
                width=64,
                height=24,
                font=fonts.SMALL_BOLD_FONT,
                fg_color=("#E1E4E8", "#1E293B") if report_path else "transparent",
                hover_color=colors.PRIMARY,
                text_color=colors.TEXT_PRIMARY if report_path else colors.TEXT_SECONDARY,
                corner_radius=4,
                state="normal" if report_path else "disabled",
                command=(lambda p=report_path: self.open_report(p)) if report_path else None
            )
            btn_report.grid(row=row_idx, column=4, padx=10, pady=6)
            
            # Hover highlight simulation on rows
            for lbl in [name_lbl, date_lbl, conf_lbl]:
                lbl.bind("<Enter>", lambda e, r=row_idx: self.highlight_row(r, True))
                lbl.bind("<Leave>", lambda e, r=row_idx: self.highlight_row(r, False))

    def open_report(self, report_path):
        """Opens a generated report file with the OS default application."""
        if not report_path or not os.path.exists(report_path):
            messagebox.showerror(
                "Report Not Found",
                "This report file could not be found on disk.\nIt may have been moved or deleted."
            )
            return
        try:
            if sys.platform == "win32":
                os.startfile(report_path)  # noqa: E501 - Windows only
            elif sys.platform == "darwin":
                subprocess.Popen(["open", report_path])
            else:
                subprocess.Popen(["xdg-open", report_path])
        except Exception as exc:
            messagebox.showerror("Unable to Open Report", f"Could not open the report file:\n\n{exc}")

    def highlight_row(self, row_idx, is_hover):
        # We can dynamically highlight individual cells if desired, but 
        # for clean look, standard rendering with hover pointer works nicely.
        pass

    def truncate_filename(self, filename, length=24):
        if len(filename) > length:
            return filename[:length-3] + "..."
        return filename

    def refresh_page(self):
        """
        Updates statistics and re-fetches database entries.
        """
        # Re-fetch stats
        stats = scan_store.get_stats()
        self.card_total.set_value(stats["total_scanned"])
        self.card_threats.set_value(stats["threats_detected"])
        self.card_reports.set_value(stats["reports_generated"])
        self.card_safe.set_value(stats["safe_detected"])

        # Clear table scroll children
        for child in self.table_scroll.winfo_children():
            child.destroy()
        self.populate_recent_table()

        # Redraw charts with updated data
        # Destroy old charts and recreate with new data
        self.donut_chart.destroy()
        self.donut_chart = ChartPlaceholder(
            self.right_column,
            chart_type="donut",
            data={
                "safe": stats["safe_detected"],
                "suspicious": stats["suspicious_detected"],
                "threat": stats["threats_detected"]
            }
        )
        self.donut_chart.grid(row=0, column=0, sticky="nsew", pady=(0, 8))

        self.bar_chart.destroy()
        daily_counts = scan_store.get_daily_scan_counts(days=7)
        if daily_counts:
            days = list(daily_counts.keys())
            scans = list(daily_counts.values())
            self.bar_chart = ChartPlaceholder(
                self.right_column,
                chart_type="bar",
                data={"days": days, "scans": scans}
            )
        else:
            self.bar_chart = ChartPlaceholder(self.right_column, chart_type="bar")
        self.bar_chart.grid(row=1, column=0, sticky="nsew", pady=(8, 10))
