import sys
from pathlib import Path

GUI_ROOT = Path(__file__).resolve().parent
if str(GUI_ROOT) not in sys.path:
    sys.path.insert(0, str(GUI_ROOT))

import tkinter as tk
import customtkinter as ctk
from styles import colors, fonts, theme
from widgets import Sidebar, Header, StatusBar
from pages import (
    DashboardPage,
    UploadPage,
    ScanningPage,
    ResultsPage,
    HistoryPage,
    SettingsPage,
    AboutPage,
    LSBSteganographyPage,
    ExperimentalEvaluationPage,
    ComparativeAnalysisPage,
    SecurityEvaluationPage,
)
from controllers.detection_controller import DetectionController

class StegDetectApp(ctk.CTk):
    """
    Main application orchestrator handling layout structure, navigation, 
    and views routing.
    """
    def __init__(self):
        super().__init__()
        
        # Setup window properties
        self.title("StegDetect AI - Intelligent Steganography Detection Tool")
        self.geometry("1150x720")
        self.minsize(1050, 680)
        
        # Center the window on the desktop
        self.center_window()
        
        # Setup theme styles variables
        theme.setup_global_theme()
        self.configure(fg_color=colors.BG)
        
        # Grid Configuration (1150 x 720 split)
        # Col 0: Sidebar (fixed width), Col 1: Content space
        self.grid_columnconfigure(0, weight=0)
        self.grid_columnconfigure(1, weight=1)
        
        # Row 0: Header, Row 1: Content main, Row 2: Status Bar
        self.grid_rowconfigure(0, weight=0)
        self.grid_rowconfigure(1, weight=1)
        self.grid_rowconfigure(2, weight=0)
        
        # 1. Left Sidebar
        self.sidebar = Sidebar(self, current_page="Dashboard", on_navigate=self.show_page)
        self.sidebar.grid(row=0, column=0, rowspan=3, sticky="nsew")
        
        # 2. Top Header
        self.header = Header(self, title="DASHBOARD")
        self.header.grid(row=0, column=1, sticky="ew")
        
        # 3. Bottom Status Bar
        self.status_bar = StatusBar(self)
        self.status_bar.grid(row=2, column=1, sticky="ew")
        
        # 4. Main Content Area Frame (Acts as a viewport wrapper)
        self.content_viewport = ctk.CTkFrame(self, fg_color="transparent")
        self.content_viewport.grid(row=1, column=1, sticky="nsew", padx=15, pady=5)
        self.content_viewport.grid_columnconfigure(0, weight=1)
        self.content_viewport.grid_rowconfigure(0, weight=1)
        
        # Create the detection controller (shared across the entire app lifetime)
        self.detection_controller = DetectionController(self)
        
        # Instantiate pages
        self.pages = {}
        self.setup_pages()
        
        # Default start page
        self.active_page_name = "Dashboard"
        self.show_page("Dashboard")

    def center_window(self):
        self.update_idletasks()
        width = 1150
        height = 720
        x = (self.winfo_screenwidth() // 2) - (width // 2)
        y = (self.winfo_screenheight() // 2) - (height // 2)
        self.geometry(f"{width}x{height}+{x}+{y}")

    def setup_pages(self):
        """
        Creates instances of all views and puts them into the viewport.
        """
        # Pages dict mapping
        self.pages["Dashboard"] = DashboardPage(self.content_viewport, navigate_to=self.show_page)
        
        self.pages["Upload File"] = UploadPage(
            self.content_viewport,
            on_start_scan=self.start_scanning_flow
        )
        
        self.pages["Scanning"] = ScanningPage(
            self.content_viewport,
            on_complete=self.finish_scanning_flow,
            on_cancel=self.cancel_scanning_flow,
            detection_controller=self.detection_controller
        )
        
        self.pages["Results"] = ResultsPage(
            self.content_viewport,
            navigate_to=self.show_page
        )
        
        self.pages["Report History"] = HistoryPage(
            self.content_viewport,
            navigate_to=self.show_page,
            view_result_callback=self.view_historic_result
        )
        
        self.pages["Settings"] = SettingsPage(self.content_viewport, navigate_to=self.show_page)
        self.pages["About"] = AboutPage(self.content_viewport, navigate_to=self.show_page)
        self.pages["LSB Steganography"] = LSBSteganographyPage(self.content_viewport)
        self.pages["Experimental Evaluation"] = ExperimentalEvaluationPage(self.content_viewport)
        self.pages["Comparative Analysis"] = ComparativeAnalysisPage(self.content_viewport)
        self.pages["Security Evaluation"] = SecurityEvaluationPage(self.content_viewport)
        
        # Make all pages fill the viewport container (grid them, but hide by default)
        for page_name, page_frame in self.pages.items():
            page_frame.grid(row=0, column=0, sticky="nsew")
            page_frame.grid_remove()

    def show_page(self, page_name):
        """
        Swaps visible page frame inside the content viewport.
        """
        if page_name not in self.pages:
            return
            
        # Stop any active scanning loop if they browse away
        if self.active_page_name == "Scanning" and page_name != "Scanning":
            self.pages["Scanning"].running = False
            
        # Hide active page
        if self.active_page_name in self.pages:
            self.pages[self.active_page_name].grid_remove()
            
        # Show new page
        self.active_page_name = page_name
        active_frame = self.pages[page_name]
        active_frame.grid()
        
        # Trigger page refresh / reload from db
        if hasattr(active_frame, "refresh_page"):
            active_frame.refresh_page()
            
        # Update header and sidebar styles
        self.header.set_title(page_name.upper())
        self.sidebar.set_active(page_name)
        
        # Update bottom status bar context
        self.update_status_context(page_name)

    def update_status_context(self, page_name):
        if page_name == "Dashboard":
            self.status_bar.set_status("Ready | Engine Idle | Live telemetry operational", "info")
        elif page_name == "Upload File":
            self.status_bar.set_status("File Import | Waiting for target selection...", "info")
        elif page_name == "Scanning":
            self.status_bar.set_status("Engine Working | Processing algorithms...", "warning")
        elif page_name == "Results":
            self.status_bar.set_status("Analysis Complete | Signatures plotted", "success")
        elif page_name == "Report History":
            self.status_bar.set_status("Security Logs Database loaded", "info")
        elif page_name == "LSB Steganography":
            self.status_bar.set_status("LSB embedding and extraction tools ready", "info")
        elif page_name == "Experimental Evaluation":
            self.status_bar.set_status("Experimental evaluation system ready", "info")
        elif page_name == "Comparative Analysis":
            self.status_bar.set_status("Comparative analysis system ready", "info")
        elif page_name == "Security Evaluation":
            self.status_bar.set_status("Security evaluation system ready", "info")
        else:
            self.status_bar.set_status("System Configuration active", "info")

    # Scanning workflow transition helpers
    def start_scanning_flow(self, file_details):
        self.show_page("Scanning")
        self.pages["Scanning"].start_scan(file_details)
        
    def cancel_scanning_flow(self):
        self.status_bar.set_status("Scan aborted by user.", "danger")
        self.show_page("Upload File")
        
    def finish_scanning_flow(self, scan_result):
        # Forward findings dictionary to results view
        self.pages["Results"].display_results(scan_result)
        self.show_page("Results")
        
    def view_historic_result(self, scan_record):
        # Open historic log in results screen
        self.pages["Results"].display_results(scan_record)
        self.show_page("Results")

if __name__ == "__main__":
    # Start loop
    app = StegDetectApp()
    app.mainloop()
