import sys
from pathlib import Path
from tkinter import messagebox
import customtkinter as ctk

GUI_ROOT = Path(__file__).resolve().parents[1]
if str(GUI_ROOT) not in sys.path:
    sys.path.insert(0, str(GUI_ROOT))

from styles import colors, fonts
from widgets.upload_box import UploadBox
from widgets.buttons import CyberButton
from utils.constants import SUPPORTED_FORMATS, FILE_TYPES_ICONS

class UploadPage(ctk.CTkFrame):
    """
    Page view for importing, detailing, and launching scans on files.
    """
    def __init__(self, master, on_start_scan=None, **kwargs):
        super().__init__(master=master, fg_color="transparent", **kwargs)
        self.on_start_scan = on_start_scan
        
        # State variables
        self.selected_file_path = None
        self.file_details = None
        
        # Top-level grid configurations
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        
        # 1. State A: File Upload Drop Box
        self.upload_container = UploadBox(self, on_file_selected=self.handle_file_selection)
        self.upload_container.grid(row=0, column=0, sticky="nsew", padx=20, pady=20)
        
        # 2. State B: Details Panel (Hidden by default, packed/grid-ed when file loaded)
        self.details_panel = ctk.CTkFrame(
            self,
            fg_color=colors.CARD,
            border_color=colors.CARD_BORDER,
            border_width=1,
            corner_radius=8
        )
        # We will grid this frame dynamically on selection.
        self.setup_details_layout()

    def setup_details_layout(self):
        self.details_panel.grid_columnconfigure(0, weight=1)
        self.details_panel.grid_columnconfigure(1, weight=2)
        self.details_panel.grid_rowconfigure(0, weight=1)
        
        # Left container: Large file category icon
        self.icon_container = ctk.CTkFrame(self.details_panel, fg_color=colors.SIDEBAR, corner_radius=6, border_color=colors.CARD_BORDER, border_width=1)
        self.icon_container.grid(row=0, column=0, padx=20, pady=20, sticky="nsew")
        self.icon_container.grid_columnconfigure(0, weight=1)
        self.icon_container.grid_rowconfigure(0, weight=1)
        
        self.large_type_icon = ctk.CTkLabel(
            self.icon_container,
            text="📁",
            font=(fonts.FONT_FAMILY, 96),
            text_color=colors.PRIMARY
        )
        self.large_type_icon.grid(row=0, column=0)
        
        # Right container: Details grid
        self.details_content = ctk.CTkFrame(self.details_panel, fg_color="transparent")
        self.details_content.grid(row=0, column=1, padx=20, pady=20, sticky="nsew")
        self.details_content.grid_columnconfigure(1, weight=1)
        
        self.details_header = ctk.CTkLabel(
            self.details_content,
            text="FILE TELEMETRY & ATTRIBUTES",
            font=fonts.SUBTITLE_FONT,
            text_color=colors.PRIMARY
        )
        self.details_header.grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 15))
        
        # Detail Fields
        fields = [
            ("File Name", "name_val"),
            ("File Directory", "path_val"),
            ("File Size", "size_val"),
            ("File Category", "cat_val"),
            ("SHA-256 Hash", "hash_val")
        ]
        
        self.labels = {}
        for idx, (label_title, val_key) in enumerate(fields, start=1):
            lbl_title = ctk.CTkLabel(
                self.details_content,
                text=label_title,
                font=fonts.SMALL_BOLD_FONT,
                text_color=colors.TEXT_SECONDARY
            )
            lbl_title.grid(row=idx, column=0, sticky="w", pady=6, padx=(0, 15))
            
            # Value display (monospaced for SHA-256, bold for file names)
            font_to_use = fonts.MONO_SMALL_FONT if val_key in ["hash_val", "path_val"] else fonts.BODY_BOLD_FONT
            lbl_val = ctk.CTkLabel(
                self.details_content,
                text="",
                font=font_to_use,
                text_color=colors.TEXT_PRIMARY,
                anchor="w",
                justify="left",
                wraplength=350
            )
            lbl_val.grid(row=idx, column=1, sticky="w", pady=6)
            self.labels[val_key] = lbl_val
            
        # Divider
        div_row = len(fields) + 1
        div = ctk.CTkFrame(self.details_content, height=1, fg_color=colors.CARD_BORDER)
        div.grid(row=div_row, column=0, columnspan=2, sticky="ew", pady=15)
        
        # Action Buttons Container
        btn_row = div_row + 1
        self.actions_container = ctk.CTkFrame(self.details_content, fg_color="transparent")
        self.actions_container.grid(row=btn_row, column=0, columnspan=2, sticky="ew")
        
        self.btn_analyze = CyberButton(
            self.actions_container,
            text="🔒 START SECURITY ANALYSIS",
            variant="success",
            command=self.trigger_analysis,
            height=40,
            width=200
        )
        self.btn_analyze.pack(side="left", padx=(0, 10))
        
        self.btn_reset = CyberButton(
            self.actions_container,
            text="Reset",
            variant="secondary",
            command=self.reset_page,
            height=40,
            width=90
        )
        self.btn_reset.pack(side="left")

    def handle_file_selection(self, file_path):
        """
        Extracts properties from selected file path and transitions GUI to State B.
        """
        path = Path(file_path).expanduser().resolve()
        if not path.is_file():
            messagebox.showerror("File unavailable", f"Selected file does not exist: {path}")
            return

        file_name = path.name
        file_dir = str(path.parent)
        file_size_bytes = path.stat().st_size
        file_size_str = self.format_file_size(file_size_bytes)
        
        ext = path.suffix.lower()
        file_category = None
        
        # Categorize file extension
        for cat, extensions in SUPPORTED_FORMATS.items():
            if ext in extensions:
                file_category = cat
                break

        if file_category is None:
            messagebox.showerror("Unsupported file", f"Unsupported file extension: {ext or '(none)'}")
            return

        self.selected_file_path = str(path)
                
        self.file_details = {
            "name": file_name,
            "path": file_dir,
            "size": file_size_str,
            "category": file_category,
            "full_path": str(path)
        }
        
        # Populate UI Details Label fields
        self.labels["name_val"].configure(text=file_name)
        self.labels["path_val"].configure(text=file_dir)
        self.labels["size_val"].configure(text=file_size_str)
        self.labels["cat_val"].configure(text=file_category)
        # Real SHA-256 is computed once by BackendBridge during the scan
        # itself (see services/backend_bridge.py) — shown here as pending
        # so the file is never hashed twice.
        self.labels["hash_val"].configure(text="Computed during scan…")
        
        # Set large type icon
        icon_map = {
            "Images": ("🖼️", colors.PRIMARY),
            "Audio": ("🎵", ("#8A2BE2", "#A371F7")),
            "Video": ("🎥", colors.WARNING),
            "Documents": ("📄", colors.SUCCESS),
            "Text": ("📝", colors.TEXT_SECONDARY)
        }
        icon_glyph, icon_color = icon_map.get(file_category, ("📁", colors.PRIMARY))
        self.large_type_icon.configure(text=icon_glyph, text_color=icon_color)
        
        # Toggle Layout panels
        self.upload_container.grid_forget()
        self.details_panel.grid(row=0, column=0, sticky="nsew", padx=20, pady=20)
        
    def trigger_analysis(self):
        """
        Fires scanning view, forwarding file details.
        """
        if self.on_start_scan and self.file_details:
            self.on_start_scan(self.file_details)
            
    def format_file_size(self, size_bytes):
        if size_bytes < 1024:
            return f"{size_bytes} B"
        elif size_bytes < 1024 * 1024:
            return f"{size_bytes / 1024:.1f} KB"
        else:
            return f"{size_bytes / (1024 * 1024):.1f} MB"
            
    def reset_page(self):
        self.selected_file_path = None
        self.file_details = None
        
        # Toggle Panels
        self.details_panel.grid_forget()
        self.upload_container.grid(row=0, column=0, sticky="nsew", padx=20, pady=20)
        
    def refresh_page(self):
        # Reset if they navigate back to upload page
        self.reset_page()
