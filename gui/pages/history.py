import sys
from pathlib import Path
import customtkinter as ctk
from tkinter import messagebox

GUI_ROOT = Path(__file__).resolve().parents[1]
if str(GUI_ROOT) not in sys.path:
    sys.path.insert(0, str(GUI_ROOT))

from styles import colors, fonts
from widgets.buttons import CyberButton
from utils import scan_store

class HistoryPage(ctk.CTkFrame):
    """
    Searchable and sortable log table of scanned files history.
    """
    def __init__(self, master, navigate_to=None, view_result_callback=None, **kwargs):
        super().__init__(master=master, fg_color="transparent", **kwargs)
        self.navigate_to = navigate_to
        self.view_result_callback = view_result_callback
        
        # Grid settings
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        
        # 1. Top Control Bar: Search and Sort
        self.control_bar = ctk.CTkFrame(self, fg_color=colors.CARD, border_color=colors.CARD_BORDER, border_width=1, corner_radius=8, height=60)
        self.control_bar.grid(row=0, column=0, sticky="ew", pady=(10, 15))
        self.control_bar.pack_propagate(False)
        
        # Search Box
        self.search_val = ctk.StringVar()
        self.search_val.trace_add("write", lambda name, index, mode: self.filter_data())
        
        self.search_entry = ctk.CTkEntry(
            self.control_bar,
            placeholder_text="🔍 Search file names or format categories...",
            textvariable=self.search_val,
            width=280,
            height=34,
            fg_color=colors.SIDEBAR,
            border_color=colors.CARD_BORDER,
            text_color=colors.TEXT_PRIMARY
        )
        self.search_entry.pack(side="left", padx=15, pady=13)
        
        # Sort Combobox
        self.sort_combobox = ctk.CTkComboBox(
            self.control_bar,
            values=["Newest First", "Oldest First", "Confidence (High-Low)", "Confidence (Low-High)"],
            command=lambda v: self.filter_data(),
            width=180,
            height=34,
            fg_color=colors.SIDEBAR,
            border_color=colors.CARD_BORDER,
            button_color=colors.PRIMARY,
            button_hover_color=colors.PRIMARY_HOVER,
            dropdown_fg_color=colors.CARD,
            dropdown_hover_color=colors.SIDEBAR
        )
        self.sort_combobox.set("Newest First")
        self.sort_combobox.pack(side="right", padx=15, pady=13)
        
        # 2. Main Area: Scrollable Table Card
        self.table_card = ctk.CTkFrame(
            self,
            fg_color=colors.CARD,
            border_color=colors.CARD_BORDER,
            border_width=1,
            corner_radius=8
        )
        self.table_card.grid(row=1, column=0, sticky="nsew", pady=(0, 10))
        self.table_card.grid_columnconfigure(0, weight=1)
        self.table_card.grid_rowconfigure(1, weight=1)
        
        # Table Header
        self.header_frame = ctk.CTkFrame(self.table_card, fg_color=colors.SIDEBAR, height=40, corner_radius=0)
        self.header_frame.grid(row=0, column=0, sticky="ew")
        self.header_frame.grid_columnconfigure((0, 1, 2, 3, 4), weight=2)
        self.header_frame.grid_columnconfigure(5, weight=1)  # Actions column smaller
        
        headers = ["File Name", "Scan Date", "Format", "Status", "Confidence", "Actions"]
        for idx, h_text in enumerate(headers):
            lbl = ctk.CTkLabel(
                self.header_frame,
                text=h_text,
                font=fonts.SMALL_BOLD_FONT,
                text_color=colors.TEXT_SECONDARY,
                anchor="center" if idx >= 3 else "w",
                padx=15
            )
            lbl.grid(row=0, column=idx, sticky="ew", pady=10)
            
        # Scrollable Rows
        self.rows_container = ctk.CTkScrollableFrame(self.table_card, fg_color="transparent")
        self.rows_container.grid(row=1, column=0, sticky="nsew", padx=2, pady=2)
        self.rows_container.grid_columnconfigure((0, 1, 2, 3, 4), weight=2)
        self.rows_container.grid_columnconfigure(5, weight=1)
        
        # Render initial dataset
        self.render_rows(scan_store.get_all_scans())

    def render_rows(self, data_list):
        # Clear existing row objects
        for child in self.rows_container.winfo_children():
            child.destroy()
            
        if not data_list:
            no_lbl = ctk.CTkLabel(
                self.rows_container,
                text="No matching security logs found.",
                font=fonts.BODY_BOLD_FONT,
                text_color=colors.TEXT_SECONDARY,
                anchor="center"
            )
            no_lbl.grid(row=0, column=0, columnspan=6, pady=40, sticky="ew")
            return
            
        for row_idx, scan in enumerate(data_list):
            # Row Background container (we draw cells directly inside the container)
            # Column 0: File Name
            name_lbl = ctk.CTkLabel(
                self.rows_container,
                text=self.truncate(scan["file_name"], 24),
                font=fonts.SMALL_BOLD_FONT,
                text_color=colors.TEXT_PRIMARY,
                anchor="w",
                padx=15
            )
            name_lbl.grid(row=row_idx, column=0, sticky="ew", pady=8)
            
            # Column 1: Date
            date_lbl = ctk.CTkLabel(
                self.rows_container,
                text=scan["date"],
                font=fonts.MONO_SMALL_FONT,
                text_color=colors.TEXT_SECONDARY,
                anchor="w",
                padx=15
            )
            date_lbl.grid(row=row_idx, column=1, sticky="ew", pady=8)
            
            # Column 2: Format
            cat_lbl = ctk.CTkLabel(
                self.rows_container,
                text=scan["file_type"],
                font=fonts.SMALL_FONT,
                text_color=colors.TEXT_SECONDARY,
                anchor="w",
                padx=15
            )
            cat_lbl.grid(row=row_idx, column=2, sticky="ew", pady=8)
            
            # Column 3: Status Badge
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
                self.rows_container,
                text=status_text,
                font=fonts.SMALL_BOLD_FONT,
                text_color=status_color,
                fg_color=badge_bg,
                corner_radius=4,
                width=90,
                height=24
            )
            status_lbl.grid(row=row_idx, column=3, pady=8)
            
            # Column 4: Confidence
            conf_lbl = ctk.CTkLabel(
                self.rows_container,
                text=scan["confidence"],
                font=fonts.MONO_SMALL_FONT,
                text_color=colors.TEXT_PRIMARY
            )
            conf_lbl.grid(row=row_idx, column=4, pady=8)
            
            # Column 5: Action Buttons (📂 view, 🗑️ delete)
            actions_frame = ctk.CTkFrame(self.rows_container, fg_color="transparent")
            actions_frame.grid(row=row_idx, column=5, pady=8)
            
            btn_view = ctk.CTkButton(
                actions_frame,
                text="📂",
                width=28,
                height=26,
                font=("Segoe UI", 10),
                fg_color=("#E1E4E8", "#1E293B"),
                hover_color=colors.PRIMARY,
                text_color=colors.TEXT_PRIMARY,
                corner_radius=4,
                command=lambda s=scan: self.view_details(s)
            )
            btn_view.pack(side="left", padx=2)
            
            btn_del = ctk.CTkButton(
                actions_frame,
                text="🗑️",
                width=28,
                height=26,
                font=("Segoe UI", 10),
                fg_color=("#E1E4E8", "#1E293B"),
                hover_color=colors.DANGER,
                text_color=colors.TEXT_PRIMARY,
                corner_radius=4,
                command=lambda s=scan: self.confirm_deletion(s)
            )
            btn_del.pack(side="left", padx=2)
            
            # Draw micro row divider lines
            sep = ctk.CTkFrame(self.rows_container, height=1, fg_color=colors.CARD_BORDER)
            sep.grid(row=row_idx, column=0, columnspan=6, sticky="ew", pady=(6, 0))

    def filter_data(self):
        """
        Filters the dummy database using search query input and active sort dropdown options.
        """
        query = self.search_val.get().lower().strip()
        data = list(scan_store.get_all_scans())
        
        # 1. Search filter
        if query:
            data = [
                s for s in data 
                if query in s["file_name"].lower() or query in s["file_type"].lower()
            ]
            
        # 2. Sort ordering
        sort_mode = self.sort_combobox.get()
        if sort_mode == "Newest First":
            data.sort(key=lambda x: x["date"], reverse=True)
        elif sort_mode == "Oldest First":
            data.sort(key=lambda x: x["date"])
        elif sort_mode == "Confidence (High-Low)":
            data.sort(key=lambda x: float(x["confidence"].replace("%", "")), reverse=True)
        elif sort_mode == "Confidence (Low-High)":
            data.sort(key=lambda x: float(x["confidence"].replace("%", "")))
            
        self.render_rows(data)

    def view_details(self, scan_record):
        """
        Fires views callback passing selected scan variables.
        """
        if self.view_result_callback:
            self.view_result_callback(scan_record)

    def confirm_deletion(self, scan_record):
        confirm = messagebox.askyesno(
            "Remove Security Log",
            f"Are you sure you want to permanently delete the audit record for:\n\n{scan_record['file_name']}?"
        )
        if confirm:
            scan_store.delete_scan(scan_record["sha256"])
            self.filter_data() # refresh

    def truncate(self, text, limit):
        return text[:limit-3] + "..." if len(text) > limit else text
        
    def refresh_page(self):
        # Clear search and reset sort
        self.search_val.set("")
        self.sort_combobox.set("Newest First")
        self.filter_data()
