import customtkinter as ctk
from tkinter import filedialog, messagebox
from config import REPORT_FOLDER
from styles import colors, fonts
from styles.theme import theme_manager
from widgets.buttons import CyberButton

class SettingsPage(ctk.CTkFrame):
    """
    Settings interface allowing modification of visual appearance and output directories.
    """
    def __init__(self, master, navigate_to=None, **kwargs):
        super().__init__(master=master, fg_color="transparent", **kwargs)
        self.navigate_to = navigate_to
        
        # Grid settings
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        
        # Scrollable container for settings options
        self.scroll = ctk.CTkScrollableFrame(
            self,
            fg_color=colors.CARD,
            border_color=colors.CARD_BORDER,
            border_width=1,
            corner_radius=8
        )
        self.scroll.grid(row=0, column=0, sticky="nsew", padx=20, pady=20)
        self.scroll.grid_columnconfigure(0, weight=1)
        
        # 1. SECTION: VISUALS
        self.create_section_header("VISUAL INTERFACE CONFIGURATION")
        
        # Dark/Light Toggle
        self.theme_frame = self.create_setting_row("Appearance Mode", "Toggle between high-contrast dark space and light workspace.")
        self.theme_switch = ctk.CTkSwitch(
            self.theme_frame,
            text="Dark Mode Active",
            font=fonts.BODY_BOLD_FONT,
            progress_color=colors.PRIMARY,
            command=self.toggle_appearance_mode
        )
        self.theme_switch.select() # default active
        self.theme_switch.pack(side="right", padx=15)
        
        # Accent Selection
        self.accent_frame = self.create_setting_row("Accent Theme Color", "Accent color changes are not implemented.")
        self.accent_combo = ctk.CTkComboBox(
            self.accent_frame,
            values=["Cyber Blue", "Emerald Green", "Hazard Yellow", "Crimson Red"],
            command=self.change_accent_color,
            fg_color=colors.SIDEBAR,
            border_color=colors.CARD_BORDER,
            button_color=colors.PRIMARY,
            button_hover_color=colors.PRIMARY_HOVER,
            dropdown_fg_color=colors.CARD,
            dropdown_hover_color=colors.SIDEBAR,
            width=150,
            height=30
        )
        self.accent_combo.set("Cyber Blue")
        self.accent_combo.configure(state="disabled")
        self.accent_combo.pack(side="right", padx=15)
        
        # Divider
        self.create_divider()
        
        # 2. SECTION: PATHS & AUTOMATION
        self.create_section_header("SECURITY AUDIT AUTOMATION")
        
        # Export path
        self.path_frame = self.create_setting_row(
            "Report Folder",
            "Report output currently uses the project reports folder; custom paths are not connected.",
        )
        self.path_val = ctk.StringVar(value=str(REPORT_FOLDER))
        
        self.path_entry = ctk.CTkEntry(
            self.path_frame,
            textvariable=self.path_val,
            width=300,
            height=30,
            fg_color=colors.SIDEBAR,
            border_color=colors.CARD_BORDER,
            text_color=colors.TEXT_PRIMARY,
            font=fonts.MONO_SMALL_FONT
        )
        self.path_entry.pack(side="left", padx=(15, 10))
        
        self.btn_browse = CyberButton(
            self.path_frame,
            text="Browse",
            variant="outline",
            command=self.browse_output_folder,
            height=30,
            width=80
        )
        self.btn_browse.pack(side="left")
        
        # Switched auto saves
        self.save_frame = self.create_setting_row(
            "Automatic Report Export (not implemented)",
            "Scans do not automatically export reports.",
        )
        self.save_switch = ctk.CTkSwitch(
            self.save_frame,
            text="Not implemented",
            font=fonts.BODY_BOLD_FONT,
            progress_color=colors.PRIMARY
        )
        self.save_switch.configure(state="disabled")
        self.save_switch.pack(side="right", padx=15)
        
        self.audio_frame = self.create_setting_row(
            "Deep Audio Inspection (not implemented)",
            "Audio detection does not decrypt or inspect compressed payload bits.",
        )
        self.audio_switch = ctk.CTkSwitch(
            self.audio_frame,
            text="Not implemented",
            font=fonts.BODY_BOLD_FONT,
            progress_color=colors.PRIMARY
        )
        self.audio_switch.configure(state="disabled")
        self.audio_switch.pack(side="right", padx=15)
        
        # Divider
        self.create_divider()
        
        # 3. SECTION: ENGINE TELEMETRY
        self.create_section_header("INTEL ENGINE STATUS")
        
        self.telemetry_box = ctk.CTkFrame(self.scroll, fg_color=colors.SIDEBAR, border_color=colors.CARD_BORDER, border_width=1, corner_radius=6)
        self.telemetry_box.pack(fill="x", padx=15, pady=5)
        
        specs = [
            ("Feature Schema:", "43 numeric features"),
            ("License:", "Not declared"),
            ("Detection:", "Statistical detectors, optional Random Forest")
        ]
        
        for lbl_txt, val_txt in specs:
            row = ctk.CTkFrame(self.telemetry_box, fg_color="transparent")
            row.pack(fill="x", padx=15, pady=6)
            
            l = ctk.CTkLabel(row, text=lbl_txt, font=fonts.SMALL_BOLD_FONT, text_color=colors.TEXT_SECONDARY)
            l.pack(side="left")
            
            v = ctk.CTkLabel(row, text=val_txt, font=fonts.MONO_SMALL_FONT, text_color=colors.TEXT_PRIMARY)
            v.pack(side="right")

        # Save Button Container
        self.save_btn_frame = ctk.CTkFrame(self.scroll, fg_color="transparent")
        self.save_btn_frame.pack(fill="x", padx=15, pady=(25, 15))
        
        self.btn_save_settings = CyberButton(
            self.save_btn_frame,
            text="💾 SAVE PREFERENCES",
            variant="success",
            command=self.save_settings,
            height=40,
            width=200
        )
        self.btn_save_settings.pack(side="right")

    def create_section_header(self, title):
        lbl = ctk.CTkLabel(
            self.scroll,
            text=title,
            font=fonts.SUBTITLE_FONT,
            text_color=colors.PRIMARY
        )
        lbl.pack(anchor="w", padx=15, pady=(20, 10))
        
    def create_setting_row(self, title, desc):
        container = ctk.CTkFrame(self.scroll, fg_color="transparent")
        container.pack(fill="x", padx=15, pady=8)
        
        left_sub = ctk.CTkFrame(container, fg_color="transparent")
        left_sub.pack(side="left", fill="both", expand=True)
        
        t_lbl = ctk.CTkLabel(left_sub, text=title, font=fonts.BODY_BOLD_FONT, text_color=colors.TEXT_PRIMARY)
        t_lbl.pack(anchor="w")
        
        d_lbl = ctk.CTkLabel(left_sub, text=desc, font=fonts.SMALL_FONT, text_color=colors.TEXT_SECONDARY)
        d_lbl.pack(anchor="w")
        
        return container

    def create_divider(self):
        div = ctk.CTkFrame(self.scroll, height=1, fg_color=colors.CARD_BORDER)
        div.pack(fill="x", padx=15, pady=15)
        
    def toggle_appearance_mode(self):
        mode = theme_manager.toggle_mode()
        if mode == "dark":
            self.theme_switch.configure(text="Dark Mode Active")
        else:
            self.theme_switch.configure(text="Light Mode Active")
            
    def change_accent_color(self, value):
        # In a fully connected theme engine, this would reload colors configurations.
        # We will mock the response, indicating the accent color modification will take effect immediately.
        pass

    def browse_output_folder(self):
        folder = filedialog.askdirectory(title="Select Reports Directory")
        if folder:
            self.path_val.set(folder)
            
    def save_settings(self):
        messagebox.showinfo(
            "System Configuration", 
            "Preferences are not persisted yet. Appearance changes apply to this session; "
            "the other settings are not connected to application behavior."
        )
        
    def refresh_page(self):
        pass
