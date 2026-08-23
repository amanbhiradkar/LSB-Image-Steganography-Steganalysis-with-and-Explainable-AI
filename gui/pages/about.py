import customtkinter as ctk
from styles import colors, fonts
from utils.constants import PROJECT_NAME, VERSION, BUILD_ID, DEVELOPER, LICENSE

class AboutPage(ctk.CTkFrame):
    """
    Page view showcasing project metadata, license credentials, and details.
    """
    def __init__(self, master, navigate_to=None, **kwargs):
        super().__init__(master=master, fg_color="transparent", **kwargs)
        self.navigate_to = navigate_to
        
        # Grid settings
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        
        # Main center card
        self.card = ctk.CTkFrame(
            self,
            fg_color=colors.CARD,
            border_color=colors.CARD_BORDER,
            border_width=1,
            corner_radius=8,
            width=550,
            height=450
        )
        self.card.grid(row=0, column=0, pady=20)
        self.card.grid_propagate(False)
        
        self.card.grid_columnconfigure(0, weight=1)
        
        # Logo Icon Large
        self.logo_icon = ctk.CTkLabel(
            self.card,
            text="👁️‍🗨️",
            font=("Segoe UI", 64),
            text_color=colors.PRIMARY
        )
        self.logo_icon.pack(pady=(30, 5))
        
        # Title & Version
        self.title_lbl = ctk.CTkLabel(
            self.card,
            text=PROJECT_NAME,
            font=fonts.TITLE_FONT,
            text_color=colors.TEXT_PRIMARY
        )
        self.title_lbl.pack(pady=2)
        
        self.ver_lbl = ctk.CTkLabel(
            self.card,
            text=f"Version {VERSION}  |  Build {BUILD_ID}",
            font=fonts.MONO_SMALL_FONT,
            text_color=colors.TEXT_SECONDARY
        )
        self.ver_lbl.pack(pady=(0, 15))
        
        # Description
        self.desc_lbl = ctk.CTkLabel(
            self.card,
            text="StegDetect AI is a state-of-the-art intelligent steganography detection client suite. "
                 "Engineered to analyze, inspect, and expose hidden payloads inside image bitplanes, "
                 "audio waves, video motion frames, spreadsheets, text formats, and document streams "
                 "using advanced statistical analysis and neural network models.",
            font=fonts.BODY_FONT,
            text_color=colors.TEXT_SECONDARY,
            wraplength=480,
            justify="center"
        )
        self.desc_lbl.pack(pady=10)
        
        # Details Box
        self.details_box = ctk.CTkFrame(self.card, fg_color=colors.SIDEBAR, border_color=colors.CARD_BORDER, border_width=1, corner_radius=6)
        self.details_box.pack(fill="x", padx=40, pady=15)
        
        specs = [
            ("Core Architect:", DEVELOPER),
            ("License Scope:", LICENSE),
            ("Platform Framework:", "Python 3.12 / CustomTkinter v6.0 / Matplotlib"),
            ("Operation Mode:", "Frontend Telemetry Console (Phase 1)")
        ]
        
        for lbl_txt, val_txt in specs:
            row = ctk.CTkFrame(self.details_box, fg_color="transparent")
            row.pack(fill="x", padx=15, pady=4)
            
            l = ctk.CTkLabel(row, text=lbl_txt, font=fonts.SMALL_BOLD_FONT, text_color=colors.TEXT_SECONDARY)
            l.pack(side="left")
            
            v = ctk.CTkLabel(row, text=val_txt, font=fonts.SMALL_FONT, text_color=colors.TEXT_PRIMARY)
            v.pack(side="right")
            
        # Bottom Copyright
        self.copyright_lbl = ctk.CTkLabel(
            self.card,
            text="© 2026 QuantumCyber Labs. All rights reserved.",
            font=fonts.MONO_SMALL_FONT,
            text_color=colors.TEXT_SECONDARY
        )
        self.copyright_lbl.pack(side="bottom", pady=20)
        
    def refresh_page(self):
        pass
