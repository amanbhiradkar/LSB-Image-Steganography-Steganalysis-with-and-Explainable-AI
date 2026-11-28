import customtkinter as ctk
from styles import colors, fonts

class Sidebar(ctk.CTkFrame):
    """
    Left navigation sidebar for StegDetect AI application.
    """
    def __init__(self, master, current_page="Dashboard", on_navigate=None, **kwargs):
        super().__init__(
            master=master,
            fg_color=colors.SIDEBAR,
            width=220,
            corner_radius=0,
            **kwargs
        )
        self.on_navigate = on_navigate
        self.active_page = current_page
        self.buttons = {}
        
        # Ensure the width is fixed
        self.grid_propagate(False)
        
        # Logo Section
        self.logo_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.logo_frame.pack(pady=(25, 30), fill="x", padx=15)
        
        self.logo_icon = ctk.CTkLabel(
            self.logo_frame,
            text="👁️‍🗨️",
            font=(fonts.FONT_FAMILY, 28),
            text_color=colors.PRIMARY
        )
        self.logo_icon.pack(side="left", padx=(5, 5))
        
        self.logo_text = ctk.CTkLabel(
            self.logo_frame,
            text="StegDetect AI",
            font=(fonts.FONT_FAMILY, 18, "bold"),
            text_color=colors.TEXT_PRIMARY
        )
        self.logo_text.pack(side="left", padx=5)
        
        # Subtitle
        self.sub_label = ctk.CTkLabel(
            self,
            text="INTEL ENGINE v1.0",
            font=(fonts.FONT_FAMILY_MONO, 9, "bold"),
            text_color=colors.TEXT_SECONDARY
        )
        self.sub_label.pack(anchor="w", padx=25, pady=(0, 15))
        
        # Navigation Items
        self.nav_items = [
            ("Dashboard", "📊"),
            ("Upload File", "📤"),
            ("LSB Steganography", "🧩"),
            ("Experimental Evaluation", "🔬"),
            ("Comparative Analysis", "📊"),
            ("Security Evaluation", "🔒"),
            ("Results", "🔍"),
            ("Report History", "📜"),
            ("Settings", "⚙️"),
            ("About", "ℹ️")
        ]
        
        # Build Navigation Buttons
        self.nav_container = ctk.CTkFrame(self, fg_color="transparent")
        self.nav_container.pack(fill="both", expand=True, padx=10)
        
        for page_name, icon in self.nav_items:
            btn = self.create_nav_button(page_name, icon)
            btn.pack(fill="x", pady=4)
            self.buttons[page_name] = btn
            
        # Accent Line / Brand label at bottom
        self.bottom_label = ctk.CTkLabel(
            self,
            text="SECURE PLATFORM",
            font=(fonts.FONT_FAMILY, 10, "bold"),
            text_color=colors.SUCCESS
        )
        self.bottom_label.pack(side="bottom", pady=20)
        
        self.update_active_states()

    def create_nav_button(self, name, icon):
        """
        Creates a custom navigation button with indicator behavior.
        """
        btn = ctk.CTkButton(
            self.nav_container,
            text=f"  {icon}  {name}",
            anchor="w",
            font=fonts.BODY_BOLD_FONT,
            height=42,
            corner_radius=6,
            fg_color="transparent",
            hover_color=colors.CARD,
            text_color=colors.TEXT_SECONDARY,
            command=lambda n=name: self._navigate(n)
        )
        return btn

    def _navigate(self, page_name):
        self.active_page = page_name
        self.update_active_states()
        if self.on_navigate:
            self.on_navigate(page_name)
            
    def update_active_states(self):
        """
        Refreshes navigation buttons UI highlighting.
        """
        for page_name, btn in self.buttons.items():
            if page_name == self.active_page:
                btn.configure(
                    fg_color=colors.CARD,
                    text_color=colors.PRIMARY,
                    border_width=1,
                    border_color=colors.CARD_BORDER
                )
            else:
                btn.configure(
                    fg_color="transparent",
                    text_color=colors.TEXT_SECONDARY,
                    border_width=0
                )
                
    def set_active(self, page_name):
        self.active_page = page_name
        self.update_active_states()
