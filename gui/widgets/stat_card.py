import customtkinter as ctk
from styles import colors, fonts

class StatCard(ctk.CTkFrame):
    """
    Dashboard card displaying key metrics with visual trends and icons.
    """
    def __init__(self, master, title, value, trend="", trend_direction="up", icon="📊", **kwargs):
        super().__init__(
            master=master,
            fg_color=colors.CARD,
            border_color=colors.CARD_BORDER,
            border_width=1,
            corner_radius=8,
            **kwargs
        )
        
        # Grid layout for elements spacing
        self.grid_columnconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=0)
        
        # Text container (Left side)
        self.text_container = ctk.CTkFrame(self, fg_color="transparent")
        self.text_container.grid(row=0, column=0, sticky="w", padx=15, pady=15)
        
        self.title_label = ctk.CTkLabel(
            self.text_container,
            text=title.upper(),
            font=fonts.SMALL_BOLD_FONT,
            text_color=colors.TEXT_SECONDARY
        )
        self.title_label.pack(anchor="w", pady=(0, 4))
        
        self.value_label = ctk.CTkLabel(
            self.text_container,
            text=str(value),
            font=fonts.STAT_VAL_FONT,
            text_color=colors.TEXT_PRIMARY
        )
        self.value_label.pack(anchor="w", pady=(0, 2))
        
        # Trend indicator
        if trend:
            trend_color = colors.SUCCESS if trend_direction == "up" else (colors.DANGER if trend_direction == "down" else colors.TEXT_SECONDARY)
            trend_icon = "↗" if trend_direction == "up" else ("↘" if trend_direction == "down" else "→")
            
            self.trend_label = ctk.CTkLabel(
                self.text_container,
                text=f"{trend_icon} {trend}",
                font=fonts.SMALL_BOLD_FONT,
                text_color=trend_color
            )
            self.trend_label.pack(anchor="w")
            
        # Icon representation (Right side)
        self.icon_label = ctk.CTkLabel(
            self,
            text=icon,
            font=(fonts.FONT_FAMILY, 32),
            text_color=colors.PRIMARY
        )
        self.icon_label.grid(row=0, column=1, padx=(0, 20), pady=15, sticky="e")
        
        # Binding hover triggers to simulate micro-animations
        self.bind("<Enter>", self.on_hover)
        self.bind("<Leave>", self.on_leave)
        
        # Propagate to sub-labels so the hover works when mouse is on text too
        for widget in [self.title_label, self.value_label, self.icon_label]:
            widget.bind("<Enter>", self.on_hover)
            widget.bind("<Leave>", self.on_leave)
        if hasattr(self, "trend_label"):
            self.trend_label.bind("<Enter>", self.on_hover)
            self.trend_label.bind("<Leave>", self.on_leave)

    def on_hover(self, event=None):
        self.configure(
            fg_color=("#EAEFF5", "#24303F"),
            border_color=colors.PRIMARY
        )
        
    def on_leave(self, event=None):
        self.configure(
            fg_color=colors.CARD,
            border_color=colors.CARD_BORDER
        )
        
    def set_value(self, new_val):
        self.value_label.configure(text=str(new_val))
