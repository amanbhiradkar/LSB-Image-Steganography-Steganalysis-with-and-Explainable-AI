import customtkinter as ctk
from styles import colors, fonts

class CyberButton(ctk.CTkButton):
    """
    Custom styled button with cybersecurity theme.
    """
    def __init__(self, master, text, command=None, variant="primary", **kwargs):
        # Default colors based on variant
        if variant == "primary":
            fg = colors.PRIMARY
            hover = colors.PRIMARY_HOVER
            text_color = colors.TEXT_PRIMARY
        elif variant == "success":
            fg = colors.SUCCESS
            hover = colors.SUCCESS_HOVER
            text_color = "#FFFFFF"
        elif variant == "warning":
            fg = colors.WARNING
            hover = colors.WARNING_HOVER
            text_color = "#FFFFFF"
        elif variant == "danger":
            fg = colors.DANGER
            hover = colors.DANGER_HOVER
            text_color = "#FFFFFF"
        elif variant == "secondary":
            fg = ("#E1E4E8", "#2D3748")
            hover = ("#D1D5DA", "#4A5568")
            text_color = colors.TEXT_PRIMARY
        else: # outline
            fg = "transparent"
            hover = ("#F0F2F5", "#2D3748")
            text_color = colors.PRIMARY
            kwargs["border_width"] = kwargs.get("border_width", 1)
            kwargs["border_color"] = kwargs.get("border_color", colors.PRIMARY)

        super().__init__(
            master=master,
            text=text,
            command=command,
            fg_color=fg,
            hover_color=hover,
            text_color=text_color,
            font=fonts.SMALL_BOLD_FONT,
            corner_radius=kwargs.pop("corner_radius", 6),
            height=kwargs.pop("height", 35),
            **kwargs
        )
