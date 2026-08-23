import customtkinter as ctk
from . import colors

def setup_global_theme():
    # Set default appearance mode (Dark by default)
    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("blue")

def resolve_color(color_val):
    """
    Utility to resolve CustomTkinter color tuples to a single hex string 
    based on the current active appearance mode.
    """
    if isinstance(color_val, (tuple, list)):
        mode = ctk.get_appearance_mode().lower()
        if mode == "light" and len(color_val) > 0:
            return color_val[0]
        elif len(color_val) > 1:
            return color_val[1]
        elif len(color_val) > 0:
            return color_val[0]
    return color_val

class ThemeManager:
    """
    Manages custom themes and active styles.
    Can toggle between Dark and Light mode.
    """
    def __init__(self, mode="dark"):
        self.mode = mode
        
    def get_bg(self):
        return colors.BG
        
    def get_sidebar_bg(self):
        return colors.SIDEBAR
        
    def get_card_bg(self):
        return colors.CARD
        
    def get_card_border(self):
        return colors.CARD_BORDER
        
    def get_text(self):
        return colors.TEXT_PRIMARY
        
    def get_text_secondary(self):
        return colors.TEXT_SECONDARY
        
    def toggle_mode(self):
        if self.mode == "dark":
            self.mode = "light"
            ctk.set_appearance_mode("light")
        else:
            self.mode = "dark"
            ctk.set_appearance_mode("dark")
        return self.mode

# Shared theme manager instance
theme_manager = ThemeManager("dark")
