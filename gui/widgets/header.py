import customtkinter as ctk
from datetime import datetime
from styles import colors, fonts

class Header(ctk.CTkFrame):
    """
    Header bar containing title, clock, notification badge, and system status indicator.
    """
    def __init__(self, master, title="Dashboard", **kwargs):
        super().__init__(
            master=master,
            fg_color=colors.BG,
            height=60,
            corner_radius=0,
            **kwargs
        )
        self.grid_propagate(False)
        
        # Left side: Current section title
        self.title_label = ctk.CTkLabel(
            self,
            text=title,
            font=fonts.SUBTITLE_FONT,
            text_color=colors.TEXT_PRIMARY
        )
        self.title_label.pack(side="left", padx=20, fill="y")
        
        # Right side container
        self.right_container = ctk.CTkFrame(self, fg_color="transparent")
        self.right_container.pack(side="right", padx=20, fill="y")
        
        # System Online Indicator
        self.status_badge = ctk.CTkLabel(
            self.right_container,
            text="🟢 SECURE ENGINE",
            font=fonts.SMALL_BOLD_FONT,
            text_color=colors.SUCCESS,
            fg_color=("#D1E7DD", "#1b3b22"),
            padx=10,
            pady=4,
            corner_radius=4
        )
        self.status_badge.pack(side="left", padx=10, pady=12)
        
        # Date & Time Clock
        self.clock_label = ctk.CTkLabel(
            self.right_container,
            text="",
            font=fonts.MONO_FONT,
            text_color=colors.TEXT_SECONDARY
        )
        self.clock_label.pack(side="left", padx=10, pady=12)
        
        # Notification Button
        self.noti_btn = ctk.CTkLabel(
            self.right_container,
            text="🔔",
            font=(fonts.FONT_FAMILY, 16),
            text_color=colors.TEXT_SECONDARY,
            cursor="hand2"
        )
        self.noti_btn.pack(side="left", padx=10, pady=12)
        self.noti_btn.bind("<Button-1>", self.show_mock_notifications)
        self.noti_btn.bind("<Enter>", lambda e: self.noti_btn.configure(text_color=colors.PRIMARY))
        self.noti_btn.bind("<Leave>", lambda e: self.noti_btn.configure(text_color=colors.TEXT_SECONDARY))
        
        # Initial Clock Update
        self.update_clock()
        
    def set_title(self, title):
        self.title_label.configure(text=title)
        
    def update_clock(self):
        current_time = datetime.now().strftime("%Y-%m-%d  %H:%M:%S")
        self.clock_label.configure(text=current_time)
        self.after(1000, self.update_clock)
        
    def show_mock_notifications(self, event=None):
        """
        Displays a standard info dialog for mock notifications.
        """
        from tkinter import messagebox
        messagebox.showinfo(
            "Security Center", 
            "Notifications Logs:\n\n"
            "- [INFO] Database signatures loaded successfully.\n"
            "- [ALERT] Suspicious whitespace patterns detected in text.md.\n"
            "- [INFO] All stego classifiers initialized in ready mode."
        )
class StatusBar(ctk.CTkFrame):
    """
    Bottom Status bar displaying licensing and system environment status.
    """
    def __init__(self, master, **kwargs):
        super().__init__(
            master=master,
            fg_color=colors.SIDEBAR,
            height=25,
            corner_radius=0,
            **kwargs
        )
        self.grid_propagate(False)
        
        # Left status text
        self.status_text = ctk.CTkLabel(
            self,
            text="Status: Ready | Engine Idle | No threat detected",
            font=fonts.SMALL_FONT,
            text_color=colors.TEXT_SECONDARY
        )
        self.status_text.pack(side="left", padx=15)
        
        # Right credits text
        self.credits_text = ctk.CTkLabel(
            self,
            text="Powered by StegDetect AI Client Console v1.0.0",
            font=fonts.SMALL_FONT,
            text_color=colors.TEXT_SECONDARY
        )
        self.credits_text.pack(side="right", padx=15)
        
    def set_status(self, text, variant="info"):
        if variant == "info":
            color = colors.TEXT_SECONDARY
        elif variant == "success":
            color = colors.SUCCESS
        elif variant == "warning":
            color = colors.WARNING
        elif variant == "danger":
            color = colors.DANGER
        else:
            color = colors.PRIMARY
        self.status_text.configure(text=f"Status: {text}", text_color=color)
