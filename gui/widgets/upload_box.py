import os
import customtkinter as ctk
from tkinter import filedialog
from styles import colors, fonts
from utils.constants import SUPPORTED_FORMATS

class UploadBox(ctk.CTkFrame):
    """
    Simulated Drag-and-Drop file selector panel.
    """
    def __init__(self, master, on_file_selected=None, **kwargs):
        super().__init__(
            master=master,
            fg_color=colors.CARD,
            border_color=colors.CARD_BORDER,
            border_width=2,
            corner_radius=10,
            **kwargs
        )
        self.on_file_selected = on_file_selected
        
        # Grid layout for elements spacing
        self.grid_rowconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=0)
        self.grid_rowconfigure(2, weight=0)
        self.grid_rowconfigure(3, weight=0)
        self.grid_rowconfigure(4, weight=1)
        self.grid_columnconfigure(0, weight=1)
        
        # Center container content
        self.icon_label = ctk.CTkLabel(
            self,
            text="📤",
            font=(fonts.FONT_FAMILY, 48),
            text_color=colors.PRIMARY
        )
        self.icon_label.grid(row=1, column=0, pady=(40, 10))
        
        self.main_text = ctk.CTkLabel(
            self,
            text="Select a file to scan for steganography",
            font=fonts.SUBTITLE_FONT,
            text_color=colors.TEXT_PRIMARY
        )
        self.main_text.grid(row=2, column=0, pady=5)
        
        # Formats list
        all_exts = []
        for cat, exts in SUPPORTED_FORMATS.items():
            all_exts.extend(exts[:3])  # grab a subset for preview
        formats_str = ", ".join(all_exts) + "..."
        
        self.sub_text = ctk.CTkLabel(
            self,
            text=f"Supports: Images, Audio, Video, Documents, and Text files\n({formats_str})",
            font=fonts.SMALL_FONT,
            text_color=colors.TEXT_SECONDARY,
            justify="center"
        )
        self.sub_text.grid(row=3, column=0, pady=(5, 20))
        
        # Browse Button
        self.browse_btn = ctk.CTkButton(
            self,
            text="Browse Files",
            font=fonts.BODY_BOLD_FONT,
            fg_color=colors.PRIMARY,
            hover_color=colors.PRIMARY_HOVER,
            corner_radius=6,
            height=38,
            width=150,
            command=self.browse_file
        )
        self.browse_btn.grid(row=4, column=0, pady=(0, 40), sticky="n")
        
        # Bind hover effects on the entire container
        self.bind("<Enter>", self.on_hover)
        self.bind("<Leave>", self.on_leave)
        
        # Bind double click on frame to browse file as well
        self.bind("<Button-1>", lambda e: self.browse_file())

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
        
    def browse_file(self):
        """
        Launches standard OS file selection dialog.
        """
        # Build filetypes filter
        filetypes = [("All Supported Files", "*.*")]
        
        file_path = filedialog.askopenfilename(
            title="Select File for StegDetect AI",
            filetypes=filetypes
        )
        
        if file_path and self.on_file_selected:
            self.on_file_selected(file_path)
