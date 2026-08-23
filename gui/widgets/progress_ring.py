import tkinter as tk
import customtkinter as ctk
from styles import colors, fonts
from styles.theme import resolve_color

class ProgressRing(ctk.CTkFrame):
    """
    Custom circular progress indicator widget built on Tkinter Canvas.
    Supports dynamic light/dark theme resolving on draw/refresh.
    """
    def __init__(self, master, size=150, thickness=12, color=colors.PRIMARY, bg_circle_color=("#E1E4E8", "#1E293B"), **kwargs):
        super().__init__(master=master, fg_color="transparent", **kwargs)
        self.size = size
        self.thickness = thickness
        self.color = color
        self.bg_circle_color = bg_circle_color
        self.value = 0.0  # Float 0.0 to 100.0
        
        # Resolve active background color for the raw Tkinter canvas
        canvas_bg = resolve_color(master.cget("fg_color")) if hasattr(master, "cget") else resolve_color(colors.BG)
        
        # Create Tkinter canvas
        self.canvas = tk.Canvas(
            self,
            width=size,
            height=size,
            bg=canvas_bg,
            highlightthickness=0
        )
        self.canvas.pack()
        
        # Center coordinate definitions
        self.center = size / 2
        self.radius = (size - thickness) / 2
        self.coords = (
            self.center - self.radius,
            self.center - self.radius,
            self.center + self.radius,
            self.center + self.radius
        )
        
        # Draw background track circle
        self.track = self.canvas.create_oval(
            self.coords,
            outline=resolve_color(self.bg_circle_color),
            width=self.thickness
        )
        
        # Draw progress arc (empty by default, starts at top: 90 deg)
        self.progress_arc = self.canvas.create_arc(
            self.coords,
            start=90,
            extent=0,
            outline=resolve_color(self.color),
            width=self.thickness,
            style="arc"
        )
        
        # Center text labels
        self.percent_text = self.canvas.create_text(
            self.center,
            self.center - 8,
            text="0%",
            fill=resolve_color(colors.TEXT_PRIMARY),
            font=(fonts.FONT_FAMILY, 24, "bold")
        )
        
        self.status_text = self.canvas.create_text(
            self.center,
            self.center + 18,
            text="PENDING",
            fill=resolve_color(colors.TEXT_SECONDARY),
            font=(fonts.FONT_FAMILY, 9, "bold")
        )

    def refresh_theme(self):
        """
        Re-queries and applies active theme colors to raw canvas objects.
        """
        canvas_bg = resolve_color(self.master.cget("fg_color")) if hasattr(self.master, "cget") else resolve_color(colors.BG)
        self.canvas.configure(bg=canvas_bg)
        
        self.canvas.itemconfig(self.track, outline=resolve_color(self.bg_circle_color))
        self.canvas.itemconfig(self.progress_arc, outline=resolve_color(self.color))
        self.canvas.itemconfig(self.percent_text, fill=resolve_color(colors.TEXT_PRIMARY))
        self.canvas.itemconfig(self.status_text, fill=resolve_color(colors.TEXT_SECONDARY))

    def set_value(self, value, status="ANALYZING"):
        """
        Updates progress bar value (0 to 100) and displays inside the circle.
        """
        self.value = min(max(float(value), 0.0), 100.0)
        
        # Update progress arc extent
        extent = -(self.value / 100.0) * 360.0
        self.canvas.itemconfig(self.progress_arc, extent=extent)
        
        # Update text labels
        self.canvas.itemconfig(self.percent_text, text=f"{int(self.value)}%")
        self.canvas.itemconfig(self.status_text, text=status.upper())
        
        # Update styling
        self.refresh_theme()
        self.update_idletasks()
        
    def set_color(self, new_color):
        self.color = new_color
        self.canvas.itemconfig(self.progress_arc, outline=resolve_color(self.color))
