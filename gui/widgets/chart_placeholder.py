import customtkinter as ctk
import matplotlib
matplotlib.use("TkAgg")
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure
from styles import colors
from styles.theme import resolve_color

class ChartPlaceholder(ctk.CTkFrame):
    """
    Frame that embeds custom styled Matplotlib charts.
    Adapts instantly to Light/Dark mode changes on redraw.
    """
    def __init__(self, master, chart_type="bar", **kwargs):
        super().__init__(
            master=master,
            fg_color=colors.CARD,
            border_color=colors.CARD_BORDER,
            border_width=1,
            corner_radius=8,
            **kwargs
        )
        self.chart_type = chart_type
        
        # Heading / Title of Chart
        self.chart_title = ctk.CTkLabel(
            self,
            text="",
            font=("Segoe UI", 12, "bold"),
            text_color=colors.TEXT_SECONDARY
        )
        self.chart_title.pack(anchor="w", padx=15, pady=(10, 0))
        
        # Setup container for figure canvas
        self.canvas_container = ctk.CTkFrame(self, fg_color="transparent")
        self.canvas_container.pack(fill="both", expand=True, padx=10, pady=(5, 10))
        
        # Generate the chart
        self.draw_chart()

    def draw_chart(self):
        # Resolve active theme color hex strings
        card_bg = resolve_color(colors.CARD)
        card_border = resolve_color(colors.CARD_BORDER)
        text_primary = resolve_color(colors.TEXT_PRIMARY)
        text_sec = resolve_color(colors.TEXT_SECONDARY)
        primary_color = resolve_color(colors.PRIMARY)
        success_color = resolve_color(colors.SUCCESS)
        warning_color = resolve_color(colors.WARNING)
        danger_color = resolve_color(colors.DANGER)

        # Create Matplotlib figure
        fig = Figure(figsize=(4, 2.5), dpi=100)
        fig.patch.set_facecolor(card_bg)
        
        ax = fig.add_subplot(111)
        ax.set_facecolor(card_bg)
        
        # Style spines
        for spine in ax.spines.values():
            spine.set_color(card_border)
            
        ax.tick_params(colors=text_sec, labelsize=8)
        ax.grid(True, color=card_border, linestyle='--', linewidth=0.5)
        
        if self.chart_type == "bar":
            self.chart_title.configure(text="SCAN HISTORY (PAST 7 DAYS)")
            days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
            scans = [12, 18, 15, 24, 20, 8, 14]
            
            bars = ax.bar(days, scans, color=primary_color, width=0.5, edgecolor=primary_color, alpha=0.9)
            ax.set_ylabel("Total Files", color=text_sec, fontsize=8)
            
            # Value tags on top of bars
            for bar in bars:
                yval = bar.get_height()
                ax.text(bar.get_x() + bar.get_width()/2.0, yval + 0.5, str(yval), 
                        ha='center', va='bottom', color=text_primary, fontsize=7)
                
        elif self.chart_type == "donut":
            self.chart_title.configure(text="THREAT LEVEL DISTRIBUTION")
            labels = ['Safe', 'Suspicious', 'Threat']
            sizes = [60, 25, 15]
            colors_donut = [success_color, warning_color, danger_color]
            
            # Donut chart
            wedges, texts, autotexts = ax.pie(
                sizes, 
                labels=labels, 
                autopct='%1.0f%%',
                startangle=90, 
                colors=colors_donut,
                wedgeprops=dict(width=0.4, edgecolor=card_bg, linewidth=2),
                textprops=dict(color=text_sec, size=8)
            )
            
            # Color adjustments for text inside wedges
            for autotext in autotexts:
                autotext.set_color('white')
                autotext.set_fontsize(7)
                autotext.set_weight('bold')
                
        elif self.chart_type == "radar":
            self.chart_title.configure(text="DETECTION SIGNATURE CONFIDENCE")
            categories = ["Metadata", "Entropy", "LSB", "Noise", "AI CNN"]
            values = [45, 92, 88, 70, 94]
            
            ax.plot(categories, values, color=primary_color, marker='o', linewidth=2)
            ax.fill_between(categories, values, color=primary_color, alpha=0.2)
            ax.set_ylim(0, 100)
            ax.set_ylabel("Confidence %", color=text_sec, fontsize=8)
            
        elif self.chart_type == "entropy_hist":
            self.chart_title.configure(text="SHANNON ENTROPY PROFILE")
            import numpy as np
            np.random.seed(42)
            data_clean = np.random.normal(4.5, 0.6, 200)
            data_stego = np.random.normal(7.8, 0.2, 100)
            
            ax.hist(data_clean, bins=15, alpha=0.6, label="Expected (Clean)", color=success_color)
            ax.hist(data_stego, bins=10, alpha=0.8, label="Analyzed Payload", color=danger_color)
            
            ax.legend(facecolor=card_bg, edgecolor=card_border, labelcolor=text_primary, loc='upper left', fontsize=7)
            ax.set_xlabel("Entropy Value (Bits/Byte)", color=text_sec, fontsize=8)
            ax.set_ylabel("Frequency", color=text_sec, fontsize=8)
            
        fig.tight_layout()
        
        # Embed matplotlib figure in tkinter
        self.canvas = FigureCanvasTkAgg(fig, master=self.canvas_container)
        self.canvas.draw()
        self.canvas.get_tk_widget().pack(fill="both", expand=True)

    def refresh(self):
        """
        Clears and redraws chart to reflect backend updates or theme changes.
        """
        for child in self.canvas_container.winfo_children():
            child.destroy()
        self.draw_chart()
