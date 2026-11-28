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

    Parameters
    ----------
    master : parent widget
    chart_type : str
        Type of chart: "bar", "donut", "radar", "entropy_hist"
    data : dict, optional
        Real data for the chart. Charts show an empty state when data is absent.
        Expected structure per chart_type:
        - bar: {"days": [...], "scans": [...]}
        - donut: {"safe": int, "suspicious": int, "threat": int}
        - radar: {"categories": [...], "values": [...]}
        - entropy_hist: {"clean": [...], "stego": [...]}
    """
    def __init__(self, master, chart_type="bar", data=None, **kwargs):
        super().__init__(
            master=master,
            fg_color=colors.CARD,
            border_color=colors.CARD_BORDER,
            border_width=1,
            corner_radius=8,
            **kwargs
        )
        self.chart_type = chart_type
        self.data = data or {}
        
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
            if self.data and "days" in self.data and "scans" in self.data:
                days = self.data["days"]
                scans = self.data["scans"]
                if days and scans and len(days) == len(scans):
                    bars = ax.bar(days, scans, color=primary_color, width=0.5, edgecolor=primary_color, alpha=0.9)
                    ax.set_ylabel("Total Files", color=text_sec, fontsize=8)

                    for bar in bars:
                        yval = bar.get_height()
                        ax.text(bar.get_x() + bar.get_width()/2.0, yval + 0.5, str(yval),
                                ha='center', va='bottom', color=text_primary, fontsize=7)
                else:
                    ax.text(0.5, 0.5, "No scan history available",
                            ha='center', va='center', transform=ax.transAxes,
                            color=text_sec, fontsize=10)
            else:
                ax.text(0.5, 0.5, "No scan history available",
                        ha='center', va='center', transform=ax.transAxes,
                        color=text_sec, fontsize=10)
                
        elif self.chart_type == "donut":
            self.chart_title.configure(text="THREAT LEVEL DISTRIBUTION")
            labels = ['Safe', 'Suspicious', 'Threat']
            if self.data and all(k in self.data for k in ["safe", "suspicious", "threat"]):
                sizes = [self.data["safe"], self.data["suspicious"], self.data["threat"]]
                if sum(sizes) > 0:
                    colors_donut = [success_color, warning_color, danger_color]
                    _, _, autotexts = ax.pie(
                        sizes,
                        labels=labels,
                        autopct='%1.0f%%',
                        startangle=90,
                        colors=colors_donut,
                        wedgeprops=dict(width=0.4, edgecolor=card_bg, linewidth=2),
                        textprops=dict(color=text_sec, size=8)
                    )

                    for autotext in autotexts:
                        autotext.set_color('white')
                        autotext.set_fontsize(7)
                        autotext.set_weight('bold')
                else:
                    ax.text(0.5, 0.5, "No scan results available",
                            ha='center', va='center', transform=ax.transAxes,
                            color=text_sec, fontsize=10)
            else:
                ax.text(0.5, 0.5, "No scan results available",
                        ha='center', va='center', transform=ax.transAxes,
                        color=text_sec, fontsize=10)
                
        elif self.chart_type == "radar":
            self.chart_title.configure(text="DETECTION SIGNATURE CONFIDENCE")
            if self.data and "categories" in self.data and "values" in self.data:
                categories = self.data["categories"]
                values = self.data["values"]
                if categories and values and len(categories) == len(values):
                    ax.plot(categories, values, color=primary_color, marker='o', linewidth=2)
                    ax.fill_between(range(len(values)), values, color=primary_color, alpha=0.2)
                    ax.set_xticks(range(len(categories)), categories)
                    ax.set_ylim(0, 100)
                    ax.set_ylabel("Confidence %", color=text_sec, fontsize=8)
                else:
                    ax.text(0.5, 0.5, "No detector data available",
                            ha='center', va='center', transform=ax.transAxes,
                            color=text_sec, fontsize=10)
            else:
                ax.text(0.5, 0.5, "No detector data available",
                        ha='center', va='center', transform=ax.transAxes,
                        color=text_sec, fontsize=10)
            
        elif self.chart_type == "entropy_hist":
            self.chart_title.configure(text="SHANNON ENTROPY PROFILE")
            if self.data and "clean" in self.data and "stego" in self.data:
                clean_entropies = self.data["clean"]
                stego_entropies = self.data["stego"]

                if clean_entropies or stego_entropies:
                    if clean_entropies:
                        ax.hist(clean_entropies, bins=15, alpha=0.6, label="Clean Files", color=success_color)
                    if stego_entropies:
                        ax.hist(stego_entropies, bins=10, alpha=0.8, label="Suspicious/Threat Files", color=danger_color)

                    ax.legend(facecolor=card_bg, edgecolor=card_border, labelcolor=text_primary, loc='upper left', fontsize=7)
                    ax.set_xlabel("Entropy Value (Bits/Byte)", color=text_sec, fontsize=8)
                    ax.set_ylabel("Frequency", color=text_sec, fontsize=8)
                else:
                    ax.text(0.5, 0.5, "No entropy data available",
                            ha='center', va='center', transform=ax.transAxes,
                            color=text_sec, fontsize=10)
                    ax.set_xlabel("Entropy Value (Bits/Byte)", color=text_sec, fontsize=8)
                    ax.set_ylabel("Frequency", color=text_sec, fontsize=8)
            else:
                ax.text(0.5, 0.5, "No entropy data available",
                        ha='center', va='center', transform=ax.transAxes,
                        color=text_sec, fontsize=10)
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
