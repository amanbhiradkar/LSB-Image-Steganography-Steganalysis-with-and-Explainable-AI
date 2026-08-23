import sys
from pathlib import Path

GUI_ROOT = Path(__file__).resolve().parent
if str(GUI_ROOT) not in sys.path:
    sys.path.insert(0, str(GUI_ROOT))

from app import StegDetectApp


if __name__ == "__main__":
    app = StegDetectApp()
    app.mainloop()
