"""Main application entry point for the steganography detection tool."""

import json
import sys
from pathlib import Path
from typing import Any, Dict

from pprint import pprint

from processing.detection_service import analyze_file
import report_generator

GUI_ROOT = Path(__file__).resolve().parent / "gui"
if str(GUI_ROOT) not in sys.path:
    sys.path.insert(0, str(GUI_ROOT))

from app import StegDetectApp


def analyze(file_path: str):
    path = Path(file_path).expanduser()

    detection_result = analyze_file(str(path))
    print("STEP 1 OK")

    print(detection_result)

    report = report_generator.generate_report(detection_result)
    print("STEP 2 OK")

    return report


def main() -> None:
    """Launch the GUI application."""
    try:
        app = StegDetectApp()
        app.mainloop()
    except KeyboardInterrupt:
        print("\nOperation cancelled.")
    except Exception as exc:  # pragma: no cover - CLI safety net
        error_report = {"success": False, "message": str(exc)}
        print(json.dumps(error_report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
