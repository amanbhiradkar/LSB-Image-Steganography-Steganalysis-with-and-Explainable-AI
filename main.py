"""Main application entry point for the steganography detection tool."""

import json
from pathlib import Path

from processing.detection_service import analyze_file
import report_generator
from gui.app import StegDetectApp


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
