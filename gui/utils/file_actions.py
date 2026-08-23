"""
utils/file_actions.py
======================

Shared "open with OS default application" helpers.

Extracted from the ``open_report()`` method originally written in
``pages/dashboard.py`` so Results and History can reuse the exact same
cross-platform logic instead of re-implementing it a second and third
time (as flagged in NEXT_STEPS.md / SESSION_HANDOFF.md).

Nothing here touches the backend or scan_store — it only shells out to
the OS to open a path with whatever application is registered for it.
"""

from __future__ import annotations

import os
import subprocess
import sys
from tkinter import messagebox


def open_path(path: str, *, not_found_title: str = "File Not Found",
              error_title: str = "Unable to Open File") -> bool:
    """
    Open ``path`` (a file or a folder) with the OS default application.

    Shows a ``messagebox`` error dialog and returns False if the path is
    missing/empty or the OS call fails; returns True on success.
    """
    if not path or not os.path.exists(path):
        messagebox.showerror(
            not_found_title,
            "This file or folder could not be found on disk.\n"
            "It may have been moved or deleted."
        )
        return False
    try:
        if sys.platform == "win32":
            os.startfile(path)  # noqa: E501 - Windows only
        elif sys.platform == "darwin":
            subprocess.Popen(["open", path])
        else:
            subprocess.Popen(["xdg-open", path])
        return True
    except Exception as exc:
        messagebox.showerror(error_title, f"Could not open:\n\n{exc}")
        return False


def open_report(report_path: str) -> bool:
    """Open a generated report file with the OS default viewer."""
    return open_path(
        report_path,
        not_found_title="Report Not Found",
        error_title="Unable to Open Report",
    )


def open_output_folder(report_path: str) -> bool:
    """Open the folder containing a generated report with the OS file browser."""
    if not report_path:
        messagebox.showerror(
            "Output Folder Not Found",
            "No report has been generated for this scan yet."
        )
        return False
    folder = os.path.dirname(report_path)
    return open_path(
        folder,
        not_found_title="Output Folder Not Found",
        error_title="Unable to Open Output Folder",
    )
