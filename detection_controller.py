from pathlib import Path

from processing.detection_service import analyze_file
from exceptions import (
    EmptyFileError,
    FileDeleteError,
    FileMissingError,
    FileSaveError,
    FileTooLargeError,
    UnsupportedExtensionError,
)
from file_utils import save_uploaded_file
from file_validator import validate_all
from logger import logger


def handle_upload(file, filename):
    """Coordinate the upload workflow for a single uploaded file."""
    try:
        logger.info("Starting upload workflow for %s", filename)

        validate_all(file)
        logger.info("File validation passed for %s", filename)

        saved_path = save_uploaded_file(file, filename)
        logger.info("File saved successfully to %s", saved_path)

        return {
            "success": True,
            "message": "File uploaded successfully.",
            "filename": filename,
            "saved_path": saved_path,
        }

    except FileMissingError as exc:
        logger.error("Upload failed: %s", exc)
        return {
            "success": False,
            "message": str(exc),
            "filename": filename,
            "saved_path": None,
        }
    except EmptyFileError as exc:
        logger.error("Upload failed: %s", exc)
        return {
            "success": False,
            "message": str(exc),
            "filename": filename,
            "saved_path": None,
        }
    except UnsupportedExtensionError as exc:
        logger.error("Upload failed: %s", exc)
        return {
            "success": False,
            "message": str(exc),
            "filename": filename,
            "saved_path": None,
        }
    except FileTooLargeError as exc:
        logger.error("Upload failed: %s", exc)
        return {
            "success": False,
            "message": str(exc),
            "filename": filename,
            "saved_path": None,
        }
    except FileSaveError as exc:
        logger.error("Upload failed: %s", exc)
        return {
            "success": False,
            "message": str(exc),
            "filename": filename,
            "saved_path": None,
        }
    except FileDeleteError as exc:
        logger.error("Upload failed: %s", exc)
        return {
            "success": False,
            "message": str(exc),
            "filename": filename,
            "saved_path": None,
        }
    except Exception as exc:
        logger.exception("Unexpected upload error: %s", exc)
        return {
            "success": False,
            "message": f"Unexpected error: {exc}",
            "filename": filename,
            "saved_path": None,
        }


def analyze_uploaded_file(file_path):
    """Validate a file path and delegate analysis to the detection service."""
    if file_path is None:
        return {
            "success": False,
            "message": "File path cannot be empty.",
            "data": None,
        }

    if isinstance(file_path, Path):
        raw_path = str(file_path).strip()
    else:
        raw_path = str(file_path).strip()

    if not raw_path:
        return {
            "success": False,
            "message": "File path cannot be empty.",
            "data": None,
        }

    path = Path(raw_path)
    if not path.exists():
        return {
            "success": False,
            "message": f"File does not exist: {path}",
            "data": None,
        }

    if not path.is_file():
        return {
            "success": False,
            "message": f"Path is not a file: {path}",
            "data": None,
        }

    try:
        analysis_result = analyze_file(str(path))
        return {
            "success": bool(analysis_result.get("success", False)),
            "message": "File analysis completed." if analysis_result.get("success", False) else "File analysis completed with errors.",
            "data": analysis_result,
        }
    except Exception as exc:
        logger.exception("Analysis failed for %s", path)
        return {
            "success": False,
            "message": f"Analysis failed: {exc}",
            "data": None,
        }
