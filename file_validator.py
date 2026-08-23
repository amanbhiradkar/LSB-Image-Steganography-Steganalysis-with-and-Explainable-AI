import os
from pathlib import Path

from config import (
    AUDIO_EXTENSIONS,
    DOCUMENT_EXTENSIONS,
    IMAGE_EXTENSIONS,
    MAX_UPLOAD_SIZE,
    TEXT_EXTENSIONS,
    VIDEO_EXTENSIONS,
)
from exceptions import (
    EmptyFileError,
    FileMissingError,
    FileTooLargeError,
    UnsupportedExtensionError,
)


def _get_file_details(file_path):
    """Return the file name and size for either a path or an uploaded file object."""
    if hasattr(file_path, "filename") and hasattr(file_path, "stream"):
        filename = getattr(file_path, "filename", None)
        if not filename:
            raise FileMissingError("Uploaded file is missing a filename")

        stream = getattr(file_path, "stream", None)
        if stream is None:
            raise FileMissingError("Uploaded file stream is not available")

        try:
            current_position = stream.tell()
        except (AttributeError, OSError):
            current_position = None

        try:
            stream.seek(0, os.SEEK_END)
            size = stream.tell()
            if current_position is None:
                stream.seek(0)
            else:
                stream.seek(current_position)
        except (AttributeError, OSError):
            size = 0

        return filename, size

    path = Path(file_path)
    if not path.exists():
        raise FileMissingError(f"File does not exist: {path}")
    if not path.is_file():
        raise FileMissingError(f"Path is not a file: {path}")

    return str(path), path.stat().st_size


def validate_file_exists(file_path):
    """Validate that the provided path points to an existing file."""
    _get_file_details(file_path)
    return True


def validate_not_empty(file_path):
    """Validate that the file exists and contains data."""
    _, size = _get_file_details(file_path)
    if size == 0:
        raise EmptyFileError("File is empty")
    return True


def validate_extension(file_path):
    """Validate that the file extension is supported by the application."""
    filename, _ = _get_file_details(file_path)

    allowed_extensions = {
        *{ext.lower() for ext in IMAGE_EXTENSIONS},
        *{ext.lower() for ext in AUDIO_EXTENSIONS},
        *{ext.lower() for ext in VIDEO_EXTENSIONS},
        *{ext.lower() for ext in DOCUMENT_EXTENSIONS},
        *{ext.lower() for ext in TEXT_EXTENSIONS},
    }

    extension = Path(filename).suffix.lower().lstrip(".")
    if not extension:
        raise UnsupportedExtensionError("File has no extension")
    if extension not in allowed_extensions:
        raise UnsupportedExtensionError(
            f"Unsupported file extension '.{extension}'. Allowed extensions are: {', '.join(sorted(allowed_extensions))}"
        )
    return True


def validate_size(file_path):
    """Validate that the file size does not exceed the configured maximum."""
    _, size = _get_file_details(file_path)
    if size > MAX_UPLOAD_SIZE:
        raise FileTooLargeError(
            f"File size {size} bytes exceeds the maximum allowed size of {MAX_UPLOAD_SIZE} bytes"
        )
    return True


def validate_all(file_path):
    """Run all file validation checks and return True when all pass."""
    validate_file_exists(file_path)
    validate_not_empty(file_path)
    validate_extension(file_path)
    validate_size(file_path)
    return True
