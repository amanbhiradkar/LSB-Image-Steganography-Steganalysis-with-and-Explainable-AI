import shutil
from pathlib import Path
from uuid import uuid4

from config import UPLOAD_FOLDER
from exceptions import FileDeleteError, FileSaveError


def ensure_upload_directory():
    """Create the upload directory if it does not already exist."""
    UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)
    return UPLOAD_FOLDER


def generate_safe_filename(filename):
    """Generate a unique, safe filename while preventing path traversal."""
    if not filename:
        raise FileSaveError("Filename cannot be empty")

    path = Path(filename)
    original_name = path.name or "upload"

    # Remove directory components to prevent traversal and keep only the base name.
    safe_name = Path(original_name).name
    if not safe_name:
        raise FileSaveError("Filename is invalid")

    stem = Path(safe_name).stem
    suffix = Path(safe_name).suffix.lower()

    # Preserve the extension while making the name unique and safe.
    unique_name = f"{stem}-{uuid4().hex}{suffix}"
    return unique_name


def save_uploaded_file(file, filename):
    """Save an uploaded file to the configured upload directory."""
    if file is None:
        raise FileSaveError("No file object provided")

    ensure_upload_directory()
    safe_filename = generate_safe_filename(filename)
    destination = UPLOAD_FOLDER / safe_filename

    try:
        with destination.open("wb") as destination_file:
            shutil.copyfileobj(file.stream, destination_file)
    except Exception as exc:
        raise FileSaveError(f"Failed to save uploaded file: {exc}") from exc

    return str(destination)


def delete_uploaded_file(file_path):
    """Delete a previously saved uploaded file if it exists."""
    path = Path(file_path)

    # Prevent deleting files outside the upload directory.
    if not path.is_absolute():
        path = (UPLOAD_FOLDER / path).resolve()
    else:
        path = path.resolve()

    try:
        if not path.exists():
            raise FileDeleteError(f"File does not exist: {path}")
        if not path.is_file():
            raise FileDeleteError(f"Path is not a file: {path}")
        if path.parent != UPLOAD_FOLDER.resolve():
            raise FileDeleteError(f"Refusing to delete file outside upload directory: {path}")
        path.unlink()
    except Exception as exc:
        if isinstance(exc, FileDeleteError):
            raise
        raise FileDeleteError(f"Failed to delete uploaded file: {exc}") from exc

    return True
