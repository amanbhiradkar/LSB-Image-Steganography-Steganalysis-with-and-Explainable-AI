from pathlib import Path

# Base directory of the project.
BASE_DIR = Path(__file__).resolve().parent

# Directory where uploaded files are stored.
UPLOAD_FOLDER = BASE_DIR / "uploads"

# Directory where generated reports are stored.
REPORT_FOLDER = BASE_DIR / "reports"

# Maximum allowed size for uploaded files in bytes (100 MB).
MAX_UPLOAD_SIZE = 100 * 1024 * 1024

# Supported image file extensions.
IMAGE_EXTENSIONS = ("png", "jpg", "jpeg", "bmp", "tif", "tiff", "gif")

# Supported audio file extensions.
AUDIO_EXTENSIONS = ("wav", "mp3", "flac")

# Supported video file extensions.
VIDEO_EXTENSIONS = ("mp4", "avi", "mov", "mkv", "wmv")

# Supported document file extensions.
DOCUMENT_EXTENSIONS = ("pdf", "docx", "xlsx", "pptx")

# Supported text file extensions.
TEXT_EXTENSIONS = ("txt", "csv", "json", "xml", "md", "log", "ini")
