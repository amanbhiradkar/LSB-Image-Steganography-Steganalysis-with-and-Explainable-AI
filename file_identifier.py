from pathlib import Path


def identify_file_type(file_path):
    """
    Identify a file's type using its extension and file signature (magic bytes).
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"File does not exist: {path}")

    if not path.is_file():
        raise ValueError(f"Path is not a file: {path}")

    # -----------------------------
    # Check known text file extensions
    # -----------------------------
    text_extensions = {
        ".txt",
        ".md",
        ".csv",
        ".json",
        ".xml",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".log",
        ".rst",
        ".py",
        ".js",
        ".ts",
        ".java",
        ".c",
        ".cpp",
        ".h",
        ".hpp",
        ".php",
        ".rb",
        ".go",
        ".rs",
        ".swift",
        ".sql",
    }

    if path.suffix.lower() in text_extensions:
        return "text"

    # -----------------------------
    # Read file signature (magic bytes)
    # -----------------------------
    try:
        with path.open("rb") as file:
            header = file.read(16)
    except OSError as exc:
        raise ValueError(f"Unable to read file: {exc}") from exc

    # -----------------------------
    # Image formats
    # -----------------------------
    if header.startswith(b"\x89PNG"):
        return "image"

    if header.startswith(b"\xFF\xD8\xFF"):
        return "image"

    if header.startswith(b"GIF87a") or header.startswith(b"GIF89a"):
        return "image"

    if header.startswith(b"BM"):
        return "image"

    # -----------------------------
    # Audio formats
    # -----------------------------
    if header.startswith(b"RIFF"):
        return "audio"

    if header.startswith(b"ID3"):
        return "audio"

    if header.startswith(b"fLaC"):
        return "audio"

    if header.startswith(b"OggS"):
        return "audio"

    # -----------------------------
    # Video formats
    # -----------------------------
    if header.startswith(b"\x1A\x45\xDF\xA3"):
        return "video"  # MKV/WebM

    if len(header) >= 8 and header[4:8] == b"ftyp":
        return "video"  # MP4/MOV

    # -----------------------------
    # PDF
    # -----------------------------
    if header.startswith(b"%PDF"):
        return "pdf"

    # -----------------------------
    # Office documents
    # -----------------------------
    if header.startswith(b"PK"):
        return "office"  # DOCX/XLSX/PPTX

    if header.startswith(b"\xD0\xCF\x11\xE0"):
        return "office"  # Legacy Office formats

    raise ValueError(f"Unable to identify file type for: {path}")