from pathlib import Path

import chardet


SUPPORTED_TEXT_EXTENSIONS = {".txt", ".csv", ".json", ".xml", ".md", ".log", ".ini"}
ZERO_WIDTH_CHARACTERS = {
    "\u200b": "ZERO WIDTH SPACE",
    "\u200c": "ZERO WIDTH NON-JOINER",
    "\u200d": "ZERO WIDTH JOINER",
    "\ufeff": "ZERO WIDTH NO-BREAK SPACE",
    "\u2060": "WORD JOINER",
    "\u200e": "LEFT-TO-RIGHT MARK",
    "\u200f": "RIGHT-TO-LEFT MARK",
}


def _detect_text_encoding(file_path):
    """Detect the likely text encoding from file bytes with a UTF-8 fallback."""
    if not file_path:
        raise ValueError("File path cannot be empty")

    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"File does not exist: {path}")
    if not path.is_file():
        raise ValueError(f"Path is not a file: {path}")

    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise OSError(f"Unable to read file: {path}") from exc

    if not raw_bytes:
        return "utf-8"

    try:
        detected = chardet.detect(raw_bytes)
        encoding = detected.get("encoding") if isinstance(detected, dict) else None
        if isinstance(encoding, str) and encoding.strip():
            return encoding
    except Exception:
        # Fall back to UTF-8 if encoding detection fails for any reason.
        return "utf-8"

    return "utf-8"


def load_text(file_path):
    """Load text content from disk using the detected encoding and UTF-8 fallback."""
    if not file_path:
        raise ValueError("File path cannot be empty")

    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"File does not exist: {path}")
    if not path.is_file():
        raise ValueError(f"Path is not a file: {path}")

    suffix = path.suffix.lower()
    if suffix not in SUPPORTED_TEXT_EXTENSIONS:
        raise ValueError(
            f"Unsupported text format: {suffix}. Supported formats: {sorted(SUPPORTED_TEXT_EXTENSIONS)}"
        )

    encoding = _detect_text_encoding(path)
    try:
        with path.open("r", encoding=encoding) as handle:
            return handle.read()
    except (LookupError, UnicodeDecodeError, UnicodeError):
        # Gracefully fall back to UTF-8 with replacement characters if decoding fails.
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            return handle.read()


def extract_text_metadata(file_path):
    """Extract basic metadata from a text file."""
    if not file_path:
        raise ValueError("File path cannot be empty")

    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"File does not exist: {path}")
    if not path.is_file():
        raise ValueError(f"Path is not a file: {path}")

    text = load_text(path)
    encoding = _detect_text_encoding(path)
    return {
        "file_name": path.name,
        "file_size": int(path.stat().st_size),
        "encoding": encoding,
        "line_count": len(text.splitlines()) if text else 0,
    }


def text_statistics(text):
    """Compute basic text statistics for the supplied content."""
    if not isinstance(text, str):
        raise TypeError("Text must be a string")

    words = text.split()
    word_count = len(words)
    character_count = len(text)
    average_word_length = round(sum(len(word) for word in words) / word_count, 2) if word_count else 0.0

    return {
        "character_count": character_count,
        "word_count": word_count,
        "average_word_length": average_word_length,
    }


def whitespace_analysis(text):
    """Inspect whitespace usage and formatting irregularities in the text."""
    if not isinstance(text, str):
        raise TypeError("Text must be a string")

    lines = text.splitlines()
    blank_lines = sum(1 for line in lines if line.strip() == "")
    trailing_whitespace_count = sum(len(line) - len(line.rstrip(" \t")) for line in lines)

    return {
        "total_spaces": text.count(" "),
        "total_tabs": text.count("\t"),
        "blank_lines": blank_lines,
        "trailing_whitespace_count": trailing_whitespace_count,
    }


def unicode_analysis(text):
    """Inspect Unicode characteristics that may indicate hidden or unusual content."""
    if not isinstance(text, str):
        raise TypeError("Text must be a string")

    ascii_character_count = sum(1 for char in text if ord(char) <= 127)
    non_ascii_character_count = len(text) - ascii_character_count
    zero_width_character_count = sum(1 for char in text if char in ZERO_WIDTH_CHARACTERS)
    unusual_unicode_character_count = sum(
        1
        for char in text
        if ord(char) > 127 and not char.isalnum() and not char.isspace() and char not in ZERO_WIDTH_CHARACTERS
    )

    return {
        "ascii_character_count": ascii_character_count,
        "non_ascii_character_count": non_ascii_character_count,
        "zero_width_character_count": zero_width_character_count,
        "unusual_unicode_character_count": unusual_unicode_character_count,
    }


def analyze_text(file_path):
    """Run lightweight text analysis and return a structured steganography screening result."""
    try:
        if not file_path:
            raise ValueError("File path cannot be empty")

        text = load_text(file_path)
        metadata = extract_text_metadata(file_path)
        statistics = text_statistics(text)
        whitespace = whitespace_analysis(text)
        unicode_info = unicode_analysis(text)

        suspicious_score = 0.0
        if unicode_info["zero_width_character_count"] > 0:
            suspicious_score += 40.0
        if unicode_info["unusual_unicode_character_count"] > 0:
            suspicious_score += 20.0
        if whitespace["total_tabs"] > 0:
            suspicious_score += 10.0
        if whitespace["trailing_whitespace_count"] > 0:
            suspicious_score += 10.0
        if statistics["word_count"] == 0:
            suspicious_score += 5.0

        confidence = round(min(100.0, suspicious_score), 2)
        steganography_detected = confidence >= 50.0
        message = (
            "Possible steganographic modification detected."
            if steganography_detected
            else "No obvious steganographic artifacts detected."
        )

        return {
            "steganography_detected": steganography_detected,
            "confidence": confidence,
            "analysis": {
                "file_name": metadata["file_name"],
                "file_size": metadata["file_size"],
                "encoding": metadata["encoding"],
                "line_count": metadata["line_count"],
                "character_count": statistics["character_count"],
                "word_count": statistics["word_count"],
                "average_word_length": statistics["average_word_length"],
                "total_spaces": whitespace["total_spaces"],
                "total_tabs": whitespace["total_tabs"],
                "blank_lines": whitespace["blank_lines"],
                "trailing_whitespace_count": whitespace["trailing_whitespace_count"],
                "ascii_character_count": unicode_info["ascii_character_count"],
                "non_ascii_character_count": unicode_info["non_ascii_character_count"],
                "zero_width_character_count": unicode_info["zero_width_character_count"],
                "unusual_unicode_character_count": unicode_info["unusual_unicode_character_count"],
            },
            "message": message,
        }
    except Exception as exc:
        return {
            "steganography_detected": False,
            "confidence": 0.0,
            "analysis": {
                "file_name": None,
                "file_size": 0,
                "encoding": None,
                "line_count": 0,
                "character_count": 0,
                "word_count": 0,
                "average_word_length": 0.0,
                "total_spaces": 0,
                "total_tabs": 0,
                "blank_lines": 0,
                "trailing_whitespace_count": 0,
                "ascii_character_count": 0,
                "non_ascii_character_count": 0,
                "zero_width_character_count": 0,
                "unusual_unicode_character_count": 0,
            },
            "message": f"Text analysis failed: {exc}",
        }
