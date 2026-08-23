from pathlib import Path

try:
    from pypdf import PdfReader
except ImportError:  # pragma: no cover - optional dependency
    PdfReader = None


def load_pdf(file_path):
    """Load a PDF file using pypdf and return a PdfReader instance."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"File does not exist: {path}")
    if not path.is_file():
        raise ValueError(f"Path is not a file: {path}")

    if path.suffix.lower() != ".pdf":
        raise ValueError(f"Unsupported file format: {path.suffix}")

    if PdfReader is None:
        raise ImportError("pypdf is required to read PDF files")

    try:
        return PdfReader(str(path))
    except Exception as exc:
        raise ValueError(f"Unable to read PDF file: {exc}") from exc


def extract_pdf_metadata(pdf_reader):
    """Extract basic metadata from a PDF document."""
    if pdf_reader is None:
        raise ValueError("PDF document is empty")

    metadata = pdf_reader.metadata or {}
    file_name = None
    stream = getattr(pdf_reader, "stream", None)
    if stream is not None and hasattr(stream, "name"):
        file_name = Path(stream.name).name

    return {
        "file_name": file_name,
        "page_count": len(pdf_reader.pages),
        "title": metadata.get("/Title"),
        "author": metadata.get("/Author"),
        "creator": metadata.get("/Creator"),
        "producer": metadata.get("/Producer"),
        "subject": metadata.get("/Subject"),
        "creation_date": metadata.get("/CreationDate"),
    }


def extract_text_statistics(pdf_reader):
    """Extract simple text statistics from the PDF pages."""
    if pdf_reader is None:
        raise ValueError("PDF document is empty")

    total_characters = 0
    total_words = 0
    page_word_counts = []

    for page in pdf_reader.pages:
        text = page.extract_text() or ""
        words = text.split()
        word_count = len(words)
        total_words += word_count
        page_word_counts.append(word_count)
        total_characters += len(text)

    average_words_per_page = round(total_words / len(page_word_counts), 2) if page_word_counts else 0.0

    return {
        "total_characters": total_characters,
        "total_words": total_words,
        "average_words_per_page": average_words_per_page,
    }


def extract_embedded_objects(pdf_reader):
    """Inspect a PDF for embedded objects, attachments, annotations, and forms."""
    if pdf_reader is None:
        raise ValueError("PDF document is empty")

    attachments = []
    embedded_files = []
    annotation_count = 0
    form_field_count = 0

    try:
        for page in pdf_reader.pages:
            page_object = page.get_object()
            annotations = page_object.get("/Annots", [])
            if annotations:
                annotation_count += len(annotations)
                for annotation in annotations:
                    annotation_object = annotation.get_object()
                    if "/FS" in annotation_object:
                        embedded_files.append(str(annotation_object.get("/FS")))
                    if "/Subtype" in annotation_object and annotation_object["/Subtype"] == "/FileAttachment":
                        attachments.append(str(annotation_object.get("/Contents", "")))

            if "/AcroForm" in page_object:
                form_fields = page_object.get("/AcroForm", [])
                if isinstance(form_fields, list):
                    form_field_count += len(form_fields)
                else:
                    form_field_count += 1
    except Exception:
        attachments = []
        embedded_files = []
        annotation_count = 0
        form_field_count = 0

    return {
        "attachments": attachments,
        "embedded_files": embedded_files,
        "annotations_count": annotation_count,
        "form_fields_count": form_field_count,
    }


def analyze_pdf(file_path):
    """Analyze a PDF file using lightweight heuristics and return a structured result."""
    try:
        pdf_reader = load_pdf(file_path)
        metadata = extract_pdf_metadata(pdf_reader)
        text_statistics = extract_text_statistics(pdf_reader)
        embedded_objects = extract_embedded_objects(pdf_reader)

        suspicious_score = 0.0
        if embedded_objects["embedded_files"]:
            suspicious_score += 25.0
        if embedded_objects["attachments"]:
            suspicious_score += 15.0
        if embedded_objects["annotations_count"] > 0:
            suspicious_score += 10.0
        if embedded_objects["form_fields_count"] > 0:
            suspicious_score += 10.0
        if text_statistics["total_words"] > 0 and text_statistics["average_words_per_page"] < 10:
            suspicious_score += 10.0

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
                "page_count": metadata["page_count"],
                "title": metadata["title"],
                "author": metadata["author"],
                "creator": metadata["creator"],
                "producer": metadata["producer"],
                "subject": metadata["subject"],
                "creation_date": metadata["creation_date"],
                "total_characters": text_statistics["total_characters"],
                "total_words": text_statistics["total_words"],
                "average_words_per_page": text_statistics["average_words_per_page"],
                "attachments": embedded_objects["attachments"],
                "embedded_files": embedded_objects["embedded_files"],
                "annotations_count": embedded_objects["annotations_count"],
                "form_fields_count": embedded_objects["form_fields_count"],
            },
            "message": message,
        }
    except Exception as exc:
        return {
            "steganography_detected": False,
            "confidence": 0.0,
            "analysis": {
                "file_name": None,
                "page_count": 0,
                "title": None,
                "author": None,
                "creator": None,
                "producer": None,
                "subject": None,
                "creation_date": None,
                "total_characters": 0,
                "total_words": 0,
                "average_words_per_page": 0.0,
                "attachments": [],
                "embedded_files": [],
                "annotations_count": 0,
                "form_fields_count": 0,
            },
            "message": f"PDF analysis failed: {exc}",
        }
