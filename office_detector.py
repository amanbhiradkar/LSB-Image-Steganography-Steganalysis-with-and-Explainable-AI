"""
office_detector.py
===================
 
Steganography detection for Microsoft Office Open XML documents
(.docx, .xlsx, .pptx).
 
This module keeps the original public API intact:
 
    load_office_file(file_path)
    extract_office_metadata(document)
    extract_text_statistics(document)
    extract_embedded_objects(document)
    analyze_office_file(file_path)
 
``analyze_office_file`` is the only function consumed by
``detection_service.py`` and it keeps its original signature and
top-level return structure:
 
    {
        "steganography_detected": bool,
        "confidence": float,
        "analysis": { ... },
        "message": str,
    }
 
All keys that existed in the original ``analysis`` dictionary are
still present with the same meaning. New numeric/text features used
for deeper steganography detection (hidden text, zero-width
characters, homoglyphs, tiny/white-on-white fonts, suspicious custom
properties, orphan ZIP parts, etc.) have been added alongside them so
that ``feature_extractor.py`` can consume a richer, consistent
feature set across all supported Office formats.
"""
 
from __future__ import annotations
 
import base64
import math
import re
import zipfile
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set
 
from docx import Document as DocxDocument
from openpyxl import load_workbook
from pptx import Presentation as PptxPresentation
 
 
SUPPORTED_OFFICE_EXTENSIONS = {".docx", ".xlsx", ".pptx"}
 
 
# ---------------------------------------------------------------------------
# Original public API (unchanged behaviour, kept for backward compatibility)
# ---------------------------------------------------------------------------
 
 
def load_office_file(file_path):
    """Load an Office document based on its file extension."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"File does not exist: {path}")
    if not path.is_file():
        raise ValueError(f"Path is not a file: {path}")
 
    suffix = path.suffix.lower()
    if suffix not in SUPPORTED_OFFICE_EXTENSIONS:
        raise ValueError(
            f"Unsupported Office format: {suffix}. Supported formats: {sorted(SUPPORTED_OFFICE_EXTENSIONS)}"
        )
 
    if suffix == ".docx":
        return {"type": "docx", "document": DocxDocument(str(path))}
    if suffix == ".xlsx":
        return {"type": "xlsx", "workbook": load_workbook(str(path), data_only=True)}
    if suffix == ".pptx":
        return {"type": "pptx", "presentation": PptxPresentation(str(path))}
 
    raise ValueError(f"Unsupported Office format: {suffix}")
 
 
def extract_office_metadata(document):
    """Extract metadata appropriate for the loaded Office document."""
    if document is None:
        raise ValueError("Office document is empty")
 
    office_type = document["type"]
    if office_type == "docx":
        core_properties = document["document"].core_properties
        return {
            "type": office_type,
            "title": core_properties.title,
            "author": core_properties.author,
            "subject": core_properties.subject,
            "created": str(core_properties.created) if core_properties.created else None,
            "modified": str(core_properties.modified) if core_properties.modified else None,
        }
 
    if office_type == "xlsx":
        workbook = document["workbook"]
        properties = workbook.properties
        return {
            "type": office_type,
            "title": getattr(properties, "title", None),
            "author": getattr(properties, "author", None),
            "created": str(getattr(properties, "created", None)) if getattr(properties, "created", None) else None,
            "modified": str(getattr(properties, "modified", None)) if getattr(properties, "modified", None) else None,
            "sheet_names": workbook.sheetnames,
        }
 
    if office_type == "pptx":
        presentation = document["presentation"]
        core_properties = presentation.core_properties
        return {
            "type": office_type,
            "title": core_properties.title,
            "author": core_properties.author,
            "subject": core_properties.subject,
            "created": str(core_properties.created) if core_properties.created else None,
            "modified": str(core_properties.modified) if core_properties.modified else None,
            "slide_count": len(presentation.slides),
        }
 
    raise ValueError(f"Unsupported Office format: {office_type}")
 
 
def extract_text_statistics(document):
    """Extract simple text statistics from the Office document."""
    if document is None:
        raise ValueError("Office document is empty")
 
    office_type = document["type"]
    if office_type == "docx":
        paragraphs = [paragraph.text for paragraph in document["document"].paragraphs]
        text = "\n".join(paragraphs)
    elif office_type == "xlsx":
        text_parts = []
        for sheet in document["workbook"].worksheets:
            for row in sheet.iter_rows(values_only=True):
                for cell in row:
                    if cell is None:
                        continue
                    if isinstance(cell, tuple):
                        text_parts.append(str(cell))
                    else:
                        text_parts.append(str(cell))
        text = "\n".join(text_parts)
    elif office_type == "pptx":
        text = "\n".join(shape.text for slide in document["presentation"].slides for shape in slide.shapes if hasattr(shape, "text") and shape.text)
    else:
        raise ValueError(f"Unsupported Office format: {office_type}")
 
    words = text.split()
    return {
        "total_characters": len(text),
        "total_words": len(words),
        "average_words_per_page": round(len(words) / max(1, 1), 2),
    }
 
 
def extract_embedded_objects(document):
    """Detect embedded objects such as images, OLE objects, or charts where supported."""
    if document is None:
        raise ValueError("Office document is empty")
 
    office_type = document["type"]
    if office_type == "docx":
        embedded_objects = []
        for part in document["document"].part.rels.values():
            if part.reltype.endswith("/oleObject") or part.reltype.endswith("/image"):
                embedded_objects.append(part.reltype)
        return {
            "type": office_type,
            "embedded_objects": embedded_objects,
            "embedded_object_count": len(embedded_objects),
        }
 
    if office_type == "xlsx":
        return {
            "type": office_type,
            "embedded_objects": [],
            "embedded_object_count": 0,
        }
 
    if office_type == "pptx":
        embedded_objects = []
        for slide in document["presentation"].slides:
            for shape in slide.shapes:
                if hasattr(shape, "image") or shape.shape_type == 13:
                    embedded_objects.append("Embedded object or image")
        return {
            "type": office_type,
            "embedded_objects": embedded_objects,
            "embedded_object_count": len(embedded_objects),
        }
 
    raise ValueError(f"Unsupported Office format: {office_type}")
 
 
# ---------------------------------------------------------------------------
# New internal helpers - text-level steganography indicators
# ---------------------------------------------------------------------------
 
ZERO_WIDTH_CHARACTERS = ("\u200b", "\u200c", "\u200d", "\ufeff")
 
# Cyrillic characters that are visually indistinguishable (or nearly so)
# from common Latin letters. Used to flag homoglyph-based hidden signalling
# inside otherwise-Latin words.
CYRILLIC_HOMOGLYPHS = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0456": "i",
    "\u0458": "j", "\u04cf": "l", "\u0410": "A", "\u0412": "B",
    "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H",
    "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0425": "X", "\u0405": "S", "\u0408": "J",
}
 
_WORD_PATTERN = re.compile(r"[A-Za-z\u0400-\u04FF]+", re.UNICODE)
 
_BASE64_PATTERN = re.compile(r"^(?:[A-Za-z0-9+/]{4})+(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$")
 
 
def _get_scan_text(document: Dict[str, Any]) -> str:
    """Return a flat text blob for the loaded document, used for
    character-level scanning (zero-width characters, homoglyphs).
 
    This intentionally duplicates the extraction logic in
    ``extract_text_statistics`` rather than reusing it, so that the
    original function's return structure never has to change.
    """
    office_type = document["type"]
    if office_type == "docx":
        return "\n".join(paragraph.text for paragraph in document["document"].paragraphs)
 
    if office_type == "xlsx":
        parts: List[str] = []
        for sheet in document["workbook"].worksheets:
            for row in sheet.iter_rows(values_only=True):
                for cell in row:
                    if cell is not None:
                        parts.append(str(cell))
        return "\n".join(parts)
 
    if office_type == "pptx":
        return "\n".join(
            shape.text
            for slide in document["presentation"].slides
            for shape in slide.shapes
            if hasattr(shape, "text") and shape.text
        )
 
    return ""
 
 
def _count_zero_width_characters(text: str) -> int:
    """Count occurrences of zero-width / BOM characters commonly used
    to smuggle hidden payloads inside visible text."""
    if not text:
        return 0
    return sum(text.count(char) for char in ZERO_WIDTH_CHARACTERS)
 
 
def _count_homoglyphs(text: str) -> int:
    """Count Cyrillic homoglyph characters embedded inside otherwise
    Latin-alphabet words (a classic text-based steganography /
    obfuscation technique)."""
    if not text:
        return 0
 
    count = 0
    for match in _WORD_PATTERN.finditer(text):
        word = match.group()
        has_latin = any(char.isascii() and char.isalpha() for char in word)
        homoglyphs_in_word = sum(1 for char in word if char in CYRILLIC_HOMOGLYPHS)
        if has_latin and homoglyphs_in_word:
            count += homoglyphs_in_word
    return count
 
 
# ---------------------------------------------------------------------------
# New internal helpers - DOCX run-level formatting indicators
# ---------------------------------------------------------------------------
 
 
def _iter_docx_paragraphs(docx_document) -> Iterable[Any]:
    """Yield every paragraph in the document body and inside table cells,
    since hidden runs are frequently stashed inside tables."""
    for paragraph in docx_document.paragraphs:
        yield paragraph
    for table in docx_document.tables:
        for row in table.rows:
            for cell in row.cells:
                for paragraph in cell.paragraphs:
                    yield paragraph
 
 
def _run_is_hidden(run) -> bool:
    try:
        return bool(run.font.hidden)
    except Exception:
        return False
 
 
def _run_has_tiny_font(run, threshold_pt: float = 2.0) -> bool:
    try:
        size = run.font.size
        if size is None:
            return False
        return float(size.pt) < threshold_pt
    except Exception:
        return False
 
 
def _run_is_white_on_white(run) -> bool:
    try:
        color = run.font.color
        if color is None or color.rgb is None:
            return False
        return str(color.rgb).upper() == "FFFFFF"
    except Exception:
        return False
 
 
def _analyze_docx_formatting(docx_document) -> Dict[str, int]:
    """Inspect run-level formatting across the whole document
    (body + tables) for hidden-text indicators, and compute
    paragraph-level statistics from the document body."""
    hidden_text_runs = 0
    tiny_font_runs = 0
    white_text_runs = 0
    trailing_whitespace_count = 0
 
    for paragraph in _iter_docx_paragraphs(docx_document):
        text = paragraph.text
        if text and text[-1] in (" ", "\t"):
            trailing_whitespace_count += 1
        for run in paragraph.runs:
            if _run_is_hidden(run):
                hidden_text_runs += 1
            if _run_has_tiny_font(run):
                tiny_font_runs += 1
            if _run_is_white_on_white(run):
                white_text_runs += 1
 
    body_paragraphs = docx_document.paragraphs
    paragraph_count = len(body_paragraphs)
    total_words = sum(len(paragraph.text.split()) for paragraph in body_paragraphs)
    average_words_per_paragraph = round(total_words / paragraph_count, 2) if paragraph_count else 0.0
 
    return {
        "hidden_text_runs": hidden_text_runs,
        "tiny_font_runs": tiny_font_runs,
        "white_text_runs": white_text_runs,
        "trailing_whitespace_count": trailing_whitespace_count,
        "paragraph_count": paragraph_count,
        "average_words_per_paragraph": average_words_per_paragraph,
    }
 
 
# ---------------------------------------------------------------------------
# New internal helpers - raw OOXML ZIP archive inspection
# (applies to .docx, .xlsx and .pptx, which are all OPC/ZIP containers)
# ---------------------------------------------------------------------------
 
 
def _shannon_entropy(value: str) -> float:
    """Compute the Shannon entropy (bits/char) of a string."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())
 
 
def _looks_base64(value: str) -> bool:
    """Heuristically determine whether a string looks like base64-encoded
    payload (as opposed to ordinary human-entered text)."""
    candidate = value.strip()
    if len(candidate) < 16 or len(candidate) % 4 != 0:
        return False
    if not _BASE64_PATTERN.match(candidate):
        return False
    try:
        base64.b64decode(candidate, validate=True)
        return True
    except Exception:
        return False
 
 
def _analyze_custom_properties(zip_file: zipfile.ZipFile) -> Dict[str, int]:
    """Inspect docProps/custom.xml for suspicious custom document
    properties: base64-looking values, high-entropy strings, and
    unusually long hidden values."""
    custom_property_count = 0
    base64_property_count = 0
    high_entropy_threshold = 4.0
    long_value_threshold = 100
 
    if "docProps/custom.xml" not in zip_file.namelist():
        return {"custom_property_count": 0, "base64_property_count": 0}
 
    try:
        root = ET.fromstring(zip_file.read("docProps/custom.xml"))
    except (ET.ParseError, KeyError, zipfile.BadZipFile):
        return {"custom_property_count": 0, "base64_property_count": 0}
 
    for element in root.iter():
        tag = element.tag.rsplit("}", 1)[-1]
        if tag != "property":
            continue
        custom_property_count += 1
 
        value_text = "".join(child.text or "" for child in element).strip()
        if not value_text:
            continue
 
        is_base64_like = _looks_base64(value_text)
        is_high_entropy_and_long = (
            len(value_text) >= long_value_threshold
            and _shannon_entropy(value_text) >= high_entropy_threshold
        )
        if is_base64_like or is_high_entropy_and_long:
            base64_property_count += 1
 
    return {
        "custom_property_count": custom_property_count,
        "base64_property_count": base64_property_count,
    }
 
 
def _normalize_zip_path(path_str: str) -> str:
    """Resolve '..' / '.' segments in a slash-separated ZIP-internal path."""
    parts: List[str] = []
    for part in path_str.split("/"):
        if part == "..":
            if parts:
                parts.pop()
        elif part in ("", "."):
            continue
        else:
            parts.append(part)
    return "/".join(parts)
 
 
def _collect_referenced_parts(zip_file: zipfile.ZipFile) -> Set[str]:
    """Collect every ZIP part that is referenced either by
    [Content_Types].xml (Override entries) or by any relationship
    (.rels) file in the package."""
    referenced: Set[str] = set()
    namelist = zip_file.namelist()
 
    if "[Content_Types].xml" in namelist:
        try:
            root = ET.fromstring(zip_file.read("[Content_Types].xml"))
            for element in root:
                tag = element.tag.rsplit("}", 1)[-1]
                if tag == "Override":
                    part_name = element.attrib.get("PartName", "").lstrip("/")
                    if part_name:
                        referenced.add(part_name)
        except (ET.ParseError, KeyError, zipfile.BadZipFile):
            pass
 
    rels_files = [name for name in namelist if name.endswith(".rels")]
    for rels_name in rels_files:
        try:
            root = ET.fromstring(zip_file.read(rels_name))
        except (ET.ParseError, KeyError, zipfile.BadZipFile):
            continue
 
        # A relationship file lives at <base>/_rels/<part>.rels and
        # its targets are resolved relative to <base>.
        rels_path = Path(rels_name)
        base_dir = rels_path.parent.parent
 
        for relationship in root:
            target = relationship.attrib.get("Target", "")
            mode = relationship.attrib.get("TargetMode", "Internal")
            if mode == "External" or not target:
                continue
            if target.startswith("/"):
                resolved = target.lstrip("/")
            else:
                combined = f"{base_dir}/{target}" if str(base_dir) not in ("", ".") else target
                resolved = _normalize_zip_path(combined)
            referenced.add(resolved)
 
    return referenced
 
 
def _count_orphan_parts(zip_file: zipfile.ZipFile) -> int:
    """Count ZIP parts that exist in the archive but are never
    referenced by [Content_Types].xml or any relationship file -
    a common place to hide a steganographic payload."""
    namelist = zip_file.namelist()
    referenced = _collect_referenced_parts(zip_file)
    ignored_names = {"[Content_Types].xml"}
 
    orphan_count = 0
    for name in namelist:
        if name.endswith("/"):
            continue  # directory entry
        if name in ignored_names:
            continue
        if name.endswith(".rels"):
            continue
        if name not in referenced:
            orphan_count += 1
 
    return orphan_count
 
 
def _count_media_and_embeddings(zip_file: zipfile.ZipFile) -> Dict[str, int]:
    """Count images, OLE objects and other embedded files by
    inspecting the well-known OOXML media/embeddings folders."""
    image_count = 0
    ole_object_count = 0
    embedded_file_count = 0
 
    for name in zip_file.namelist():
        lower = name.lower()
        if "/media/" in lower:
            image_count += 1
        elif "/embeddings/" in lower:
            if lower.endswith((".bin", ".ole")):
                ole_object_count += 1
            else:
                embedded_file_count += 1
 
    return {
        "image_count": image_count,
        "ole_object_count": ole_object_count,
        "embedded_file_count": embedded_file_count,
    }
 
 
def _analyze_ooxml_package(file_path: "Path") -> Dict[str, Any]:
    """Open the Office file as a raw ZIP/OOXML package and extract
    archive-level steganography indicators. Applies to .docx, .xlsx
    and .pptx alike, since all three are OPC ZIP containers."""
    try:
        with zipfile.ZipFile(file_path) as zip_file:
            custom_props = _analyze_custom_properties(zip_file)
            orphan_part_count = _count_orphan_parts(zip_file)
            media = _count_media_and_embeddings(zip_file)
    except (zipfile.BadZipFile, FileNotFoundError, OSError):
        custom_props = {"custom_property_count": 0, "base64_property_count": 0}
        orphan_part_count = 0
        media = {"image_count": 0, "ole_object_count": 0, "embedded_file_count": 0}
 
    return {
        **custom_props,
        "orphan_part_count": orphan_part_count,
        **media,
    }
 
 
# ---------------------------------------------------------------------------
# New internal helpers - format-specific numeric extras (xlsx / pptx)
# ---------------------------------------------------------------------------
 
 
def _analyze_xlsx_extras(workbook) -> Dict[str, int]:
    sheet_names = workbook.sheetnames
    cell_count = 0
    for sheet in workbook.worksheets:
        for row in sheet.iter_rows(values_only=True):
            for cell in row:
                if cell is not None:
                    cell_count += 1
    return {
        "sheet_count": len(sheet_names),
        "cell_count": cell_count,
    }
 
 
def _analyze_pptx_extras(presentation) -> Dict[str, int]:
    text_count = 0
    for slide in presentation.slides:
        for shape in slide.shapes:
            if hasattr(shape, "text") and shape.text:
                text_count += 1
    return {
        "text_count": text_count,
    }
 
 
# ---------------------------------------------------------------------------
# Suspicion scoring
# ---------------------------------------------------------------------------
 
_SCORE_WEIGHTS = {
    "hidden_text_runs": 20.0,
    "zero_width_character_count": 20.0,
    "white_text_runs": 15.0,
    "tiny_font_runs": 10.0,
    "base64_property_count": 20.0,
    "orphan_part_count": 25.0,
    "homoglyph_count": 10.0,
    "embedded_object_count": 5.0,
}
 
 
def _compute_confidence(analysis: Dict[str, Any]) -> float:
    """Compute a heuristic 0-100 confidence score from extracted
    features. Each indicator contributes its weight if present at
    all (count > 0); the total is clamped to 100."""
    score = 0.0
    for key, weight in _SCORE_WEIGHTS.items():
        if analysis.get(key, 0) and analysis.get(key, 0) > 0:
            score += weight
    return round(min(score, 100.0), 2)
 
 
def _build_message(detected: bool, analysis: Dict[str, Any]) -> str:
    if not detected:
        return "No obvious steganographic artifacts detected."
 
    indicators: List[str] = []
    if analysis.get("hidden_text_runs", 0) > 0:
        indicators.append("hidden text runs")
    if analysis.get("zero_width_character_count", 0) > 0:
        indicators.append("zero-width characters")
    if analysis.get("white_text_runs", 0) > 0:
        indicators.append("white-on-white text")
    if analysis.get("tiny_font_runs", 0) > 0:
        indicators.append("tiny font runs")
    if analysis.get("base64_property_count", 0) > 0:
        indicators.append("suspicious custom properties")
    if analysis.get("orphan_part_count", 0) > 0:
        indicators.append("orphan ZIP parts")
    if analysis.get("homoglyph_count", 0) > 0:
        indicators.append("homoglyph characters")
    if analysis.get("embedded_object_count", 0) > 0:
        indicators.append("embedded objects")
 
    if not indicators:
        return "Possible steganographic modification detected."
 
    return "Possible steganographic modification detected: " + ", ".join(indicators) + "."
 
 
def _empty_analysis() -> Dict[str, Any]:
    """Default/zeroed analysis dictionary, used both as the schema
    reference and as the fallback on failure."""
    return {
        "file_type": None,
        "title": None,
        "author": None,
        "subject": None,
        "creator": None,
        "created": None,
        "modified": None,
        "sheet_names": None,
        "slide_count": None,
        "total_characters": 0,
        "total_words": 0,
        "average_words_per_page": 0.0,
        "embedded_object_count": 0,
        "embedded_objects": [],
        "paragraph_count": 0,
        "average_words_per_paragraph": 0.0,
        "hidden_text_runs": 0,
        "zero_width_character_count": 0,
        "tiny_font_runs": 0,
        "white_text_runs": 0,
        "homoglyph_count": 0,
        "custom_property_count": 0,
        "base64_property_count": 0,
        "orphan_part_count": 0,
        "trailing_whitespace_count": 0,
        "image_count": 0,
        "ole_object_count": 0,
        "embedded_file_count": 0,
        "sheet_count": 0,
        "cell_count": 0,
        "text_count": 0,
    }
 
 
# ---------------------------------------------------------------------------
# Public API entry point
# ---------------------------------------------------------------------------
 
 
def analyze_office_file(file_path):
    """Analyze an Office file (.docx, .xlsx, .pptx) for steganographic
    artifacts and return a structured result.
 
    The return structure is stable and consumed by
    ``detection_service.py`` / ``feature_extractor.py``:
 
        {
            "steganography_detected": bool,
            "confidence": float,
            "analysis": { ... numeric/text features ... },
            "message": str,
        }
    """
    try:
        path = Path(file_path)
        office_document = load_office_file(path)
        office_type = office_document["type"]
 
        metadata = extract_office_metadata(office_document)
        text_statistics = extract_text_statistics(office_document)
        embedded_objects = extract_embedded_objects(office_document)
 
        scan_text = _get_scan_text(office_document)
        zero_width_character_count = _count_zero_width_characters(scan_text)
        homoglyph_count = _count_homoglyphs(scan_text)
 
        package_analysis = _analyze_ooxml_package(path)
 
        analysis = _empty_analysis()
        analysis.update(
            {
                "file_type": metadata["type"],
                "title": metadata.get("title"),
                "author": metadata.get("author"),
                "subject": metadata.get("subject"),
                "creator": metadata.get("author"),
                "created": metadata.get("created"),
                "modified": metadata.get("modified"),
                "sheet_names": metadata.get("sheet_names"),
                "slide_count": metadata.get("slide_count"),
                "total_characters": text_statistics["total_characters"],
                "total_words": text_statistics["total_words"],
                "average_words_per_page": text_statistics["average_words_per_page"],
                "embedded_object_count": embedded_objects["embedded_object_count"],
                "embedded_objects": embedded_objects["embedded_objects"],
                "zero_width_character_count": zero_width_character_count,
                "homoglyph_count": homoglyph_count,
                "custom_property_count": package_analysis["custom_property_count"],
                "base64_property_count": package_analysis["base64_property_count"],
                "orphan_part_count": package_analysis["orphan_part_count"],
                "image_count": package_analysis["image_count"],
                "ole_object_count": package_analysis["ole_object_count"],
                "embedded_file_count": package_analysis["embedded_file_count"],
            }
        )
 
        if office_type == "docx":
            docx_formatting = _analyze_docx_formatting(office_document["document"])
            analysis.update(docx_formatting)
        elif office_type == "xlsx":
            xlsx_extras = _analyze_xlsx_extras(office_document["workbook"])
            analysis.update(xlsx_extras)
        elif office_type == "pptx":
            pptx_extras = _analyze_pptx_extras(office_document["presentation"])
            analysis.update(pptx_extras)

        from pprint import pprint

        print("\n========== OFFICE FEATURES ==========")
        pprint(analysis)
        print("=====================================\n")    
 
        confidence = _compute_confidence(analysis)
        steganography_detected = confidence >= 50.0
        message = _build_message(steganography_detected, analysis)
 
        return {
            "steganography_detected": steganography_detected,
            "confidence": confidence,
            "analysis": analysis,
            "message": message,
        }
 
    except Exception as exc:
        return {
            "steganography_detected": False,
            "confidence": 0.0,
            "analysis": _empty_analysis(),
            "message": f"Office analysis failed: {exc}",
        }