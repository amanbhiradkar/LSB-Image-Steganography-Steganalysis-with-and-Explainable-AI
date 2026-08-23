"""Build a simple machine-learning dataset from clean and stego sample folders."""

import csv
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

import pandas as pd

from processing.detection_service import analyze_file
from feature_extraction.feature_extractor import extract_features


logger = logging.getLogger(__name__)


SUPPORTED_EXTENSIONS = {
    ".txt",
    ".csv",
    ".json",
    ".xml",
    ".md",
    ".log",
    ".ini",
    ".jpg",
    ".jpeg",
    ".png",
    ".bmp",
    ".gif",
    ".tif",
    ".tiff",
    ".wav",
    ".mp3",
    ".flac",
    ".ogg",
    ".mp4",
    ".avi",
    ".mov",
    ".mkv",
    ".pdf",
    ".docx",
    ".xlsx",
    ".pptx",
}


# Maps file extensions to a coarse-grained file_type category. Any extension in
# SUPPORTED_EXTENSIONS that is not listed here falls back to "unknown" rather
# than raising, so newly added extensions never break dataset building.
_FILE_TYPE_BY_EXTENSION: Dict[str, str] = {
    ".txt": "text",
    ".csv": "text",
    ".json": "text",
    ".xml": "text",
    ".md": "text",
    ".log": "text",
    ".ini": "text",
    ".jpg": "image",
    ".jpeg": "image",
    ".png": "image",
    ".bmp": "image",
    ".gif": "image",
    ".tif": "image",
    ".tiff": "image",
    ".wav": "audio",
    ".mp3": "audio",
    ".flac": "audio",
    ".ogg": "audio",
    ".mp4": "video",
    ".avi": "video",
    ".mov": "video",
    ".mkv": "video",
    ".pdf": "pdf",
    ".docx": "docx",
    ".xlsx": "xlsx",
    ".pptx": "pptx",
}


def _classify_file_type(file_path: Union[str, Path]) -> str:
    """Classify a file into a coarse category (image, pdf, docx, xlsx, pptx, audio, video, text)."""
    extension = Path(file_path).suffix.lower()
    return _FILE_TYPE_BY_EXTENSION.get(extension, "unknown")


def _iter_supported_files(folder_path: Union[str, Path]) -> List[Path]:
    """Recursively return all supported files inside a folder."""
    folder = Path(folder_path)

    if not folder.exists() or not folder.is_dir():
        return []

    return sorted(
        path
        for path in folder.rglob("*")
        if path.is_file() and path.suffix.lower() in SUPPORTED_EXTENSIONS
    )


def _extract_analysis_payload(result: Any) -> Dict[str, Any]:
    """Extract the flat detector analysis dictionary from an analyze_file() result.

    Detector functions return a dict shaped like {"confidence": ...,
    "analysis": {...flat numeric fields...}, ...}. detection_service.analyze_file
    wraps that one level deeper: {"analysis_result": {"confidence": ...,
    "analysis": {...}}, ...}. In both shapes, "confidence" is a SIBLING of the
    nested "analysis" dict, not a member of it -- but it's part of the ML
    feature schema, so it's merged in here rather than being silently dropped.

    Returning the outer wrapper dict (instead of resolving down to the
    innermost "analysis" dict) was the previous bug: it caused only
    "confidence" to be picked up by extract_features (since it sits at the
    top level of that wrapper) while every other feature -- nested one level
    deeper -- was invisible and defaulted to 0.
    """
    if not isinstance(result, dict):
        return {}

    # Case 1: already the flat shape, e.g. {"confidence": ..., "analysis": {...}}
    if isinstance(result.get("analysis"), dict):
        merged = dict(result["analysis"])
        if "confidence" not in merged and "confidence" in result:
            merged["confidence"] = result["confidence"]
        return merged

    # Case 2: the wrapped shape produced by detection_service.analyze_file():
    # {"analysis_result": {"confidence": ..., "analysis": {...}}, ...}
    analysis_result = result.get("analysis_result")
    if isinstance(analysis_result, dict):
        if isinstance(analysis_result.get("analysis"), dict):
            merged = dict(analysis_result["analysis"])
            if "confidence" not in merged and "confidence" in analysis_result:
                merged["confidence"] = analysis_result["confidence"]
            return merged
        # Fallback for detector variants that don't nest under "analysis"
        # and return their flat fields directly inside "analysis_result".
        return analysis_result

    return {}


# =============================================================================
# MODIFICATION 1: extracted the per-file body of _prepare_rows's loop into
# this new helper, _build_feature_row. Its behavior is byte-for-byte
# identical to what used to run inline inside _prepare_rows -- same
# analyze_file() call, same _extract_analysis_payload() call, same
# extract_features() call, same row dict shape, same exceptions handled.
# This is the "helper function that processes a single file" the new
# labels.csv path needs to reuse, so that path runs through the exact same
# detector + feature-extraction pipeline instead of a second implementation.
# =============================================================================
def _build_feature_row(file_path: Path, label: int) -> Optional[Dict[str, Any]]:
    """Run the existing detection + feature extraction pipeline for one file.

    Returns a dataset row dict (features + file_type + label), or None if
    the file could not be analyzed/featurized (mirrors the try/except that
    used to live directly inside _prepare_rows's loop).
    """
    try:
        result = analyze_file(str(file_path))
        analysis = _extract_analysis_payload(result)

        feature_data = extract_features({"analysis": analysis})
        features = feature_data.get("features", [])
        feature_names = feature_data.get("feature_names", [])

        if not feature_names:
            raise ValueError("No numeric features extracted")
        if len(features) != len(feature_names):
            raise ValueError("Feature count does not match feature names count")

        row = {name: features[index] for index, name in enumerate(feature_names)}
        row["file_type"] = _classify_file_type(file_path)
        row["label"] = label
        return row
    except Exception as exc:
        logger.warning("Skipping file %s due to error: %s", file_path, exc)
        return None


def _prepare_rows(files: List[Path], label: int) -> Tuple[List[Dict[str, Any]], int, int]:
    """Analyze files, extract features, and prepare dataset rows.

    Different file types may be handled by different detectors, and different
    detectors are not guaranteed to return the same set of features. Each row
    therefore only contains the features its own detector produced, plus a
    `file_type` and `label` column. Feature alignment (union of all feature
    names, missing values filled with 0) happens later when the final
    dataframe is assembled, so no assumption is made here about a shared
    feature schema across file types.

    MODIFICATION: the body of this loop is unchanged in behavior; it now
    simply calls the extracted _build_feature_row helper instead of
    inlining the same logic, so build_dataset()'s existing image/cover-stego
    path keeps working exactly as before.
    """
    rows: List[Dict[str, Any]] = []
    successful = 0
    failed = 0

    for file_path in files:
        row = _build_feature_row(file_path, label)
        if row is None:
            failed += 1
            continue
        rows.append(row)
        successful += 1

    return rows, successful, failed


def build_dataset(clean_folder: Union[str, Path], stego_folder: Union[str, Path], output_csv: Union[str, Path]) -> Dict[str, Any]:
    """Build an ML dataset from clean and stego sample folders.

    Clean files are assigned label 0 and stego files are assigned label 1.
    Supports mixed file types (image, pdf, docx, xlsx, pptx, audio, video,
    text) whose detectors may each return a different set of features.
    Extracted numeric features are aligned over the union of all feature
    names encountered (missing values filled with 0) and written to a CSV
    file alongside a `file_type` column and the `label` column.

    UNCHANGED: signature, arguments, and all logic are exactly as before.
    """
    output_path = Path(output_csv)

    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise RuntimeError(f"Failed to create output directory {output_path.parent}: {exc}") from exc

    clean_files = _iter_supported_files(clean_folder)
    stego_files = _iter_supported_files(stego_folder)

    clean_rows, clean_successful, clean_failed = _prepare_rows(clean_files, label=0)
    stego_rows, stego_successful, stego_failed = _prepare_rows(stego_files, label=1)

    all_rows = clean_rows + stego_rows

    if all_rows:
        frame = pd.DataFrame(all_rows)

        reserved_columns = {"file_type", "label"}
        feature_columns = sorted(column for column in frame.columns if column not in reserved_columns)
        if feature_columns:
            frame[feature_columns] = frame[feature_columns].fillna(0)

        ordered_columns = feature_columns + ["file_type", "label"]
        frame = frame.reindex(columns=ordered_columns)
        frame["file_type"] = frame["file_type"].fillna("unknown")

        frame.to_csv(output_path, index=False)
        dataset_size = len(frame)
    else:
        pd.DataFrame(columns=["file_type", "label"]).to_csv(output_path, index=False)
        dataset_size = 0

    successful = clean_successful + stego_successful
    failed = clean_failed + stego_failed

    return {
        "status": "success" if successful > 0 else "failed",
        "total_files": len(clean_files) + len(stego_files),
        "clean_samples": clean_successful,
        "stego_samples": stego_successful,
        "successful": successful,
        "failed": failed,
        "dataset_size": dataset_size,
        "output_csv": str(output_path),
    }


# =============================================================================
# MODIFICATION 2: new functions supporting the labels.csv dataset layout
# (e.g. datasets/Docx/docx_stego_dataset/labels.csv + docx/*.docx).
# None of the functions above were changed to add this; everything below is
# additive. These reuse _build_feature_row (the same detector +
# feature-extraction pipeline used by the image cover/stego path) for every
# file, so there is exactly one code path that talks to analyze_file() and
# extract_features().
# =============================================================================

LABELS_FILENAME = "labels.csv"

# Column-name aliases accepted in labels.csv, so label files produced by
# different tools (filename vs file_name, label vs class) don't need to be
# renamed to be recognized.
_FILENAME_COLUMN_ALIASES = ("filename", "file_name", "file", "path")
_LABEL_COLUMN_ALIASES = ("label", "class", "target")


def has_labels_dataset(dataset_folder: Union[str, Path]) -> bool:
    """Return True if dataset_folder directly contains a labels.csv file.

    This is the detection check used to recognize the new layout
    (datasets/<Name>/labels.csv + a subfolder of raw files), for any file
    type (docx, pdf, audio, video, pptx, xlsx, ...) without needing to know
    the subfolder's name in advance.
    """
    folder = Path(dataset_folder)
    labels_path = folder / LABELS_FILENAME
    return labels_path.exists() and labels_path.is_file()


def _resolve_column(fieldnames: List[str], aliases: Tuple[str, ...]) -> Optional[str]:
    """Find which of `fieldnames` matches one of `aliases` (case-insensitive)."""
    lowered = {name.lower(): name for name in fieldnames}
    for alias in aliases:
        if alias in lowered:
            return lowered[alias]
    return None


def _read_labels_csv(labels_path: Path) -> List[Tuple[str, int]]:
    """Read a labels.csv file and return a list of (filename, label) pairs.

    Accepts common column-name variants (filename/file_name/file/path and
    label/class/target). Rows with a missing filename or a non-binary label
    are skipped with a warning instead of aborting the whole build, matching
    the existing "skip and log" style used elsewhere in this module.
    """
    pairs: List[Tuple[str, int]] = []

    with open(labels_path, "r", newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        fieldnames = reader.fieldnames or []

        filename_column = _resolve_column(fieldnames, _FILENAME_COLUMN_ALIASES)
        label_column = _resolve_column(fieldnames, _LABEL_COLUMN_ALIASES)

        if filename_column is None or label_column is None:
            raise ValueError(
                f"Labels file {labels_path} must contain a filename column "
                f"(one of {_FILENAME_COLUMN_ALIASES}) and a label column "
                f"(one of {_LABEL_COLUMN_ALIASES}); found columns: {fieldnames}"
            )

        for row in reader:
            filename = (row.get(filename_column) or "").strip()
            raw_label = (row.get(label_column) or "").strip()

            if not filename:
                logger.warning("Skipping labels.csv row with empty filename: %s", row)
                continue

            try:
                label = int(float(raw_label))
            except (TypeError, ValueError):
                logger.warning("Skipping labels.csv row with non-numeric label: %s", row)
                continue

            if label not in (0, 1):
                logger.warning("Skipping labels.csv row with out-of-range label %s: %s", label, row)
                continue

            pairs.append((filename, label))

    return pairs


def _resolve_labeled_file_path(dataset_folder: Path, filename: str) -> Optional[Path]:
    """Locate the actual file referenced by a labels.csv row.

    Tries `filename` as a path relative to dataset_folder first (covers
    rows like "docx/clean_0.docx"), then falls back to a recursive
    basename search under dataset_folder (covers rows that only give
    "clean_0.docx" while the file lives under docx/, pdf/, audio/, video/,
    pptx/, xlsx/, or any other subfolder name). Not hardcoding the
    subfolder name is what lets this same code handle every future file
    type without changes.
    """
    direct_candidate = dataset_folder / filename
    if direct_candidate.exists() and direct_candidate.is_file():
        return direct_candidate

    basename = Path(filename).name
    matches = [path for path in dataset_folder.rglob(basename) if path.is_file()]

    if not matches:
        return None
    if len(matches) > 1:
        logger.warning(
            "Multiple files named %s found under %s; using the first match: %s",
            basename, dataset_folder, matches[0],
        )
    return matches[0]


def _prepare_rows_from_labels(
    dataset_folder: Path, label_pairs: List[Tuple[str, int]]
) -> Tuple[List[Dict[str, Any]], int, int]:
    """Build dataset rows for a labels.csv-based dataset.

    For every (filename, label) pair: resolve the file path, then run it
    through _build_feature_row -- the exact same detector + feature
    extraction pipeline used by the cover/stego path in _prepare_rows.
    """
    rows: List[Dict[str, Any]] = []
    successful = 0
    failed = 0

    for filename, label in label_pairs:
        file_path = _resolve_labeled_file_path(dataset_folder, filename)
        if file_path is None:
            logger.warning("Skipping labels.csv row: file not found for %s under %s", filename, dataset_folder)
            failed += 1
            continue

        row = _build_feature_row(file_path, label)
        if row is None:
            failed += 1
            continue
        rows.append(row)
        successful += 1

    return rows, successful, failed


def build_dataset_from_labels(dataset_folder: Union[str, Path], output_csv: Union[str, Path]) -> Dict[str, Any]:
    """Build an ML dataset from a folder containing a labels.csv file.

    Expected layout:
        dataset_folder/
            labels.csv          # columns: filename, label (0=clean, 1=stego)
            <any_subfolder>/    # e.g. docx/, pdf/, audio/, video/, pptx/, xlsx/
                clean_0.docx
                stego_0.docx
                ...

    Every row is resolved to a file under dataset_folder, analyzed through
    the same pipeline as build_dataset(), and written to output_csv with
    the exact same CSV format/columns (union of feature columns, then
    file_type, then label) that build_dataset() already produces.

    This function does not touch build_dataset()'s arguments or logic; it
    is a new, separate entry point for the new layout.
    """
    dataset_path = Path(dataset_folder)
    output_path = Path(output_csv)

    if not dataset_path.exists() or not dataset_path.is_dir():
        raise FileNotFoundError(f"Dataset folder not found: {dataset_path}")

    labels_path = dataset_path / LABELS_FILENAME
    if not labels_path.exists() or not labels_path.is_file():
        raise FileNotFoundError(f"Labels file not found: {labels_path}")

    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise RuntimeError(f"Failed to create output directory {output_path.parent}: {exc}") from exc

    label_pairs = _read_labels_csv(labels_path)
    rows, successful, failed = _prepare_rows_from_labels(dataset_path, label_pairs)

    # Same CSV assembly as build_dataset(): union of feature columns, missing
    # values filled with 0, file_type/label kept as the last two columns.
    if rows:
        frame = pd.DataFrame(rows)

        reserved_columns = {"file_type", "label"}
        feature_columns = sorted(column for column in frame.columns if column not in reserved_columns)
        if feature_columns:
            frame[feature_columns] = frame[feature_columns].fillna(0)

        ordered_columns = feature_columns + ["file_type", "label"]
        frame = frame.reindex(columns=ordered_columns)
        frame["file_type"] = frame["file_type"].fillna("unknown")

        frame.to_csv(output_path, index=False)
        dataset_size = len(frame)
    else:
        pd.DataFrame(columns=["file_type", "label"]).to_csv(output_path, index=False)
        dataset_size = 0

    clean_samples = sum(1 for row in rows if row.get("label") == 0)
    stego_samples = sum(1 for row in rows if row.get("label") == 1)

    return {
        "status": "success" if successful > 0 else "failed",
        "total_files": len(label_pairs),
        "clean_samples": clean_samples,
        "stego_samples": stego_samples,
        "successful": successful,
        "failed": failed,
        "dataset_size": dataset_size,
        "output_csv": str(output_path),
    }