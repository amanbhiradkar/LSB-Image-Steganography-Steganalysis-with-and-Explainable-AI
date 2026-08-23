"""Build a simple machine-learning dataset from clean and stego sample folders."""

import logging
from pathlib import Path
from typing import Any, Dict, List, Tuple, Union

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


def _prepare_rows(files: List[Path], label: int) -> Tuple[List[Dict[str, Any]], int, int]:
    """Analyze files, extract features, and prepare dataset rows.

    Different file types may be handled by different detectors, and different
    detectors are not guaranteed to return the same set of features. Each row
    therefore only contains the features its own detector produced, plus a
    `file_type` and `label` column. Feature alignment (union of all feature
    names, missing values filled with 0) happens later when the final
    dataframe is assembled, so no assumption is made here about a shared
    feature schema across file types.
    """
    rows: List[Dict[str, Any]] = []
    successful = 0
    failed = 0

    for file_path in files:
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
            rows.append(row)
            successful += 1
        except Exception as exc:
            failed += 1
            logger.warning("Skipping file %s due to error: %s", file_path, exc)
            continue

    return rows, successful, failed


def build_dataset(clean_folder: Union[str, Path], stego_folder: Union[str, Path], output_csv: Union[str, Path]) -> Dict[str, Any]:
    """Build an ML dataset from clean and stego sample folders.

    Clean files are assigned label 0 and stego files are assigned label 1.
    Supports mixed file types (image, pdf, docx, xlsx, pptx, audio, video,
    text) whose detectors may each return a different set of features.
    Extracted numeric features are aligned over the union of all feature
    names encountered (missing values filled with 0) and written to a CSV
    file alongside a `file_type` column and the `label` column.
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