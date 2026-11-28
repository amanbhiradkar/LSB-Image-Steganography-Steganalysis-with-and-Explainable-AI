"""Utilities for converting detector analysis dictionaries into numeric feature vectors.

This module defines a single, global, fixed-order feature schema that is shared
across every detector type used in the project (image, pdf, docx/office, xlsx,
pptx, audio, video, text, etc.). Regardless of which detector produced the
`detector_result`, `extract_features` always returns a feature vector of the
same length and with the same `feature_names`, using 0 for any feature that a
particular detector/file type does not produce. This is required so that a
single ML model (e.g. RandomForest) can be trained and run on a mixed dataset
without "feature length mismatch" errors.
"""

from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Global feature schema
# ---------------------------------------------------------------------------
# This list defines every numeric feature the project knows about, across all
# detector types, in a fixed order.
#
# IMPORTANT:
# - The order of this list must NEVER change once data has been collected with
#   it, since existing trained models and existing dataset CSVs depend on the
#   feature vector positions matching this exact order.
# - To add a new feature in the future, APPEND it to the end of this list.
#   Never insert, remove, reorder, or rename existing entries, or old models
#   and datasets will silently misalign.
# - Every detector's analysis dict is expected to only ever populate a subset
#   of these keys; any key present in a detector's analysis but not listed
#   here is intentionally ignored so the vector length stays fixed.
FEATURE_SCHEMA: List[str] = [
    # --- Generic / cross-detector signals -----------------------------------
    "confidence",
    "entropy",
    "file_size",
    "suspicious_score",
    "anomaly_score",

    # --- Text-level statistics (text, docx, pdf, pptx, etc.) ----------------
    "total_characters",
    "total_words",
    "paragraph_count",
    "average_words_per_paragraph",
    "average_words_per_page",
    "trailing_whitespace_count",
    "zero_width_character_count",
    "homoglyph_count",

    # --- Document structure (pdf, docx, pptx) --------------------------------
    "page_count",
    "annotations_count",
    "form_fields_count",
    "embedded_object_count",
    "ole_object_count",
    "embedded_file_count",
    "orphan_part_count",

    # --- Hidden / obfuscated text signals (docx, pdf, pptx) ------------------
    "hidden_text_runs",
    "tiny_font_runs",
    "white_text_runs",

    # --- Office metadata (docx, xlsx, pptx) ----------------------------------
    "custom_property_count",
    "base64_property_count",

    # --- Spreadsheet-specific (xlsx) -----------------------------------------
    "sheet_count",
    "cell_count",

    # --- Presentation-specific (pptx) ----------------------------------------
    "slide_count",
    "text_count",
    "image_count",

    # --- Image-specific (image detector) -------------------------------------
    "width",
    "height",
    "channels",
    "bit_depth",
    "dpi",

    # --- Audio-specific (audio detector) -------------------------------------
    "duration",
    "sample_rate",
    "audio_channels",
    "bit_rate",

    # --- Video-specific (video detector) --------------------------------------
    "frame_count",
    "fps",
    "video_width",
    "video_height",
]


def _to_numeric(value: Any) -> Optional[Any]:
    """Normalize a raw analysis value into a numeric feature value.

    Booleans are converted to 1/0. Ints and floats are returned as-is.
    Strings, lists, dictionaries, None, and any other non-numeric type are
    rejected (returns None) so they are excluded from the feature vector.

    Args:
        value: The raw value taken from a detector's analysis dictionary.

    Returns:
        A numeric value (int/float) if `value` is numeric or boolean,
        otherwise None.
    """
    # NOTE: bool is a subclass of int in Python, so it must be checked first
    # to convert True/False into 1/0 instead of falling through as an int.
    if isinstance(value, bool):
        return 1 if value else 0

    if isinstance(value, (int, float)):
        return value

    # Explicitly ignored types: str, list, dict, None, and anything else.
    return None


def extract_features(detector_result: Optional[Dict[str, Any]]) -> Dict[str, List[Any]]:
    """Extract a fixed-length numeric feature vector from detector analysis output.

    The function reads numeric values from detector_result["analysis"] and
    merges a top-level numeric "confidence" value when the nested analysis
    does not already provide one. It then builds a feature vector aligned to
    the global, fixed-order FEATURE_SCHEMA. For every
    feature name in the schema:
        - if the analysis dictionary contains that key with a numeric (or
          boolean) value, that value is used (booleans become 1/0);
        - otherwise, 0 is used as a safe default.

    Any key present in `analysis` that is not part of FEATURE_SCHEMA is
    ignored, and any non-numeric value (string, list, dict, None) is ignored.
    This guarantees that every call to `extract_features`, regardless of
    detector/file type (image, pdf, docx, xlsx, pptx, audio, video, text),
    returns a feature vector of identical length with identical
    `feature_names`, in the identical order -- which is required for training
    and running a single ML model (e.g. RandomForest) on a mixed dataset.

    Args:
        detector_result: A detector result dictionary containing an "analysis" key.

    Returns:
        A dictionary with:
        - "features": a list of numeric values, one per entry in FEATURE_SCHEMA,
          in schema order (0 where a feature was missing/non-numeric).
        - "feature_names": a list of feature names, always equal to
          FEATURE_SCHEMA (same order, same length as "features").

    Example:
        >>> result = extract_features({"analysis": {"width": 1920, "height": 1080, "name": "img"}})
        >>> result["feature_names"][:2]
        ['confidence', 'entropy']
        >>> len(result["features"]) == len(FEATURE_SCHEMA)
        True
    """
    # feature_names is always the full schema, regardless of input validity,
    # so downstream code can always rely on a consistent shape.
    feature_names: List[str] = list(FEATURE_SCHEMA)

    # Default to an all-zero vector; this is what gets returned for invalid
    # input, preserving the "always same length" guarantee even on bad data.
    features: List[Any] = [0] * len(FEATURE_SCHEMA)

    if not isinstance(detector_result, dict):
        return {"features": features, "feature_names": feature_names}

    analysis = detector_result.get("analysis")
    if not isinstance(analysis, dict):
        analysis = {}
    else:
        analysis = dict(analysis)
    if "confidence" not in analysis and "confidence" in detector_result:
        analysis["confidence"] = detector_result["confidence"]

    # Fill in real values where the detector's analysis provides them.
    for index, name in enumerate(FEATURE_SCHEMA):
        if name not in analysis:
            continue  # leave the default 0 in place

        numeric_value = _to_numeric(analysis[name])
        if numeric_value is not None:
            features[index] = numeric_value
        # If the value exists but is non-numeric (str/list/dict/None), the
        # default 0 already in place is kept, per requirement #4.

    return {
        "features": features,
        "feature_names": feature_names,
    }