"""Utilities for turning detector results into reports and saving them to disk."""

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional, Union

from config import REPORT_FOLDER
from steganography.metrics import evaluate_steganography
from steganography.validation import IMAGE_PAYLOAD_HEADER_SIZE_BYTES

_LAST_REPORT: Optional[Dict[str, Any]] = None


def generate_report(
    result: Optional[Dict[str, Any]],
    *,
    cover_image_path: Optional[Union[str, Path]] = None,
    stego_image_path: Optional[Union[str, Path]] = None,
    secret_image_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Generate a report, optionally evaluating a supplied cover/stego/image-payload trio.

    Image metrics are included only when all three image paths are supplied.
    Existing callers that provide only detector results retain the original
    report shape.
    """
    supplied_metric_paths = (
        cover_image_path,
        stego_image_path,
        secret_image_path,
    )
    if any(path is not None for path in supplied_metric_paths) and not all(
        path is not None for path in supplied_metric_paths
    ):
        raise ValueError(
            "Cover, stego, and secret image paths must all be provided to "
            "include steganography metrics."
        )

    payload = result if isinstance(result, dict) else {}

    analysis_result = payload.get("analysis_result")
    if not isinstance(analysis_result, dict):
        analysis_result = {}

    ml_prediction = payload.get("ml_prediction")
    if not isinstance(ml_prediction, dict):
        ml_prediction = {}

    stego_detected = bool(analysis_result.get("steganography_detected", False))
    prediction_label = ml_prediction.get("label")
    if isinstance(prediction_label, str):
        prediction_label = prediction_label.strip()
    else:
        prediction_label = ""

    if stego_detected or prediction_label == "Stego":
        overall_verdict = "Possible Steganography"
    else:
        overall_verdict = "Clean"

    message = analysis_result.get("message")
    if not isinstance(message, str) or not message.strip():
        message = payload.get("message")
        if not isinstance(message, str) or not message.strip():
            message = "Analysis completed." if payload.get("success", False) else "Analysis failed."

    report: Dict[str, Any] = {
        "timestamp": datetime.now().isoformat(),
        "success": bool(payload.get("success", False)),
        "file_type": payload.get("file_type") or "unknown",
        "detector_used": payload.get("detector_used") or "unknown",
        "analysis_result": analysis_result,
        "ml_prediction": ml_prediction,
        "overall_verdict": overall_verdict,
        "message": message,
    }
    if (
        cover_image_path is not None
        and stego_image_path is not None
        and secret_image_path is not None
    ):
        metrics = evaluate_steganography(
            cover_image_path,
            stego_image_path,
            secret_image_path,
        )
        capacity_bits = int(metrics["capacity_bits"])
        maximum_payload_bytes = max(
            0,
            (capacity_bits - IMAGE_PAYLOAD_HEADER_SIZE_BYTES * 8) // 8,
        )
        report["steganography_metrics"] = {
            "mse": metrics["mse"],
            "psnr": metrics["psnr"],
            "ssim": metrics["ssim"],
            "payload_size": metrics["payload_bytes"],
            "payload_size_unit": "bytes",
            "maximum_capacity": maximum_payload_bytes,
            "maximum_capacity_unit": "bytes",
            "capacity_utilization": metrics["capacity_percentage"],
            "capacity_utilization_unit": "percent",
        }

    global _LAST_REPORT
    _LAST_REPORT = report
    return report


def save_json_report(
    report: Optional[Dict[str, Any]] = None,
    output_path: Optional[Union[str, Path]] = None,
) -> Path:
    """Persist the latest report to disk as a JSON file."""
    payload = report if report is not None else _LAST_REPORT
    if payload is None:
        payload = {
            "timestamp": datetime.now().isoformat(),
            "success": False,
            "message": "No report available.",
            "file_type": "unknown",
            "detector_used": "unknown",
            "analysis_result": {},
            "ml_prediction": {},
            "overall_verdict": "Clean",
        }

    destination = Path(output_path) if output_path is not None else REPORT_FOLDER / "report.json"
    destination.parent.mkdir(parents=True, exist_ok=True)

    with destination.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
        handle.write("\n")

    return destination
