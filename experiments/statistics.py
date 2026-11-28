"""Summary statistics calculation for experimental results."""

from typing import Dict, List, Optional
import numpy as np


def calculate_summary_statistics(results: List[Dict]) -> Dict:
    """Calculate aggregate statistics from experimental results.

    Args:
        results: List of experiment result dictionaries.

    Returns:
        Dictionary containing summary statistics.
    """
    if not results:
        return {
            "total_experiments": 0,
            "successful_extractions": 0,
            "extraction_success_rate": 0.0,
            "average_mse": 0.0,
            "average_psnr": 0.0,
            "average_ssim": 0.0,
            "average_payload_size": 0.0,
            "average_capacity_utilization": 0.0,
            "average_cover_detection_confidence": 0.0,
            "average_stego_detection_confidence": 0.0,
            "average_detection_confidence_difference": 0.0,
            "average_cover_lsb_entropy": 0.0,
            "average_stego_lsb_entropy": 0.0,
            "average_entropy_difference": 0.0,
            "average_histogram_anomaly_difference": 0.0,
        }

    # Extract values
    extraction_successes = [r["extraction_success"] for r in results]
    mse_values = [r["mse"] for r in results]
    psnr_values = [r["psnr"] for r in results if r["psnr"] != float("inf")]
    ssim_values = [r["ssim"] for r in results]
    payload_sizes = [r["payload_size"] for r in results]
    capacity_utilizations = [r["capacity_utilization"] for r in results]
    cover_confidences = [r["cover_detection_confidence"] for r in results]
    stego_confidences = [r["stego_detection_confidence"] for r in results]
    confidence_diffs = [r["detection_confidence_difference"] for r in results]
    cover_entropies = [r["cover_lsb_entropy"] for r in results]
    stego_entropies = [r["stego_lsb_entropy"] for r in results]
    entropy_diffs = [r["entropy_difference"] for r in results]
    anomaly_diffs = [r["anomaly_difference"] for r in results]

    # Calculate statistics
    total_experiments = len(results)
    successful_extractions = sum(extraction_successes)
    extraction_success_rate = (
        successful_extractions / total_experiments if total_experiments > 0 else 0.0
    )

    average_mse = np.mean(mse_values) if mse_values else 0.0
    average_psnr = np.mean(psnr_values) if psnr_values else 0.0
    average_ssim = np.mean(ssim_values) if ssim_values else 0.0
    average_payload_size = np.mean(payload_sizes) if payload_sizes else 0.0
    average_capacity_utilization = np.mean(capacity_utilizations) if capacity_utilizations else 0.0
    average_cover_detection_confidence = np.mean(cover_confidences) if cover_confidences else 0.0
    average_stego_detection_confidence = np.mean(stego_confidences) if stego_confidences else 0.0
    average_detection_confidence_difference = np.mean(confidence_diffs) if confidence_diffs else 0.0
    average_cover_lsb_entropy = np.mean(cover_entropies) if cover_entropies else 0.0
    average_stego_lsb_entropy = np.mean(stego_entropies) if stego_entropies else 0.0
    average_entropy_difference = np.mean(entropy_diffs) if entropy_diffs else 0.0
    average_histogram_anomaly_difference = np.mean(anomaly_diffs) if anomaly_diffs else 0.0

    return {
        "total_experiments": total_experiments,
        "successful_extractions": successful_extractions,
        "extraction_success_rate": extraction_success_rate,
        "average_mse": average_mse,
        "average_psnr": average_psnr,
        "average_ssim": average_ssim,
        "average_payload_size": average_payload_size,
        "average_capacity_utilization": average_capacity_utilization,
        "average_cover_detection_confidence": average_cover_detection_confidence,
        "average_stego_detection_confidence": average_stego_detection_confidence,
        "average_detection_confidence_difference": average_detection_confidence_difference,
        "average_cover_lsb_entropy": average_cover_lsb_entropy,
        "average_stego_lsb_entropy": average_stego_lsb_entropy,
        "average_entropy_difference": average_entropy_difference,
        "average_histogram_anomaly_difference": average_histogram_anomaly_difference,
    }
