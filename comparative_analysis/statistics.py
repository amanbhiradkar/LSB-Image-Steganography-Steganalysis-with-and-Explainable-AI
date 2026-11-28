"""Summary statistics calculation for comparative analysis."""

from typing import Dict, List
import numpy as np


def calculate_method_statistics(results: List[Dict], method: str) -> Dict:
    """Calculate statistics for a specific method.

    Args:
        results: List of comparison result dictionaries.
        method: Method name ('proposed_lsb' or 'baseline_lsb').

    Returns:
        Dictionary containing method-specific statistics.
    """
    method_results = [r for r in results if r["method"] == method]

    if not method_results:
        return {
            "method": method,
            "total_experiments": 0,
            "successful_extractions": 0,
            "extraction_success_rate": 0.0,
            "average_mse": 0.0,
            "average_psnr": 0.0,
            "average_ssim": 0.0,
            "average_payload_size": 0.0,
            "average_capacity": 0.0,
            "average_capacity_utilization": 0.0,
            "average_detection_confidence": 0.0,
            "average_lsb_entropy": 0.0,
            "average_histogram_anomaly": 0.0,
        }

    extraction_successes = [r["extraction_success"] for r in method_results]
    mse_values = [r["mse"] for r in method_results]
    psnr_values = [r["psnr"] for r in method_results if r["psnr"] != float("inf")]
    ssim_values = [r["ssim"] for r in method_results]
    payload_sizes = [r["payload_size"] for r in method_results]
    capacities = [r["capacity"] for r in method_results]
    capacity_utilizations = [r["capacity_utilization"] for r in method_results]
    confidences = [r["detection_confidence"] for r in method_results]
    entropies = [r["lsb_entropy"] for r in method_results]
    anomalies = [r["histogram_anomaly"] for r in method_results]

    total_experiments = len(method_results)
    successful_extractions = sum(extraction_successes)
    extraction_success_rate = (
        successful_extractions / total_experiments if total_experiments > 0 else 0.0
    )

    return {
        "method": method,
        "total_experiments": total_experiments,
        "successful_extractions": successful_extractions,
        "extraction_success_rate": extraction_success_rate,
        "average_mse": np.mean(mse_values) if mse_values else 0.0,
        "average_psnr": np.mean(psnr_values) if psnr_values else 0.0,
        "average_ssim": np.mean(ssim_values) if ssim_values else 0.0,
        "average_payload_size": np.mean(payload_sizes) if payload_sizes else 0.0,
        "average_capacity": np.mean(capacities) if capacities else 0.0,
        "average_capacity_utilization": np.mean(capacity_utilizations) if capacity_utilizations else 0.0,
        "average_detection_confidence": np.mean(confidences) if confidences else 0.0,
        "average_lsb_entropy": np.mean(entropies) if entropies else 0.0,
        "average_histogram_anomaly": np.mean(anomalies) if anomalies else 0.0,
    }


def calculate_comparison_summary(results: List[Dict]) -> Dict:
    """Calculate comparative summary statistics from comparison results.

    Args:
        results: List of comparison result dictionaries.

    Returns:
        Dictionary containing comparative statistics.
    """
    if not results:
        return {
            "proposed_lsb": {},
            "baseline_lsb": {},
            "differences": {},
        }

    proposed_stats = calculate_method_statistics(results, "proposed_lsb")
    baseline_stats = calculate_method_statistics(results, "baseline_lsb")

    # Calculate differences
    differences = {
        "psnr_difference": proposed_stats["average_psnr"] - baseline_stats["average_psnr"],
        "ssim_difference": proposed_stats["average_ssim"] - baseline_stats["average_ssim"],
        "mse_difference": proposed_stats["average_mse"] - baseline_stats["average_mse"],
        "capacity_difference": proposed_stats["average_capacity"] - baseline_stats["average_capacity"],
        "capacity_utilization_difference": (
            proposed_stats["average_capacity_utilization"]
            - baseline_stats["average_capacity_utilization"]
        ),
        "detection_confidence_difference": (
            proposed_stats["average_detection_confidence"]
            - baseline_stats["average_detection_confidence"]
        ),
        "extraction_success_rate_difference": (
            proposed_stats["extraction_success_rate"]
            - baseline_stats["extraction_success_rate"]
        ),
    }

    return {
        "proposed_lsb": proposed_stats,
        "baseline_lsb": baseline_stats,
        "differences": differences,
    }
