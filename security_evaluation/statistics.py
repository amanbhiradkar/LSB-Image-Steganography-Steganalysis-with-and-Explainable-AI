"""Summary statistics calculation for security evaluation."""

from typing import Dict, List
import numpy as np


def calculate_security_summary(results: List[Dict]) -> Dict:
    """Calculate summary statistics from security evaluation results.

    Args:
        results: List of security test result dictionaries.

    Returns:
        Dictionary containing security summary statistics.
    """
    if not results:
        return {
            "total_tests": 0,
            "passed_tests": 0,
            "failed_tests": 0,
            "pass_rate": 0.0,
            "integrity_success_rate": 0.0,
            "extraction_success_rate": 0.0,
            "capacity_safety_passed": False,
            "corruption_rejection_rate": 0.0,
            "average_detection_confidence": 0.0,
            "average_lsb_entropy": 0.0,
            "average_histogram_anomaly": 0.0,
        }

    total_tests = len(results)
    passed_tests = sum(1 for r in results if r["security_status"] == "passed")
    failed_tests = total_tests - passed_tests
    pass_rate = passed_tests / total_tests if total_tests > 0 else 0.0

    # Integrity and extraction rates (only for relevant tests)
    integrity_results = [r for r in results if "integrity_check" in r and r["integrity_check"] is not False]
    integrity_success_rate = (
        sum(1 for r in integrity_results if r["integrity_check"]) / len(integrity_results)
        if integrity_results else 0.0
    )

    extraction_results = [r for r in results if "extraction_success" in r and r["extraction_success"] is not False]
    extraction_success_rate = (
        sum(1 for r in extraction_results if r["extraction_success"]) / len(extraction_results)
        if extraction_results else 0.0
    )

    # Capacity safety check
    capacity_tests = [r for r in results if r["test_type"] == "capacity_overflow_rejection"]
    capacity_safety_passed = all(r["security_status"] == "passed" for r in capacity_tests) if capacity_tests else False

    # Corruption rejection rate
    corruption_tests = [r for r in results if r["test_type"] == "corrupted_stego_rejection"]
    corruption_rejection_rate = (
        sum(1 for r in corruption_tests if r["security_status"] == "passed") / len(corruption_tests)
        if corruption_tests else 0.0
    )

    # Average detection confidence and entropy (for tests that have these values)
    confidence_values = [r["detection_confidence"] for r in results if r["detection_confidence"] > 0]
    entropy_values = [r["lsb_entropy"] for r in results if r["lsb_entropy"] > 0]
    anomaly_values = [r["histogram_anomaly"] for r in results if r["histogram_anomaly"] > 0]

    average_detection_confidence = np.mean(confidence_values) if confidence_values else 0.0
    average_lsb_entropy = np.mean(entropy_values) if entropy_values else 0.0
    average_histogram_anomaly = np.mean(anomaly_values) if anomaly_values else 0.0

    return {
        "total_tests": total_tests,
        "passed_tests": passed_tests,
        "failed_tests": failed_tests,
        "pass_rate": pass_rate,
        "integrity_success_rate": integrity_success_rate,
        "extraction_success_rate": extraction_success_rate,
        "capacity_safety_passed": capacity_safety_passed,
        "corruption_rejection_rate": corruption_rejection_rate,
        "average_detection_confidence": average_detection_confidence,
        "average_lsb_entropy": average_lsb_entropy,
        "average_histogram_anomaly": average_histogram_anomaly,
    }
