"""Security evaluator for LSB steganography system."""

import csv
import hashlib
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from datetime import datetime

import numpy as np
from PIL import Image

from image_detector import analyze_image
from steganography.lsb import embed_image, extract_image
from steganography.metrics import evaluate_steganography
from steganography.validation import CapacityError, validate_cover_image, validate_secret_image


class SecurityEvaluator:
    """Evaluate security, integrity, and safety of LSB steganography."""

    def __init__(self, output_dir: Path):
        """Initialize the security evaluator.

        Args:
            output_dir: Directory for security test outputs and results.
        """
        self.output_dir = Path(output_dir)
        self.results: List[Dict] = []
        self.test_id = 0

        # Create output directories
        self.stego_dir = self.output_dir / "stego_images"
        self.recovered_dir = self.output_dir / "recovered_images"
        self.corrupted_dir = self.output_dir / "corrupted_images"
        self.results_dir = self.output_dir / "results"

        self.stego_dir.mkdir(parents=True, exist_ok=True)
        self.recovered_dir.mkdir(parents=True, exist_ok=True)
        self.corrupted_dir.mkdir(parents=True, exist_ok=True)
        self.results_dir.mkdir(parents=True, exist_ok=True)

    def _next_test_id(self) -> int:
        """Get next test ID."""
        self.test_id += 1
        return self.test_id

    def test_normal_embedding_extraction(
        self,
        cover_path: Path,
        secret_path: Path,
    ) -> Dict:
        """Test normal embedding and extraction with integrity verification.

        Args:
            cover_path: Path to cover image.
            secret_path: Path to secret image.

        Returns:
            Security test result dictionary.
        """
        test_id = self._next_test_id()
        result = {
            "test_id": test_id,
            "test_type": "normal_embedding_extraction",
            "cover_image": str(cover_path),
            "secret_image": str(secret_path),
            "stego_image": "",
            "payload_size": 0,
            "capacity": 0,
            "capacity_utilization": 0,
            "integrity_check": False,
            "extraction_success": False,
            "detection_confidence": 0,
            "lsb_entropy": 0,
            "histogram_anomaly": 0,
            "security_status": "failed",
            "error_message": "",
        }

        try:
            # Get original secret hash
            with open(secret_path, 'rb') as f:
                original_hash = hashlib.sha256(f.read()).hexdigest()

            # Embed
            stego_path = self.stego_dir / f"stego_{test_id}.png"
            embed_result = embed_image(cover_path, secret_path, stego_path)

            # Extract
            recovered_path = self.recovered_dir / f"recovered_{test_id}.png"
            extract_result = extract_image(stego_path, recovered_path)

            # Verify integrity
            with open(recovered_path, 'rb') as f:
                recovered_hash = hashlib.sha256(f.read()).hexdigest()

            integrity_check = (original_hash == recovered_hash)
            extraction_success = extract_result["payload_sha256"] == hashlib.sha256(
                Path(secret_path).read_bytes()
            ).hexdigest()

            # Get metrics
            metrics = evaluate_steganography(cover_path, stego_path, secret_path)

            # Steganalysis
            detection = analyze_image(str(stego_path))

            result.update({
                "stego_image": str(stego_path),
                "payload_size": metrics["payload_bytes"],
                "capacity": metrics["capacity_bytes"],
                "capacity_utilization": metrics["capacity_percentage"],
                "integrity_check": integrity_check,
                "extraction_success": extraction_success,
                "detection_confidence": detection["confidence"],
                "lsb_entropy": detection["analysis"]["lsb_entropy"],
                "histogram_anomaly": detection["analysis"]["histogram_anomaly_score"],
                "security_status": "passed" if (integrity_check and extraction_success) else "failed",
                "error_message": "",
            })

        except Exception as exc:
            result["error_message"] = str(exc)
            result["security_status"] = "failed"

        return result

    def test_corrupted_stego_rejection(
        self,
        cover_path: Path,
        secret_path: Path,
    ) -> Dict:
        """Test that corrupted stego images are safely rejected.

        Args:
            cover_path: Path to cover image.
            secret_path: Path to secret image.

        Returns:
            Security test result dictionary.
        """
        test_id = self._next_test_id()
        result = {
            "test_id": test_id,
            "test_type": "corrupted_stego_rejection",
            "cover_image": str(cover_path),
            "secret_image": str(secret_path),
            "stego_image": "",
            "payload_size": 0,
            "capacity": 0,
            "capacity_utilization": 0,
            "integrity_check": False,
            "extraction_success": False,
            "detection_confidence": 0,
            "lsb_entropy": 0,
            "histogram_anomaly": 0,
            "security_status": "failed",
            "error_message": "",
        }

        try:
            # Create valid stego
            stego_path = self.stego_dir / f"stego_{test_id}.png"
            embed_image(cover_path, secret_path, stego_path)

            # Corrupt the stego by modifying a few bytes
            corrupted_path = self.corrupted_dir / f"corrupted_{test_id}.png"
            with open(stego_path, 'rb') as f:
                stego_data = bytearray(f.read())
            # Modify some bytes in the middle
            if len(stego_data) > 100:
                stego_data[50:55] = b'\x00\x00\x00\x00\x00'
            with open(corrupted_path, 'wb') as f:
                f.write(stego_data)

            # Attempt extraction from corrupted stego
            recovered_path = self.recovered_dir / f"recovered_corrupted_{test_id}.png"

            try:
                extract_image(corrupted_path, recovered_path)
                # If extraction succeeded, that's a security failure
                result["security_status"] = "failed"
                result["error_message"] = "Corrupted stego was not rejected"
            except ValueError as exc:
                # Expected: corrupted stego should be rejected
                result["security_status"] = "passed"
                result["error_message"] = f"Correctly rejected: {exc}"

            # Get original metrics for reporting
            metrics = evaluate_steganography(cover_path, stego_path, secret_path)
            detection = analyze_image(str(stego_path))

            result.update({
                "stego_image": str(stego_path),
                "payload_size": metrics["payload_bytes"],
                "capacity": metrics["capacity_bytes"],
                "capacity_utilization": metrics["capacity_percentage"],
                "detection_confidence": detection["confidence"],
                "lsb_entropy": detection["analysis"]["lsb_entropy"],
                "histogram_anomaly": detection["analysis"]["histogram_anomaly_score"],
            })

        except Exception as exc:
            result["error_message"] = str(exc)
            result["security_status"] = "failed"

        return result

    def test_capacity_overflow_rejection(
        self,
        cover_path: Path,
        secret_path: Path,
    ) -> Dict:
        """Test that oversized payloads are safely rejected.

        Args:
            cover_path: Path to cover image.
            secret_path: Path to secret image.

        Returns:
            Security test result dictionary.
        """
        test_id = self._next_test_id()
        result = {
            "test_id": test_id,
            "test_type": "capacity_overflow_rejection",
            "cover_image": str(cover_path),
            "secret_image": str(secret_path),
            "stego_image": "",
            "payload_size": 0,
            "capacity": 0,
            "capacity_utilization": 0,
            "integrity_check": False,
            "extraction_success": False,
            "detection_confidence": 0,
            "lsb_entropy": 0,
            "histogram_anomaly": 0,
            "security_status": "failed",
            "error_message": "",
        }

        try:
            # Get capacity info
            from steganography.lsb import calculate_capacity
            capacity_info = calculate_capacity(cover_path)

            # Try to embed oversized payload (simulate with artificially large data)
            oversized_path = self.stego_dir / f"oversized_{test_id}.png"

            try:
                from steganography.lsb import embed_data
                embed_data(cover_path, b"x" * (capacity_info["capacity_bytes"] + 1000), oversized_path)
                result["security_status"] = "failed"
                result["error_message"] = "Oversized payload was not rejected"
            except (ValueError, CapacityError) as exc:
                # Expected: oversized payload should be rejected
                result["security_status"] = "passed"
                result["error_message"] = f"Correctly rejected: {exc}"

            result.update({
                "capacity": capacity_info["capacity_bytes"],
            })

        except Exception as exc:
            result["error_message"] = str(exc)
            result["security_status"] = "failed"

        return result

    def test_invalid_image_rejection(
        self,
        invalid_path: Path,
    ) -> Dict:
        """Test that invalid images are safely rejected.

        Args:
            invalid_path: Path to invalid/corrupted image file.

        Returns:
            Security test result dictionary.
        """
        test_id = self._next_test_id()
        result = {
            "test_id": test_id,
            "test_type": "invalid_image_rejection",
            "cover_image": str(invalid_path),
            "secret_image": "",
            "stego_image": "",
            "payload_size": 0,
            "capacity": 0,
            "capacity_utilization": 0,
            "integrity_check": False,
            "extraction_success": False,
            "detection_confidence": 0,
            "lsb_entropy": 0,
            "histogram_anomaly": 0,
            "security_status": "failed",
            "error_message": "",
        }

        try:
            # Try to process invalid image
            from steganography.lsb import calculate_capacity
            capacity_info = calculate_capacity(invalid_path)

            result["security_status"] = "failed"
            result["error_message"] = "Invalid image was not rejected"

        except (ValueError, OSError) as exc:
            # Expected: invalid image should be rejected
            result["security_status"] = "passed"
            result["error_message"] = f"Correctly rejected: {exc}"

        except Exception as exc:
            result["error_message"] = str(exc)
            result["security_status"] = "failed"

        return result

    def test_png_reopening_safety(
        self,
        cover_path: Path,
        secret_path: Path,
    ) -> Dict:
        """Test that PNG stego images can be safely reopened and extracted.

        Args:
            cover_path: Path to cover image.
            secret_path: Path to secret image.

        Returns:
            Security test result dictionary.
        """
        test_id = self._next_test_id()
        result = {
            "test_id": test_id,
            "test_type": "png_reopening_safety",
            "cover_image": str(cover_path),
            "secret_image": str(secret_path),
            "stego_image": "",
            "payload_size": 0,
            "capacity": 0,
            "capacity_utilization": 0,
            "integrity_check": False,
            "extraction_success": False,
            "detection_confidence": 0,
            "lsb_entropy": 0,
            "histogram_anomaly": 0,
            "security_status": "failed",
            "error_message": "",
        }

        try:
            # Get original secret hash
            with open(secret_path, 'rb') as f:
                original_hash = hashlib.sha256(f.read()).hexdigest()

            # Embed
            stego_path = self.stego_dir / f"stego_{test_id}.png"
            embed_image(cover_path, secret_path, stego_path)

            # Reopen the stego image
            with Image.open(stego_path) as img:
                img.load()
                # Save it again (simulating PNG reopening)
                reopened_path = self.stego_dir / f"reopened_{test_id}.png"
                img.save(reopened_path, format="PNG")

            # Extract from reopened stego
            recovered_path = self.recovered_dir / f"recovered_reopened_{test_id}.png"
            extract_result = extract_image(reopened_path, recovered_path)

            # Verify integrity
            with open(recovered_path, 'rb') as f:
                recovered_hash = hashlib.sha256(f.read()).hexdigest()

            integrity_check = (original_hash == recovered_hash)

            # Get metrics
            metrics = evaluate_steganography(cover_path, stego_path, secret_path)
            detection = analyze_image(str(stego_path))

            result.update({
                "stego_image": str(stego_path),
                "payload_size": metrics["payload_bytes"],
                "capacity": metrics["capacity_bytes"],
                "capacity_utilization": metrics["capacity_percentage"],
                "integrity_check": integrity_check,
                "extraction_success": integrity_check,
                "detection_confidence": detection["confidence"],
                "lsb_entropy": detection["analysis"]["lsb_entropy"],
                "histogram_anomaly": detection["analysis"]["histogram_anomaly_score"],
                "security_status": "passed" if integrity_check else "failed",
                "error_message": "",
            })

        except Exception as exc:
            result["error_message"] = str(exc)
            result["security_status"] = "failed"

        return result

    def test_missing_file_handling(
        self,
        nonexistent_path: Path,
    ) -> Dict:
        """Test that missing files are handled safely.

        Args:
            nonexistent_path: Path to nonexistent file.

        Returns:
            Security test result dictionary.
        """
        test_id = self._next_test_id()
        result = {
            "test_id": test_id,
            "test_type": "missing_file_handling",
            "cover_image": str(nonexistent_path),
            "secret_image": "",
            "stego_image": "",
            "payload_size": 0,
            "capacity": 0,
            "capacity_utilization": 0,
            "integrity_check": False,
            "extraction_success": False,
            "detection_confidence": 0,
            "lsb_entropy": 0,
            "histogram_anomaly": 0,
            "security_status": "failed",
            "error_message": "",
        }

        try:
            # Try to process nonexistent file
            from steganography.lsb import calculate_capacity
            capacity_info = calculate_capacity(nonexistent_path)

            result["security_status"] = "failed"
            result["error_message"] = "Missing file was not rejected"

        except (FileNotFoundError, ValueError) as exc:
            # Expected: missing file should be rejected
            result["security_status"] = "passed"
            result["error_message"] = f"Correctly rejected: {exc}"

        except Exception as exc:
            result["error_message"] = str(exc)
            result["security_status"] = "failed"

        return result

    def run_full_security_evaluation(
        self,
        cover_path: Path,
        secret_path: Path,
    ) -> List[Dict]:
        """Run complete security evaluation on a cover/secret pair.

        Args:
            cover_path: Path to cover image.
            secret_path: Path to secret image.

        Returns:
            List of security test results.
        """
        results = []

        # Test 1: Normal embedding/extraction
        results.append(self.test_normal_embedding_extraction(cover_path, secret_path))

        # Test 2: Corrupted stego rejection
        results.append(self.test_corrupted_stego_rejection(cover_path, secret_path))

        # Test 3: Capacity overflow rejection
        results.append(self.test_capacity_overflow_rejection(cover_path, secret_path))

        # Test 4: PNG reopening safety
        results.append(self.test_png_reopening_safety(cover_path, secret_path))

        # Test 5: Missing file handling
        nonexistent = self.output_dir / "nonexistent.png"
        results.append(self.test_missing_file_handling(nonexistent))

        # Test 6: Invalid image handling
        invalid = self.output_dir / "invalid.png"
        invalid.write_bytes(b"not a valid png file")
        results.append(self.test_invalid_image_rejection(invalid))

        self.results.extend(results)
        return results

    def save_results(self, filename: str = "security_results.csv") -> Path:
        """Save security evaluation results to CSV.

        Args:
            filename: Name of the CSV file.

        Returns:
            Path to the saved CSV file.
        """
        if not self.results:
            raise ValueError("No security test results to save")

        csv_path = self.results_dir / filename

        fieldnames = [
            "test_id",
            "test_type",
            "cover_image",
            "secret_image",
            "stego_image",
            "payload_size",
            "capacity",
            "capacity_utilization",
            "integrity_check",
            "extraction_success",
            "detection_confidence",
            "lsb_entropy",
            "histogram_anomaly",
            "security_status",
            "error_message",
        ]

        with open(csv_path, 'w', newline='', encoding='utf-8') as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()
            for result in self.results:
                row = {k: v for k, v in result.items() if k in fieldnames}
                writer.writerow(row)

        return csv_path


def run_security_evaluation(
    cover_path: Path,
    secret_path: Path,
    output_dir: Path,
) -> Tuple[SecurityEvaluator, Path]:
    """Convenience function to run complete security evaluation.

    Args:
        cover_path: Path to cover image.
        secret_path: Path to secret image.
        output_dir: Directory for outputs.

    Returns:
        Tuple of (SecurityEvaluator instance, path to results CSV).
    """
    evaluator = SecurityEvaluator(output_dir)
    evaluator.run_full_security_evaluation(cover_path, secret_path)
    csv_path = evaluator.save_results()
    return evaluator, csv_path
