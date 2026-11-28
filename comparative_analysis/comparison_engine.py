"""Comparison engine for LSB steganography methods."""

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
from steganography.validation import validate_cover_image, validate_secret_image
from .baseline_lsb import BaselineLSB


class ComparisonEngine:
    """Run comparative analysis between proposed LSB and baseline methods."""

    METHOD_PROPOSED = "proposed_lsb"
    METHOD_BASELINE = "baseline_lsb"

    def __init__(
        self,
        cover_dir: Path,
        secret_dir: Path,
        output_dir: Path,
    ):
        """Initialize the comparison engine.

        Args:
            cover_dir: Directory containing cover images.
            secret_dir: Directory containing secret images.
            output_dir: Directory for outputs.
        """
        self.cover_dir = Path(cover_dir)
        self.secret_dir = Path(secret_dir)
        self.output_dir = Path(output_dir)
        self.results: List[Dict] = []
        self.failures: List[Dict] = []

        # Create output directories
        self.proposed_stego_dir = self.output_dir / "proposed_stego"
        self.baseline_stego_dir = self.output_dir / "baseline_stego"
        self.proposed_recovered_dir = self.output_dir / "proposed_recovered"
        self.baseline_recovered_dir = self.output_dir / "baseline_recovered"
        self.results_dir = self.output_dir / "results"

        self.proposed_stego_dir.mkdir(parents=True, exist_ok=True)
        self.baseline_stego_dir.mkdir(parents=True, exist_ok=True)
        self.proposed_recovered_dir.mkdir(parents=True, exist_ok=True)
        self.baseline_recovered_dir.mkdir(parents=True, exist_ok=True)
        self.results_dir.mkdir(parents=True, exist_ok=True)

    def _get_image_files(self, directory: Path) -> List[Path]:
        """Get all valid image files from a directory."""
        valid_extensions = {'.png', '.bmp', '.jpg', '.jpeg', '.tif', '.tiff'}
        image_files = []

        if not directory.exists() or not directory.is_dir():
            return image_files

        for file_path in directory.iterdir():
            if file_path.is_file() and file_path.suffix.lower() in valid_extensions:
                image_files.append(file_path)

        return sorted(image_files)

    def _run_single_comparison(
        self,
        cover_path: Path,
        secret_path: Path,
        comparison_id: int,
    ) -> Tuple[Optional[Dict], Optional[Dict]]:
        """Run comparison for one cover/secret pair.

        Returns:
            Tuple of (proposed_result, baseline_result) or (None, None) if failed.
        """
        try:
            # Validate inputs
            validate_cover_image(cover_path)
            validate_secret_image(secret_path)

            # Get image dimensions
            with Image.open(cover_path) as img:
                cover_width, cover_height = img.size
            with Image.open(secret_path) as img:
                secret_width, secret_height = img.size

            # Get original secret hash for verification
            with open(secret_path, 'rb') as f:
                original_secret_hash = hashlib.sha256(f.read()).hexdigest()

            # === PROPOSED LSB METHOD (Phase 2) ===
            proposed_stego_filename = f"proposed_{comparison_id}_{cover_path.stem}_{secret_path.stem}.png"
            proposed_stego_path = self.proposed_stego_dir / proposed_stego_filename

            try:
                embed_result = embed_image(cover_path, secret_path, proposed_stego_path)
                metrics = evaluate_steganography(cover_path, proposed_stego_path, secret_path)
                detection = analyze_image(str(proposed_stego_path))

                proposed_recovered_filename = f"proposed_recovered_{comparison_id}_{secret_path.stem}.png"
                proposed_recovered_path = self.proposed_recovered_dir / proposed_recovered_filename
                extract_result = extract_image(proposed_stego_path, proposed_recovered_path)

                with open(proposed_recovered_path, 'rb') as f:
                    proposed_recovered_hash = hashlib.sha256(f.read()).hexdigest()

                proposed_result = {
                    "comparison_id": comparison_id,
                    "cover_image": str(cover_path),
                    "secret_image": str(secret_path),
                    "method": self.METHOD_PROPOSED,
                    "cover_width": cover_width,
                    "cover_height": cover_height,
                    "secret_width": secret_width,
                    "secret_height": secret_height,
                    "payload_size": metrics["payload_bytes"],
                    "capacity": metrics["capacity_bytes"],
                    "capacity_utilization": metrics["capacity_percentage"],
                    "mse": metrics["mse"],
                    "psnr": metrics["psnr"],
                    "ssim": metrics["ssim"],
                    "detection_confidence": detection["confidence"],
                    "lsb_entropy": detection["analysis"]["lsb_entropy"],
                    "histogram_anomaly": detection["analysis"]["histogram_anomaly_score"],
                    "extraction_success": (original_secret_hash == proposed_recovered_hash),
                    "stego_path": str(proposed_stego_path),
                    "recovered_path": str(proposed_recovered_path),
                    "timestamp": datetime.now().isoformat(),
                }
            except Exception as exc:
                proposed_result = None
                self.failures.append({
                    "comparison_id": comparison_id,
                    "cover_image": str(cover_path),
                    "secret_image": str(secret_path),
                    "method": self.METHOD_PROPOSED,
                    "error": str(exc),
                    "error_type": "proposed_failure",
                })

            # === BASELINE LSB METHOD ===
            baseline_stego_filename = f"baseline_{comparison_id}_{cover_path.stem}_{secret_path.stem}.png"
            baseline_stego_path = self.baseline_stego_dir / baseline_stego_filename

            try:
                baseline_embed_result = BaselineLSB.embed(
                    cover_path, secret_path, baseline_stego_path
                )

                # Calculate metrics (using Phase 3 metrics)
                # Note: baseline embeds bytes, but we use original secret for comparison
                baseline_metrics = evaluate_steganography(
                    cover_path, baseline_stego_path, secret_path
                )

                baseline_detection = analyze_image(str(baseline_stego_path))

                # Extract with baseline
                baseline_extract_result = BaselineLSB.extract(baseline_stego_path)

                # Save recovered secret
                baseline_recovered_filename = f"baseline_recovered_{comparison_id}_{secret_path.stem}.png"
                baseline_recovered_path = self.baseline_recovered_dir / baseline_recovered_filename
                baseline_recovered_path.write_bytes(baseline_extract_result["payload"])

                # Verify extraction - compare the recovered PNG bytes with original secret PNG bytes
                with open(secret_path, 'rb') as f:
                    original_secret_bytes = f.read()
                with open(baseline_recovered_path, 'rb') as f:
                    baseline_recovered_bytes = f.read()

                extraction_success = (original_secret_bytes == baseline_recovered_bytes)

                baseline_result = {
                    "comparison_id": comparison_id,
                    "cover_image": str(cover_path),
                    "secret_image": str(secret_path),
                    "method": self.METHOD_BASELINE,
                    "cover_width": cover_width,
                    "cover_height": cover_height,
                    "secret_width": secret_width,
                    "secret_height": secret_height,
                    "payload_size": baseline_embed_result["payload_size"],
                    "capacity": baseline_embed_result["capacity_bytes"],
                    "capacity_utilization": baseline_embed_result["capacity_utilization"],
                    "mse": baseline_metrics["mse"],
                    "psnr": baseline_metrics["psnr"],
                    "ssim": baseline_metrics["ssim"],
                    "detection_confidence": baseline_detection["confidence"],
                    "lsb_entropy": baseline_detection["analysis"]["lsb_entropy"],
                    "histogram_anomaly": baseline_detection["analysis"]["histogram_anomaly_score"],
                    "extraction_success": extraction_success,
                    "stego_path": str(baseline_stego_path),
                    "recovered_path": str(baseline_recovered_path),
                    "timestamp": datetime.now().isoformat(),
                }
            except Exception as exc:
                baseline_result = None
                self.failures.append({
                    "comparison_id": comparison_id,
                    "cover_image": str(cover_path),
                    "secret_image": str(secret_path),
                    "method": self.METHOD_BASELINE,
                    "error": str(exc),
                    "error_type": "baseline_failure",
                })

            return proposed_result, baseline_result

        except Exception as exc:
            self.failures.append({
                "comparison_id": comparison_id,
                "cover_image": str(cover_path),
                "secret_image": str(secret_path),
                "method": "general",
                "error": str(exc),
                "error_type": "general_failure",
            })
            return None, None

    def run(self) -> Tuple[int, int]:
        """Run comparison on all valid cover/secret combinations.

        Returns:
            Tuple of (successful_count, failed_count)
        """
        cover_images = self._get_image_files(self.cover_dir)
        secret_images = self._get_image_files(self.secret_dir)

        if not cover_images:
            raise ValueError(f"No valid cover images found in {self.cover_dir}")
        if not secret_images:
            raise ValueError(f"No valid secret images found in {self.secret_dir}")

        comparison_id = 0
        successful = 0
        failed = 0

        for cover_path in cover_images:
            for secret_path in secret_images:
                comparison_id += 1
                proposed_result, baseline_result = self._run_single_comparison(
                    cover_path, secret_path, comparison_id
                )

                if proposed_result is not None:
                    self.results.append(proposed_result)
                    successful += 1
                else:
                    failed += 1

                if baseline_result is not None:
                    self.results.append(baseline_result)
                    successful += 1
                else:
                    failed += 1

        return successful, failed

    def save_results(self, filename: str = "comparison_results.csv") -> Path:
        """Save comparison results to CSV file.

        Args:
            filename: Name of the CSV file.

        Returns:
            Path to the saved CSV file.
        """
        if not self.results:
            raise ValueError("No successful comparisons to save")

        csv_path = self.results_dir / filename

        fieldnames = [
            "comparison_id",
            "cover_image",
            "secret_image",
            "method",
            "cover_width",
            "cover_height",
            "secret_width",
            "secret_height",
            "payload_size",
            "capacity",
            "capacity_utilization",
            "mse",
            "psnr",
            "ssim",
            "detection_confidence",
            "lsb_entropy",
            "histogram_anomaly",
            "extraction_success",
            "timestamp",
        ]

        with open(csv_path, 'w', newline='', encoding='utf-8') as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()
            for result in self.results:
                row = {k: v for k, v in result.items() if k in fieldnames}
                writer.writerow(row)

        return csv_path

    def save_failures(self, filename: str = "comparison_failures.csv") -> Optional[Path]:
        """Save comparison failures to CSV file.

        Args:
            filename: Name of the CSV file.

        Returns:
            Path to the saved CSV file, or None if no failures.
        """
        if not self.failures:
            return None

        csv_path = self.results_dir / filename

        fieldnames = ["comparison_id", "cover_image", "secret_image", "method", "error", "error_type"]

        with open(csv_path, 'w', newline='', encoding='utf-8') as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(self.failures)

        return csv_path


def run_comparison(
    cover_dir: Path,
    secret_dir: Path,
    output_dir: Path,
) -> Tuple[ComparisonEngine, Path]:
    """Convenience function to run a complete comparison.

    Args:
        cover_dir: Directory containing cover images.
        secret_dir: Directory containing secret images.
        output_dir: Directory for outputs.

    Returns:
        Tuple of (ComparisonEngine instance, path to results CSV).
    """
    engine = ComparisonEngine(cover_dir, secret_dir, output_dir)
    successful, failed = engine.run()

    if successful > 0:
        csv_path = engine.save_results()
    else:
        csv_path = None

    if failed > 0:
        engine.save_failures()

    return engine, csv_path
