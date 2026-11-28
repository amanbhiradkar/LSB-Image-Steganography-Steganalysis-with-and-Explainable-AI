"""Experimental evaluation runner for LSB steganography."""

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


class ExperimentRunner:
    """Run experimental evaluation of LSB steganography on actual image files."""

    def __init__(
        self,
        cover_dir: Path,
        secret_dir: Path,
        output_dir: Path,
    ):
        """Initialize the experiment runner.

        Args:
            cover_dir: Directory containing cover images.
            secret_dir: Directory containing secret images.
            output_dir: Directory for stego images and results.
        """
        self.cover_dir = Path(cover_dir)
        self.secret_dir = Path(secret_dir)
        self.output_dir = Path(output_dir)
        self.results: List[Dict] = []
        self.failures: List[Dict] = []

        # Create output directories
        self.stego_dir = self.output_dir / "stego_images"
        self.recovered_dir = self.output_dir / "recovered_images"
        self.results_dir = self.output_dir / "results"

        self.stego_dir.mkdir(parents=True, exist_ok=True)
        self.recovered_dir.mkdir(parents=True, exist_ok=True)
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

    def _run_single_experiment(
        self,
        cover_path: Path,
        secret_path: Path,
        experiment_id: int,
    ) -> Optional[Dict]:
        """Run a single experiment on one cover/secret pair.

        Returns:
            Experiment result dict if successful, None if failed.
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

            # Generate stego image path
            stego_filename = f"stego_{experiment_id}_{cover_path.stem}_{secret_path.stem}.png"
            stego_path = self.stego_dir / stego_filename

            # Phase 2: Embed secret into cover
            embed_result = embed_image(cover_path, secret_path, stego_path)

            # Phase 3: Evaluate steganography metrics
            metrics = evaluate_steganography(cover_path, stego_path, secret_path)

            # Phase 5: Analyze cover image
            cover_detection = analyze_image(str(cover_path))

            # Phase 5: Analyze stego image
            stego_detection = analyze_image(str(stego_path))

            # Phase 2: Extract secret from stego
            recovered_filename = f"recovered_{experiment_id}_{secret_path.stem}.png"
            recovered_path = self.recovered_dir / recovered_filename
            extract_result = extract_image(stego_path, recovered_path)

            # Verify extraction success by comparing hashes
            with open(secret_path, 'rb') as f:
                original_hash = hashlib.sha256(f.read()).hexdigest()
            with open(recovered_path, 'rb') as f:
                recovered_hash = hashlib.sha256(f.read()).hexdigest()

            extraction_success = (original_hash == recovered_hash)

            # Calculate differences
            cover_analysis = cover_detection.get("analysis", {})
            stego_analysis = stego_detection.get("analysis", {})

            detection_confidence_diff = (
                stego_detection.get("confidence", 0) - cover_detection.get("confidence", 0)
            )
            entropy_diff = (
                stego_analysis.get("lsb_entropy", 0) - cover_analysis.get("lsb_entropy", 0)
            )
            anomaly_diff = (
                stego_analysis.get("histogram_anomaly_score", 0)
                - cover_analysis.get("histogram_anomaly_score", 0)
            )

            # Build result record
            result = {
                "experiment_id": experiment_id,
                "cover_image": str(cover_path),
                "secret_image": str(secret_path),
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
                "cover_lsb_0": cover_analysis.get("lsb_zero_percentage", 0),
                "cover_lsb_1": cover_analysis.get("lsb_one_percentage", 0),
                "cover_lsb_entropy": cover_analysis.get("lsb_entropy", 0),
                "cover_histogram_anomaly": cover_analysis.get("histogram_anomaly_score", 0),
                "cover_detection_confidence": cover_detection.get("confidence", 0),
                "stego_lsb_0": stego_analysis.get("lsb_zero_percentage", 0),
                "stego_lsb_1": stego_analysis.get("lsb_one_percentage", 0),
                "stego_lsb_entropy": stego_analysis.get("lsb_entropy", 0),
                "stego_histogram_anomaly": stego_analysis.get("histogram_anomaly_score", 0),
                "stego_detection_confidence": stego_detection.get("confidence", 0),
                "detection_confidence_difference": detection_confidence_diff,
                "entropy_difference": entropy_diff,
                "anomaly_difference": anomaly_diff,
                "extraction_success": extraction_success,
                "stego_path": str(stego_path),
                "recovered_path": str(recovered_path),
                "timestamp": datetime.now().isoformat(),
            }

            return result

        except CapacityError as exc:
            self.failures.append({
                "experiment_id": experiment_id,
                "cover_image": str(cover_path),
                "secret_image": str(secret_path),
                "error": f"Capacity error: {exc}",
                "error_type": "capacity",
            })
            return None

        except Exception as exc:
            self.failures.append({
                "experiment_id": experiment_id,
                "cover_image": str(cover_path),
                "secret_image": str(secret_path),
                "error": str(exc),
                "error_type": "general",
            })
            return None

    def run(self) -> Tuple[int, int]:
        """Run experiments on all valid cover/secret combinations.

        Returns:
            Tuple of (successful_count, failed_count)
        """
        cover_images = self._get_image_files(self.cover_dir)
        secret_images = self._get_image_files(self.secret_dir)

        if not cover_images:
            raise ValueError(f"No valid cover images found in {self.cover_dir}")
        if not secret_images:
            raise ValueError(f"No valid secret images found in {self.secret_dir}")

        experiment_id = 0
        successful = 0
        failed = 0

        for cover_path in cover_images:
            for secret_path in secret_images:
                experiment_id += 1
                result = self._run_single_experiment(cover_path, secret_path, experiment_id)

                if result is not None:
                    self.results.append(result)
                    successful += 1
                else:
                    failed += 1

        return successful, failed

    def save_results(self, filename: str = "experiment_results.csv") -> Path:
        """Save experiment results to CSV file.

        Args:
            filename: Name of the CSV file.

        Returns:
            Path to the saved CSV file.
        """
        if not self.results:
            raise ValueError("No successful experiments to save")

        csv_path = self.results_dir / filename

        # Define CSV columns (exclude stego_path and recovered_path from output)
        fieldnames = [
            "experiment_id",
            "cover_image",
            "secret_image",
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
            "cover_lsb_0",
            "cover_lsb_1",
            "cover_lsb_entropy",
            "cover_histogram_anomaly",
            "cover_detection_confidence",
            "stego_lsb_0",
            "stego_lsb_1",
            "stego_lsb_entropy",
            "stego_histogram_anomaly",
            "stego_detection_confidence",
            "detection_confidence_difference",
            "entropy_difference",
            "anomaly_difference",
            "extraction_success",
            "timestamp",
        ]

        with open(csv_path, 'w', newline='', encoding='utf-8') as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()
            for result in self.results:
                # Exclude internal paths from CSV
                row = {k: v for k, v in result.items() if k in fieldnames}
                writer.writerow(row)

        return csv_path

    def save_failures(self, filename: str = "experiment_failures.csv") -> Path:
        """Save experiment failures to CSV file.

        Args:
            filename: Name of the CSV file.

        Returns:
            Path to the saved CSV file.
        """
        if not self.failures:
            return None

        csv_path = self.results_dir / filename

        fieldnames = ["experiment_id", "cover_image", "secret_image", "error", "error_type"]

        with open(csv_path, 'w', newline='', encoding='utf-8') as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(self.failures)

        return csv_path


def run_experiment(
    cover_dir: Path,
    secret_dir: Path,
    output_dir: Path,
) -> Tuple[ExperimentRunner, Path]:
    """Convenience function to run a complete experiment.

    Args:
        cover_dir: Directory containing cover images.
        secret_dir: Directory containing secret images.
        output_dir: Directory for outputs.

    Returns:
        Tuple of (ExperimentRunner instance, path to results CSV).
    """
    runner = ExperimentRunner(cover_dir, secret_dir, output_dir)
    successful, failed = runner.run()

    if successful > 0:
        csv_path = runner.save_results()
    else:
        csv_path = None

    if failed > 0:
        runner.save_failures()

    return runner, csv_path
