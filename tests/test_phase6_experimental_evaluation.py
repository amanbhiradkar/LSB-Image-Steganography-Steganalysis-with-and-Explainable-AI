"""Phase 6 tests for experimental evaluation system."""

import csv
import tempfile
import unittest
from pathlib import Path

import numpy as np
from PIL import Image

from experiments import ExperimentRunner, calculate_summary_statistics
from image_detector import analyze_image
from steganography.lsb import embed_image, extract_image
from steganography.metrics import evaluate_steganography


class Phase6ExperimentalEvaluationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

        # Create cover images directory
        self.cover_dir = self.root / "covers"
        self.cover_dir.mkdir()

        # Create secret images directory
        self.secret_dir = self.root / "secrets"
        self.secret_dir.mkdir()

        # Create output directory
        self.output_dir = self.root / "output"

        # Create test cover images
        for i in range(3):
            cover_path = self.cover_dir / f"cover_{i}.png"
            cover = np.random.default_rng(40 + i).integers(
                0, 256, size=(128, 128, 3), dtype=np.uint8
            )
            Image.fromarray(cover).save(cover_path)

        # Create test secret images
        for i in range(2):
            secret_path = self.secret_dir / f"secret_{i}.png"
            secret = np.arange(8 * 8 * 3, dtype=np.uint8).reshape(8, 8, 3)
            Image.fromarray(secret).save(secret_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_experiment_runner_accepts_valid_images(self):
        runner = ExperimentRunner(self.cover_dir, self.secret_dir, self.output_dir)
        self.assertEqual(len(runner._get_image_files(self.cover_dir)), 3)
        self.assertEqual(len(runner._get_image_files(self.secret_dir)), 2)

    def test_real_embedding_is_performed(self):
        runner = ExperimentRunner(self.cover_dir, self.secret_dir, self.output_dir)
        successful, failed = runner.run()

        self.assertGreater(successful, 0)
        self.assertEqual(len(runner.results), successful)

        # Verify stego images were created
        for result in runner.results:
            stego_path = Path(result["stego_path"])
            self.assertTrue(stego_path.exists())

    def test_real_metrics_are_calculated(self):
        runner = ExperimentRunner(self.cover_dir, self.secret_dir, self.output_dir)
        successful, failed = runner.run()

        for result in runner.results:
            self.assertIn("mse", result)
            self.assertIn("psnr", result)
            self.assertIn("ssim", result)
            self.assertIn("payload_size", result)
            self.assertIn("capacity", result)
            self.assertIn("capacity_utilization", result)

            # Verify values are real numbers
            self.assertIsInstance(result["mse"], float)
            self.assertIsInstance(result["psnr"], float)
            self.assertIsInstance(result["ssim"], float)
            self.assertGreater(result["payload_size"], 0)
            self.assertGreater(result["capacity"], 0)

    def test_real_steganalysis_results_are_collected(self):
        runner = ExperimentRunner(self.cover_dir, self.secret_dir, self.output_dir)
        successful, failed = runner.run()

        for result in runner.results:
            self.assertIn("cover_lsb_0", result)
            self.assertIn("cover_lsb_1", result)
            self.assertIn("cover_lsb_entropy", result)
            self.assertIn("cover_histogram_anomaly", result)
            self.assertIn("cover_detection_confidence", result)
            self.assertIn("stego_lsb_0", result)
            self.assertIn("stego_lsb_1", result)
            self.assertIn("stego_lsb_entropy", result)
            self.assertIn("stego_histogram_anomaly", result)
            self.assertIn("stego_detection_confidence", result)

            # Verify values are real
            self.assertGreater(result["cover_lsb_0"], 0)
            self.assertGreater(result["stego_lsb_0"], 0)

    def test_real_extraction_is_performed(self):
        runner = ExperimentRunner(self.cover_dir, self.secret_dir, self.output_dir)
        successful, failed = runner.run()

        for result in runner.results:
            self.assertIn("extraction_success", result)
            self.assertTrue(result["extraction_success"])

            # Verify recovered images were created
            recovered_path = Path(result["recovered_path"])
            self.assertTrue(recovered_path.exists())

    def test_extraction_success_is_verified(self):
        runner = ExperimentRunner(self.cover_dir, self.secret_dir, self.output_dir)
        successful, failed = runner.run()

        # All extractions should succeed with valid images
        success_count = sum(1 for r in runner.results if r["extraction_success"])
        self.assertEqual(success_count, len(runner.results))

    def test_csv_results_are_generated(self):
        runner = ExperimentRunner(self.cover_dir, self.secret_dir, self.output_dir)
        successful, failed = runner.run()

        csv_path = runner.save_results()
        self.assertTrue(csv_path.exists())

        # Verify CSV has correct structure
        with open(csv_path, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            self.assertEqual(len(rows), successful)

    def test_csv_contains_required_columns(self):
        runner = ExperimentRunner(self.cover_dir, self.secret_dir, self.output_dir)
        successful, failed = runner.run()

        csv_path = runner.save_results()

        with open(csv_path, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            fieldnames = reader.fieldnames

            required_columns = [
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
            ]

            for col in required_columns:
                self.assertIn(col, fieldnames)

    def test_summary_statistics_use_real_results(self):
        runner = ExperimentRunner(self.cover_dir, self.secret_dir, self.output_dir)
        successful, failed = runner.run()

        stats = calculate_summary_statistics(runner.results)

        self.assertEqual(stats["total_experiments"], len(runner.results))
        self.assertGreater(stats["successful_extractions"], 0)
        self.assertGreater(stats["extraction_success_rate"], 0)
        self.assertGreater(stats["average_mse"], 0)
        self.assertGreater(stats["average_psnr"], 0)
        self.assertGreater(stats["average_ssim"], 0)
        self.assertGreater(stats["average_payload_size"], 0)

    def test_empty_input_directory_is_handled(self):
        empty_dir = self.root / "empty"
        empty_dir.mkdir()

        runner = ExperimentRunner(empty_dir, self.secret_dir, self.output_dir)

        with self.assertRaises(ValueError):
            runner.run()

    def test_invalid_image_is_handled(self):
        # Create a file that's not an image (will be ignored by extension filter)
        invalid_file = self.cover_dir / "invalid.txt"
        invalid_file.write_text("not an image", encoding="utf-8")

        runner = ExperimentRunner(self.cover_dir, self.secret_dir, self.output_dir)
        successful, failed = runner.run()

        # Should only process valid images (invalid.txt is ignored)
        self.assertGreater(successful, 0)
        # Invalid file is not counted (filtered by extension)
        self.assertEqual(len(runner.failures), 0)

    def test_corrupted_image_is_handled(self):
        # Create a corrupted PNG file
        corrupted_file = self.cover_dir / "corrupted.png"
        corrupted_file.write_bytes(b"not a valid png file")

        runner = ExperimentRunner(self.cover_dir, self.secret_dir, self.output_dir)
        successful, failed = runner.run()

        # Should process valid images and handle corrupted one
        self.assertGreater(successful, 0)
        # Corrupted file should be in failures
        self.assertGreater(len(runner.failures), 0)

    def test_insufficient_capacity_is_handled(self):
        # Create a very small cover image
        small_cover = self.cover_dir / "small.png"
        Image.fromarray(np.zeros((8, 8, 3), dtype=np.uint8)).save(small_cover)

        # Create a large secret image
        large_secret = self.secret_dir / "large.png"
        large = np.random.default_rng(99).integers(0, 256, size=(64, 64, 3), dtype=np.uint8)
        Image.fromarray(large).save(large_secret)

        runner = ExperimentRunner(self.cover_dir, self.secret_dir, self.output_dir)
        successful, failed = runner.run()

        # Should handle capacity errors gracefully
        self.assertGreater(len(runner.failures), 0)

    def test_phase2_still_works(self):
        cover_path = self.cover_dir / "test_cover.png"
        secret_path = self.secret_dir / "test_secret.png"
        stego_path = self.root / "test_stego.png"

        cover = np.random.default_rng(100).integers(0, 256, size=(64, 64, 3), dtype=np.uint8)
        secret = np.arange(4 * 4 * 3, dtype=np.uint8).reshape(4, 4, 3)
        Image.fromarray(cover).save(cover_path)
        Image.fromarray(secret).save(secret_path)

        result = embed_image(cover_path, secret_path, stego_path)
        self.assertTrue(stego_path.exists())
        self.assertIn("output_path", result)

    def test_phase3_still_works(self):
        cover_path = self.root / "p3_cover.png"
        secret_path = self.root / "p3_secret.png"
        stego_path = self.root / "p3_stego.png"

        cover = np.random.default_rng(101).integers(0, 256, size=(64, 64, 3), dtype=np.uint8)
        secret = np.arange(4 * 4 * 3, dtype=np.uint8).reshape(4, 4, 3)
        Image.fromarray(cover).save(cover_path)
        Image.fromarray(secret).save(secret_path)
        embed_image(cover_path, secret_path, stego_path)

        metrics = evaluate_steganography(cover_path, stego_path, secret_path)
        self.assertIn("mse", metrics)
        self.assertIn("psnr", metrics)
        self.assertIn("ssim", metrics)

    def test_phase5_still_works(self):
        cover_path = self.root / "p5_cover.png"
        cover = np.random.default_rng(102).integers(0, 256, size=(64, 64, 3), dtype=np.uint8)
        Image.fromarray(cover).save(cover_path)

        result = analyze_image(str(cover_path))
        self.assertIn("confidence", result)
        self.assertIn("analysis", result)

    def test_43_feature_schema_remains_unchanged(self):
        from feature_extraction.feature_extractor import FEATURE_SCHEMA

        self.assertEqual(len(FEATURE_SCHEMA), 43)

    def test_experiment_runner_creates_output_directories(self):
        runner = ExperimentRunner(self.cover_dir, self.secret_dir, self.output_dir)

        self.assertTrue(runner.stego_dir.exists())
        self.assertTrue(runner.recovered_dir.exists())
        self.assertTrue(runner.results_dir.exists())


if __name__ == "__main__":
    unittest.main()
