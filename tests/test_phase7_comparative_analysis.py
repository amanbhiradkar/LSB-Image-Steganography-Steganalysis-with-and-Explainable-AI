"""Phase 7 tests for comparative analysis system."""

import csv
import io
import tempfile
import unittest
from pathlib import Path

import numpy as np
from PIL import Image

from comparative_analysis import ComparisonEngine, calculate_comparison_summary, BaselineLSB
from image_detector import analyze_image
from steganography.lsb import embed_image, extract_image
from steganography.metrics import evaluate_steganography


class Phase7ComparativeAnalysisTests(unittest.TestCase):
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
        for i in range(2):
            cover_path = self.cover_dir / f"cover_{i}.png"
            cover = np.random.default_rng(70 + i).integers(
                0, 256, size=(64, 64, 3), dtype=np.uint8
            )
            Image.fromarray(cover).save(cover_path)

        # Create test secret images
        for i in range(2):
            secret_path = self.secret_dir / f"secret_{i}.png"
            secret = np.arange(4 * 4 * 3, dtype=np.uint8).reshape(4, 4, 3)
            Image.fromarray(secret).save(secret_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_proposed_lsb_comparison_works(self):
        engine = ComparisonEngine(self.cover_dir, self.secret_dir, self.output_dir)
        successful, failed = engine.run()

        self.assertGreater(successful, 0)
        proposed_results = [r for r in engine.results if r["method"] == "proposed_lsb"]
        self.assertGreater(len(proposed_results), 0)

    def test_baseline_method_actually_embeds(self):
        cover_path = self.cover_dir / "test_cover.png"
        secret_path = self.secret_dir / "test_secret.png"
        output_path = self.root / "test_stego.png"

        cover = np.random.default_rng(80).integers(0, 256, size=(64, 64, 3), dtype=np.uint8)
        secret = np.arange(4 * 4 * 3, dtype=np.uint8).reshape(4, 4, 3)
        Image.fromarray(cover).save(cover_path)
        Image.fromarray(secret).save(secret_path)

        result = BaselineLSB.embed(cover_path, secret_path, output_path)
        self.assertTrue(output_path.exists())
        self.assertIn("output_path", result)
        self.assertGreater(result["payload_size"], 0)

    def test_baseline_method_actually_extracts(self):
        cover_path = self.root / "test_cover.png"
        secret_path = self.secret_dir / "test_secret.png"
        stego_path = self.root / "test_stego.png"

        cover = np.random.default_rng(81).integers(0, 256, size=(64, 64, 3), dtype=np.uint8)
        secret = np.arange(4 * 4 * 3, dtype=np.uint8).reshape(4, 4, 3)
        Image.fromarray(cover).save(cover_path)
        Image.fromarray(secret).save(secret_path)

        BaselineLSB.embed(cover_path, secret_path, stego_path)
        extract_result = BaselineLSB.extract(stego_path)

        self.assertIn("payload", extract_result)
        # Verify extracted payload matches original secret PNG bytes
        with open(secret_path, 'rb') as f:
            original_bytes = f.read()
        self.assertEqual(extract_result["payload"], original_bytes)

    def test_real_metrics_are_calculated(self):
        engine = ComparisonEngine(self.cover_dir, self.secret_dir, self.output_dir)
        successful, failed = engine.run()

        for result in engine.results:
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

    def test_extraction_is_verified(self):
        engine = ComparisonEngine(self.cover_dir, self.secret_dir, self.output_dir)
        successful, failed = engine.run()

        for result in engine.results:
            self.assertIn("extraction_success", result)
            self.assertTrue(result["extraction_success"])

    def test_comparison_results_are_generated(self):
        engine = ComparisonEngine(self.cover_dir, self.secret_dir, self.output_dir)
        successful, failed = engine.run()

        self.assertGreater(len(engine.results), 0)

        # Verify both methods are present
        methods = set(r["method"] for r in engine.results)
        self.assertIn("proposed_lsb", methods)
        self.assertIn("baseline_lsb", methods)

    def test_csv_is_generated(self):
        engine = ComparisonEngine(self.cover_dir, self.secret_dir, self.output_dir)
        successful, failed = engine.run()

        csv_path = engine.save_results()
        self.assertTrue(csv_path.exists())

        with open(csv_path, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            self.assertEqual(len(rows), successful)

    def test_csv_contains_required_fields(self):
        engine = ComparisonEngine(self.cover_dir, self.secret_dir, self.output_dir)
        successful, failed = engine.run()

        csv_path = engine.save_results()

        with open(csv_path, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            fieldnames = reader.fieldnames

            required_fields = [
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
            ]

            for field in required_fields:
                self.assertIn(field, fieldnames)

    def test_summary_statistics_use_actual_results(self):
        engine = ComparisonEngine(self.cover_dir, self.secret_dir, self.output_dir)
        successful, failed = engine.run()

        summary = calculate_comparison_summary(engine.results)

        self.assertIn("proposed_lsb", summary)
        self.assertIn("baseline_lsb", summary)
        self.assertIn("differences", summary)

        proposed = summary["proposed_lsb"]
        baseline = summary["baseline_lsb"]

        self.assertGreater(proposed["total_experiments"], 0)
        self.assertGreater(baseline["total_experiments"], 0)
        self.assertGreater(proposed["average_mse"], 0)
        self.assertGreater(baseline["average_mse"], 0)

    def test_comparison_differences_use_actual_values(self):
        engine = ComparisonEngine(self.cover_dir, self.secret_dir, self.output_dir)
        successful, failed = engine.run()

        summary = calculate_comparison_summary(engine.results)
        diffs = summary["differences"]

        self.assertIn("psnr_difference", diffs)
        self.assertIn("ssim_difference", diffs)
        self.assertIn("mse_difference", diffs)
        self.assertIn("capacity_difference", diffs)
        self.assertIn("capacity_utilization_difference", diffs)
        self.assertIn("detection_confidence_difference", diffs)

        # Verify differences are calculated from actual values
        self.assertIsInstance(diffs["psnr_difference"], float)
        self.assertIsInstance(diffs["ssim_difference"], float)
        self.assertIsInstance(diffs["mse_difference"], float)

    def test_empty_input_handling(self):
        empty_dir = self.root / "empty"
        empty_dir.mkdir()

        engine = ComparisonEngine(empty_dir, self.secret_dir, self.output_dir)

        with self.assertRaises(ValueError):
            engine.run()

    def test_invalid_image_handling(self):
        # Create a corrupted PNG file
        corrupted_file = self.cover_dir / "corrupted.png"
        corrupted_file.write_bytes(b"not a valid png file")

        engine = ComparisonEngine(self.cover_dir, self.secret_dir, self.output_dir)
        successful, failed = engine.run()

        # Should process valid images and handle corrupted one
        self.assertGreater(successful, 0)
        self.assertGreater(len(engine.failures), 0)

    def test_insufficient_capacity_handling(self):
        # Create a very small cover image
        small_cover = self.cover_dir / "small.png"
        Image.fromarray(np.zeros((8, 8, 3), dtype=np.uint8)).save(small_cover)

        # Create a large secret image
        large_secret = self.secret_dir / "large.png"
        large = np.random.default_rng(99).integers(0, 256, size=(64, 64, 3), dtype=np.uint8)
        Image.fromarray(large).save(large_secret)

        engine = ComparisonEngine(self.cover_dir, self.secret_dir, self.output_dir)
        successful, failed = engine.run()

        # Should handle capacity errors gracefully
        self.assertGreater(len(engine.failures), 0)

    def test_phase2_remains_functional(self):
        cover_path = self.root / "p2_cover.png"
        secret_path = self.root / "p2_secret.png"
        stego_path = self.root / "p2_stego.png"

        cover = np.random.default_rng(110).integers(0, 256, size=(64, 64, 3), dtype=np.uint8)
        secret = np.arange(4 * 4 * 3, dtype=np.uint8).reshape(4, 4, 3)
        Image.fromarray(cover).save(cover_path)
        Image.fromarray(secret).save(secret_path)

        result = embed_image(cover_path, secret_path, stego_path)
        self.assertTrue(stego_path.exists())
        self.assertIn("output_path", result)

    def test_phase3_remains_functional(self):
        cover_path = self.root / "p3_cover.png"
        secret_path = self.root / "p3_secret.png"
        stego_path = self.root / "p3_stego.png"

        cover = np.random.default_rng(111).integers(0, 256, size=(64, 64, 3), dtype=np.uint8)
        secret = np.arange(4 * 4 * 3, dtype=np.uint8).reshape(4, 4, 3)
        Image.fromarray(cover).save(cover_path)
        Image.fromarray(secret).save(secret_path)
        embed_image(cover_path, secret_path, stego_path)

        metrics = evaluate_steganography(cover_path, stego_path, secret_path)
        self.assertIn("mse", metrics)
        self.assertIn("psnr", metrics)
        self.assertIn("ssim", metrics)

    def test_phase5_remains_functional(self):
        cover_path = self.root / "p5_cover.png"
        cover = np.random.default_rng(112).integers(0, 256, size=(64, 64, 3), dtype=np.uint8)
        Image.fromarray(cover).save(cover_path)

        result = analyze_image(str(cover_path))
        self.assertIn("confidence", result)
        self.assertIn("analysis", result)

    def test_phase6_remains_functional(self):
        from experiments import ExperimentRunner

        runner = ExperimentRunner(self.cover_dir, self.secret_dir, self.output_dir)
        successful, failed = runner.run()

        self.assertGreater(successful, 0)

    def test_43_feature_schema_remains_unchanged(self):
        from feature_extraction.feature_extractor import FEATURE_SCHEMA

        self.assertEqual(len(FEATURE_SCHEMA), 43)


if __name__ == "__main__":
    unittest.main()
