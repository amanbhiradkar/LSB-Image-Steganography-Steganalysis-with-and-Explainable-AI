"""Final application validation tests for the steganography app."""

import csv
import hashlib
import tempfile
import unittest
from pathlib import Path

import numpy as np
from PIL import Image

import main
from comparative_analysis.comparison_engine import ComparisonEngine
from experiments.runner import ExperimentRunner
from image_detector import analyze_image
from security_evaluation.security_evaluator import SecurityEvaluator
from steganography import (
    calculate_capacity_percentage,
    calculate_hiding_capacity,
    calculate_mse,
    calculate_psnr,
    calculate_ssim,
    embed_image,
    evaluate_steganography,
    extract_image,
)
from steganography.lsb import calculate_capacity


class FinalApplicationValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.cover_path = self.root / "cover.png"
        self.secret_path = self.root / "secret.png"
        self.stego_path = self.root / "stego.png"
        self.recovered_path = self.root / "recovered.png"

        cover_pixels = np.random.default_rng(7).integers(
            0, 256, size=(128, 128, 3), dtype=np.uint8
        )
        Image.fromarray(cover_pixels, mode="RGB").save(self.cover_path)

        secret_pixels = np.random.default_rng(11).integers(
            0, 256, size=(32, 32, 3), dtype=np.uint8
        )
        Image.fromarray(secret_pixels, mode="RGB").save(self.secret_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_application_imports(self):
        self.assertTrue(hasattr(main, "main"))
        self.assertTrue(callable(main.main))

    def test_core_module_imports(self):
        import steganography
        import experiments
        import comparative_analysis
        import security_evaluation

        self.assertTrue(hasattr(steganography, "embed_image"))
        self.assertTrue(hasattr(experiments, "ExperimentRunner"))
        self.assertTrue(hasattr(comparative_analysis, "ComparisonEngine"))
        self.assertTrue(hasattr(security_evaluation, "SecurityEvaluator"))

    def test_lsb_embedding_roundtrip(self):
        embed_image(self.cover_path, self.secret_path, self.stego_path)
        self.assertTrue(self.stego_path.exists())

        result = extract_image(self.stego_path, self.recovered_path)
        self.assertTrue(self.recovered_path.exists())
        self.assertEqual(result["width"], 32)
        self.assertEqual(result["height"], 32)

        recovered_hash = hashlib.sha256(self.recovered_path.read_bytes()).hexdigest()
        original_hash = hashlib.sha256(self.secret_path.read_bytes()).hexdigest()
        self.assertEqual(recovered_hash, original_hash)

    def test_recovered_secret_verification(self):
        embed_image(self.cover_path, self.secret_path, self.stego_path)
        extract_image(self.stego_path, self.recovered_path)

        original = np.asarray(Image.open(self.secret_path))
        recovered = np.asarray(Image.open(self.recovered_path))
        self.assertEqual(original.shape, recovered.shape)
        self.assertTrue(np.array_equal(original, recovered))

    def test_metrics_and_capacity(self):
        embed_image(self.cover_path, self.secret_path, self.stego_path)

        capacity = calculate_capacity(self.cover_path)
        self.assertGreater(capacity["capacity_bytes"], 0)
        self.assertGreater(capacity["capacity_kb"], 0)

        metrics = evaluate_steganography(self.cover_path, self.stego_path, self.secret_path)
        self.assertIn("mse", metrics)
        self.assertIn("psnr", metrics)
        self.assertIn("ssim", metrics)
        self.assertIn("payload_bytes", metrics)
        self.assertIn("capacity_bytes", metrics)
        self.assertIn("capacity_percentage", metrics)

        self.assertGreaterEqual(metrics["mse"], 0.0)
        self.assertGreaterEqual(metrics["ssim"], -1.0)
        self.assertLessEqual(metrics["ssim"], 1.0)
        self.assertGreater(metrics["capacity_percentage"], 0.0)

    def test_steganalysis_integration(self):
        embed_image(self.cover_path, self.secret_path, self.stego_path)
        cover = analyze_image(str(self.cover_path))
        stego = analyze_image(str(self.stego_path))

        self.assertIn("confidence", cover)
        self.assertIn("analysis", cover)
        self.assertIn("confidence", stego)
        self.assertIn("analysis", stego)
        self.assertIn("lsb_entropy", stego["analysis"])
        self.assertIn("histogram_anomaly_score", stego["analysis"])

    def test_corrupted_input_handling(self):
        embed_image(self.cover_path, self.secret_path, self.stego_path)

        corrupted = self.root / "corrupted.png"
        payload = bytearray(self.stego_path.read_bytes())
        if len(payload) > 32:
            payload[32:48] = b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        corrupted.write_bytes(payload)

        with self.assertRaises(ValueError):
            extract_image(corrupted, self.root / "corrupt_out.png")

    def test_invalid_input_handling(self):
        missing_cover = self.root / "missing_cover.png"
        with self.assertRaises(ValueError):
            embed_image(missing_cover, self.secret_path, self.root / "out.png")

        invalid_secret = self.root / "invalid_secret.txt"
        invalid_secret.write_text("not an image", encoding="utf-8")
        with self.assertRaises(ValueError):
            embed_image(self.cover_path, invalid_secret, self.root / "invalid_out.png")

    def test_phase6_experiment_integration(self):
        cover_dir = self.root / "covers"
        secret_dir = self.root / "secrets"
        cover_dir.mkdir()
        secret_dir.mkdir()

        Image.fromarray(np.random.default_rng(3).integers(0, 256, size=(96, 96, 3), dtype=np.uint8), mode="RGB").save(cover_dir / "cover_a.png")
        Image.fromarray(np.random.default_rng(4).integers(0, 256, size=(32, 32, 3), dtype=np.uint8), mode="RGB").save(secret_dir / "secret_a.png")

        runner = ExperimentRunner(cover_dir, secret_dir, self.root / "experiment_out")
        successful, failed = runner.run()
        self.assertGreater(successful, 0)
        self.assertGreaterEqual(len(runner.results), 1)

        csv_path = runner.save_results()
        self.assertTrue(csv_path.exists())
        with csv_path.open("r", newline="", encoding="utf-8") as handle:
            rows = list(csv.DictReader(handle))
        self.assertGreater(len(rows), 0)

    def test_phase7_comparative_analysis_integration(self):
        cover_dir = self.root / "compare_covers"
        secret_dir = self.root / "compare_secrets"
        cover_dir.mkdir()
        secret_dir.mkdir()

        Image.fromarray(np.random.default_rng(5).integers(0, 256, size=(96, 96, 3), dtype=np.uint8), mode="RGB").save(cover_dir / "cover_cmp.png")
        Image.fromarray(np.random.default_rng(6).integers(0, 256, size=(20, 20, 3), dtype=np.uint8), mode="RGB").save(secret_dir / "secret_cmp.png")

        engine = ComparisonEngine(cover_dir, secret_dir, self.root / "compare_out")
        successful, failed = engine.run()
        self.assertGreater(successful, 0)
        self.assertTrue(engine.results)

        csv_path = self.root / "compare_out" / "results" / "comparison_results.csv"
        if csv_path.exists():
            with csv_path.open("r", newline="", encoding="utf-8") as handle:
                rows = list(csv.DictReader(handle))
            self.assertGreater(len(rows), 0)

    def test_phase8_security_evaluation_integration(self):
        evaluator = SecurityEvaluator(self.root / "security_out")
        result = evaluator.test_normal_embedding_extraction(self.cover_path, self.secret_path)
        self.assertIn("security_status", result)
        self.assertTrue(result["security_status"] in {"passed", "failed"})

        corrupted = evaluator.test_corrupted_stego_rejection(self.cover_path, self.secret_path)
        self.assertIn("security_status", corrupted)
        self.assertTrue(corrupted["security_status"] in {"passed", "failed"})

    def test_csv_generation_and_regression_compatibility(self):
        embed_image(self.cover_path, self.secret_path, self.stego_path)
        metrics = evaluate_steganography(self.cover_path, self.stego_path, self.secret_path)

        csv_path = self.root / "final_metrics.csv"
        with csv_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=["mse", "psnr", "ssim", "capacity_bytes"])
            writer.writeheader()
            writer.writerow({
                "mse": metrics["mse"],
                "psnr": metrics["psnr"],
                "ssim": metrics["ssim"],
                "capacity_bytes": metrics["capacity_bytes"],
            })

        self.assertTrue(csv_path.exists())
        with csv_path.open("r", encoding="utf-8") as handle:
            rows = list(csv.DictReader(handle))
        self.assertEqual(len(rows), 1)
        self.assertGreater(float(rows[0]["capacity_bytes"]), 0.0)

        image_dupe = self.root / "dupe_cover.png"
        Image.fromarray(np.asarray(Image.open(self.cover_path)), mode="RGB").save(image_dupe)
        self.assertEqual(calculate_mse(self.cover_path, image_dupe), 0.0)
        self.assertEqual(calculate_psnr(self.cover_path, image_dupe), float("inf"))
        self.assertAlmostEqual(calculate_ssim(self.cover_path, image_dupe), 1.0, places=6)


if __name__ == "__main__":
    unittest.main()
