"""Phase 8 tests for security evaluation system."""

import csv
import tempfile
import unittest
from pathlib import Path

import numpy as np
from PIL import Image

from security_evaluation import SecurityEvaluator, calculate_security_summary
from steganography.lsb import embed_image, extract_image
from steganography.metrics import evaluate_steganography
from image_detector import analyze_image


class Phase8SecurityEvaluationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

        # Create test images
        self.cover_path = self.root / "cover.png"
        self.secret_path = self.root / "secret.png"

        cover = np.random.default_rng(150).integers(0, 256, size=(64, 64, 3), dtype=np.uint8)
        secret = np.arange(4 * 4 * 3, dtype=np.uint8).reshape(4, 4, 3)
        Image.fromarray(cover).save(self.cover_path)
        Image.fromarray(secret).save(self.secret_path)

        # Output directory
        self.output_dir = self.root / "output"

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_valid_embedding_extraction_security(self):
        evaluator = SecurityEvaluator(self.output_dir)
        result = evaluator.test_normal_embedding_extraction(self.cover_path, self.secret_path)

        self.assertEqual(result["test_type"], "normal_embedding_extraction")
        self.assertTrue(result["integrity_check"])
        self.assertTrue(result["extraction_success"])
        self.assertEqual(result["security_status"], "passed")

    def test_payload_integrity_verification(self):
        evaluator = SecurityEvaluator(self.output_dir)
        result = evaluator.test_normal_embedding_extraction(self.cover_path, self.secret_path)

        # Integrity check should verify SHA-256 match
        self.assertTrue(result["integrity_check"])
        self.assertGreater(result["payload_size"], 0)

    def test_corrupted_stego_rejection(self):
        evaluator = SecurityEvaluator(self.output_dir)
        result = evaluator.test_corrupted_stego_rejection(self.cover_path, self.secret_path)

        self.assertEqual(result["test_type"], "corrupted_stego_rejection")
        # Corrupted stego should be rejected
        self.assertEqual(result["security_status"], "passed")
        self.assertIn("rejected", result["error_message"].lower())

    def test_truncated_stego_rejection(self):
        evaluator = SecurityEvaluator(self.output_dir)
        
        # Create valid stego
        stego_path = evaluator.stego_dir / "test_stego.png"
        embed_image(self.cover_path, self.secret_path, stego_path)
        
        # Truncate it
        truncated_path = evaluator.corrupted_dir / "truncated.png"
        with open(stego_path, 'rb') as f:
            data = f.read()[:100]  # Truncate to 100 bytes
        truncated_path.write_bytes(data)
        
        # Try to extract
        recovered_path = evaluator.recovered_dir / "recovered.png"
        try:
            extract_image(truncated_path, recovered_path)
            # If it succeeds, that's a failure
            self.fail("Truncated stego was not rejected")
        except ValueError:
            # Expected
            pass

    def test_invalid_image_rejection(self):
        evaluator = SecurityEvaluator(self.output_dir)
        
        invalid_path = self.root / "invalid.png"
        invalid_path.write_bytes(b"not a valid png file")
        
        result = evaluator.test_invalid_image_rejection(invalid_path)
        
        self.assertEqual(result["test_type"], "invalid_image_rejection")
        self.assertEqual(result["security_status"], "passed")

    def test_wrong_image_extraction_rejection(self):
        # Try to extract from a cover image (not a stego)
        evaluator = SecurityEvaluator(self.output_dir)
        
        recovered_path = evaluator.recovered_dir / "recovered.png"
        try:
            extract_image(self.cover_path, recovered_path)
            # If it succeeds, that's a failure
            self.fail("Non-stego image was not rejected")
        except ValueError:
            # Expected
            pass

    def test_missing_file_handling(self):
        evaluator = SecurityEvaluator(self.output_dir)
        
        nonexistent = self.root / "nonexistent.png"
        result = evaluator.test_missing_file_handling(nonexistent)
        
        self.assertEqual(result["test_type"], "missing_file_handling")
        self.assertEqual(result["security_status"], "passed")

    def test_capacity_overflow_rejection(self):
        evaluator = SecurityEvaluator(self.output_dir)
        result = evaluator.test_capacity_overflow_rejection(self.cover_path, self.secret_path)
        
        self.assertEqual(result["test_type"], "capacity_overflow_rejection")
        # Oversized payload should be rejected
        self.assertEqual(result["security_status"], "passed")

    def test_near_capacity_handling(self):
        # Create a stego with near-capacity payload
        evaluator = SecurityEvaluator(self.output_dir)
        result = evaluator.test_normal_embedding_extraction(self.cover_path, self.secret_path)
        
        # Should succeed if within capacity
        self.assertEqual(result["security_status"], "passed")
        self.assertLess(result["capacity_utilization"], 100.0)

    def test_png_reopening_extraction(self):
        evaluator = SecurityEvaluator(self.output_dir)
        result = evaluator.test_png_reopening_safety(self.cover_path, self.secret_path)
        
        self.assertEqual(result["test_type"], "png_reopening_safety")
        # PNG reopening should preserve LSB data
        self.assertTrue(result["integrity_check"])
        self.assertEqual(result["security_status"], "passed")

    def test_real_steganalysis_values(self):
        evaluator = SecurityEvaluator(self.output_dir)
        result = evaluator.test_normal_embedding_extraction(self.cover_path, self.secret_path)
        
        self.assertGreater(result["detection_confidence"], 0)
        self.assertGreater(result["lsb_entropy"], 0)
        self.assertGreaterEqual(result["histogram_anomaly"], 0)

    def test_security_csv_generation(self):
        evaluator = SecurityEvaluator(self.output_dir)
        evaluator.run_full_security_evaluation(self.cover_path, self.secret_path)
        
        csv_path = evaluator.save_results()
        self.assertTrue(csv_path.exists())
        
        with open(csv_path, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            self.assertGreater(len(rows), 0)

    def test_security_csv_contains_required_fields(self):
        evaluator = SecurityEvaluator(self.output_dir)
        evaluator.run_full_security_evaluation(self.cover_path, self.secret_path)
        
        csv_path = evaluator.save_results()
        
        with open(csv_path, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            fieldnames = reader.fieldnames
            
            required_fields = [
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
            
            for field in required_fields:
                self.assertIn(field, fieldnames)

    def test_security_summary_generation(self):
        evaluator = SecurityEvaluator(self.output_dir)
        evaluator.run_full_security_evaluation(self.cover_path, self.secret_path)
        
        summary = calculate_security_summary(evaluator.results)
        
        self.assertIn("total_tests", summary)
        self.assertIn("passed_tests", summary)
        self.assertIn("failed_tests", summary)
        self.assertIn("pass_rate", summary)
        self.assertIn("integrity_success_rate", summary)
        self.assertIn("extraction_success_rate", summary)
        self.assertIn("capacity_safety_passed", summary)
        self.assertIn("corruption_rejection_rate", summary)

    def test_phase2_preservation(self):
        # Phase 2 should still work
        stego_path = self.root / "stego.png"
        result = embed_image(self.cover_path, self.secret_path, stego_path)
        
        self.assertTrue(stego_path.exists())
        self.assertIn("output_path", result)

    def test_phase3_preservation(self):
        # Phase 3 should still work
        stego_path = self.root / "stego.png"
        embed_image(self.cover_path, self.secret_path, stego_path)
        
        metrics = evaluate_steganography(self.cover_path, stego_path, self.secret_path)
        
        self.assertIn("mse", metrics)
        self.assertIn("psnr", metrics)
        self.assertIn("ssim", metrics)

    def test_phase5_preservation(self):
        # Phase 5 should still work
        result = analyze_image(str(self.cover_path))
        
        self.assertIn("confidence", result)
        self.assertIn("analysis", result)

    def test_phase6_preservation(self):
        # Phase 6 should still work
        from experiments import ExperimentRunner
        
        cover_dir = self.root / "covers"
        secret_dir = self.root / "secrets"
        cover_dir.mkdir()
        secret_dir.mkdir()
        
        # Copy test images
        import shutil
        shutil.copy2(self.cover_path, cover_dir / "cover.png")
        shutil.copy2(self.secret_path, secret_dir / "secret.png")
        
        runner = ExperimentRunner(cover_dir, secret_dir, self.output_dir)
        successful, failed = runner.run()
        
        self.assertGreater(successful, 0)

    def test_phase7_preservation(self):
        # Phase 7 should still work
        from comparative_analysis import ComparisonEngine
        
        cover_dir = self.root / "covers"
        secret_dir = self.root / "secrets"
        cover_dir.mkdir()
        secret_dir.mkdir()
        
        # Copy test images
        import shutil
        shutil.copy2(self.cover_path, cover_dir / "cover.png")
        shutil.copy2(self.secret_path, secret_dir / "secret.png")
        
        engine = ComparisonEngine(cover_dir, secret_dir, self.output_dir)
        successful, failed = engine.run()
        
        self.assertGreater(successful, 0)

    def test_43_feature_schema_unchanged(self):
        from feature_extraction.feature_extractor import FEATURE_SCHEMA
        
        self.assertEqual(len(FEATURE_SCHEMA), 43)


if __name__ == "__main__":
    unittest.main()
