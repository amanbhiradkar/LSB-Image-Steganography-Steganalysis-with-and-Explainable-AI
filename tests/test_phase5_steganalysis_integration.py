"""Phase 5 tests for steganalysis integration with LSB steganography."""

import tempfile
import unittest
from pathlib import Path

import numpy as np
from PIL import Image

from image_detector import analyze_image
from steganography.lsb import embed_image, extract_image
from steganography.metrics import evaluate_steganography


class Phase5SteganalysisIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.cover_path = self.root / "cover.png"
        self.secret_path = self.root / "secret.png"
        self.stego_path = self.root / "stego.png"

        cover = np.random.default_rng(42).integers(
            0, 256, size=(128, 128, 3), dtype=np.uint8
        )
        secret = np.arange(8 * 8 * 3, dtype=np.uint8).reshape(8, 8, 3)
        Image.fromarray(cover).save(self.cover_path)
        Image.fromarray(secret).save(self.secret_path)
        embed_image(self.cover_path, self.secret_path, self.stego_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_existing_detector_still_works(self):
        result = analyze_image(self.cover_path)
        self.assertIn("steganography_detected", result)
        self.assertIn("confidence", result)
        self.assertIn("analysis", result)
        self.assertIn("lsb_zero_percentage", result["analysis"])
        self.assertIn("lsb_one_percentage", result["analysis"])
        self.assertIn("lsb_entropy", result["analysis"])
        self.assertIn("histogram_anomaly_score", result["analysis"])

    def test_cover_image_can_be_analyzed(self):
        result = analyze_image(self.cover_path)
        self.assertIsInstance(result["confidence"], (int, float))
        self.assertIsInstance(result["analysis"]["lsb_zero_percentage"], (int, float))
        self.assertIsInstance(result["analysis"]["lsb_one_percentage"], (int, float))
        self.assertIsInstance(result["analysis"]["lsb_entropy"], (int, float))
        self.assertIsInstance(result["analysis"]["histogram_anomaly_score"], (int, float))

    def test_generated_stego_image_can_be_analyzed(self):
        result = analyze_image(self.stego_path)
        self.assertIsInstance(result["confidence"], (int, float))
        self.assertIsInstance(result["analysis"]["lsb_zero_percentage"], (int, float))
        self.assertIsInstance(result["analysis"]["lsb_one_percentage"], (int, float))
        self.assertIsInstance(result["analysis"]["lsb_entropy"], (int, float))
        self.assertIsInstance(result["analysis"]["histogram_anomaly_score"], (int, float))

    def test_detector_output_uses_real_values(self):
        cover_result = analyze_image(self.cover_path)
        stego_result = analyze_image(self.stego_path)

        self.assertNotEqual(cover_result["analysis"]["lsb_zero_percentage"], 0)
        self.assertNotEqual(stego_result["analysis"]["lsb_zero_percentage"], 0)
        self.assertNotEqual(cover_result["analysis"]["lsb_entropy"], 0)
        self.assertNotEqual(stego_result["analysis"]["lsb_entropy"], 0)

    def test_cover_vs_stego_comparison_uses_real_values(self):
        cover_result = analyze_image(self.cover_path)
        stego_result = analyze_image(self.stego_path)

        cover_lsb0 = cover_result["analysis"]["lsb_zero_percentage"]
        stego_lsb0 = stego_result["analysis"]["lsb_zero_percentage"]
        diff_lsb0 = stego_lsb0 - cover_lsb0

        self.assertIsInstance(diff_lsb0, float)
        self.assertNotEqual(diff_lsb0, 0)

    def test_invalid_image_handling(self):
        invalid_path = self.root / "invalid.png"
        invalid_path.write_text("not an image", encoding="utf-8")

        result = analyze_image(str(invalid_path))
        self.assertFalse(result["steganography_detected"])
        self.assertEqual(result["confidence"], 0.0)
        self.assertIn("failed", result["message"].lower())

    def test_phase2_embedding_still_works(self):
        test_cover = self.root / "test_cover.png"
        test_secret = self.root / "test_secret.png"
        test_stego = self.root / "test_stego.png"

        cover = np.random.default_rng(99).integers(0, 256, size=(64, 64, 3), dtype=np.uint8)
        secret = np.arange(4 * 4 * 3, dtype=np.uint8).reshape(4, 4, 3)
        Image.fromarray(cover).save(test_cover)
        Image.fromarray(secret).save(test_secret)

        result = embed_image(test_cover, test_secret, test_stego)
        self.assertTrue(test_stego.exists())
        self.assertIn("output_path", result)
        self.assertEqual(result["output_path"], str(test_stego))

    def test_phase3_metrics_still_work(self):
        metrics = evaluate_steganography(
            self.cover_path,
            self.stego_path,
            self.secret_path,
        )
        self.assertIn("mse", metrics)
        self.assertIn("psnr", metrics)
        self.assertIn("ssim", metrics)
        self.assertIn("capacity_bits", metrics)
        self.assertIn("payload_bytes", metrics)
        self.assertIn("capacity_percentage", metrics)

    def test_detector_preserves_43_feature_schema_compatibility(self):
        from feature_extraction.feature_extractor import FEATURE_SCHEMA, extract_features

        result = analyze_image(self.stego_path)
        feature_data = extract_features(result)

        self.assertEqual(len(FEATURE_SCHEMA), 43)
        self.assertEqual(len(feature_data["features"]), 43)
        self.assertEqual(feature_data["feature_names"], FEATURE_SCHEMA)

    def test_extraction_still_works_after_analysis(self):
        analyze_image(self.stego_path)
        recovered_path = self.root / "recovered.png"
        result = extract_image(self.stego_path, recovered_path)

        self.assertTrue(recovered_path.exists())
        self.assertIn("output_path", result)
        self.assertIn("payload_sha256", result)


if __name__ == "__main__":
    unittest.main()
