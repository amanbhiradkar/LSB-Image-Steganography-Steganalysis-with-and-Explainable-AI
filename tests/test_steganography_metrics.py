"""Phase 3 metrics and Phase 2 integration tests."""

import hashlib
import tempfile
import unittest
from pathlib import Path

import numpy as np
from PIL import Image

from steganography import (
    calculate_capacity_percentage,
    calculate_hiding_capacity,
    calculate_mse,
    calculate_payload_size,
    calculate_psnr,
    calculate_ssim,
    embed_image,
    evaluate_steganography,
    extract_image,
    serialize_secret_image,
)
from steganography.validation import (
    IMAGE_PAYLOAD_HEADER_SIZE_BYTES,
    CapacityError,
)
from steganography.lsb import _IMAGE_HEADER


class SteganographyMetricsTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.cover_path = self.root / "cover.png"
        cover_pixels = np.arange(96 * 96 * 3, dtype=np.uint8).reshape(96, 96, 3)
        Image.fromarray(cover_pixels, mode="RGB").save(self.cover_path)
        self.identical_path = self.root / "identical.png"
        Image.fromarray(cover_pixels.copy(), mode="RGB").save(self.identical_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def _save_image(self, name, pixels, mode):
        path = self.root / name
        Image.fromarray(pixels, mode=mode).save(path, format="PNG")
        return path

    def _secret(self, name="secret.png", width=6, height=5, mode="RGB"):
        channels = {"L": 1, "LA": 2, "RGB": 3, "RGBA": 4}[mode]
        shape = (height, width) if channels == 1 else (height, width, channels)
        pixels = np.arange(np.prod(shape), dtype=np.uint8).reshape(shape)
        return self._save_image(name, pixels, mode)

    def _embedded_secret(self):
        secret = self._secret()
        stego = self.root / "stego.png"
        recovered = self.root / "recovered.png"
        embedded = embed_image(self.cover_path, secret, stego)
        extracted = extract_image(stego, recovered)
        return secret, stego, recovered, embedded, extracted

    def test_identical_images_have_zero_mse(self):
        self.assertEqual(calculate_mse(self.cover_path, self.identical_path), 0.0)

    def test_modified_images_have_positive_mse(self):
        pixels = np.asarray(Image.open(self.cover_path)).copy()
        pixels[0, 0, 0] ^= 1
        modified = self._save_image("modified.png", pixels, "RGB")
        self.assertGreater(calculate_mse(self.cover_path, modified), 0.0)

    def test_identical_images_have_infinite_psnr(self):
        self.assertEqual(
            calculate_psnr(self.cover_path, self.identical_path),
            float("inf"),
        )

    def test_greater_distortion_decreases_psnr(self):
        original = np.zeros((32, 32, 3), dtype=np.uint8)
        mild = original.copy()
        severe = original.copy()
        mild[0, 0, 0] = 20
        severe[0, 0, 0] = 200
        original_path = self._save_image("psnr_original.png", original, "RGB")
        mild_path = self._save_image("psnr_mild.png", mild, "RGB")
        severe_path = self._save_image("psnr_severe.png", severe, "RGB")
        self.assertGreater(
            calculate_psnr(original_path, mild_path),
            calculate_psnr(original_path, severe_path),
        )

    def test_identical_images_have_ssim_one(self):
        self.assertAlmostEqual(
            calculate_ssim(self.cover_path, self.identical_path),
            1.0,
            places=6,
        )

    def test_modified_images_have_lower_ssim(self):
        pixels = np.asarray(Image.open(self.cover_path)).copy()
        pixels[:, :16] = 0
        modified = self._save_image("ssim_modified.png", pixels, "RGB")
        self.assertLess(calculate_ssim(self.cover_path, modified), 1.0)

    def test_dimension_mismatch_is_rejected(self):
        smaller = self._save_image(
            "smaller.png",
            np.zeros((32, 32, 3), dtype=np.uint8),
            "RGB",
        )
        with self.assertRaisesRegex(ValueError, "matching dimensions and channels"):
            calculate_mse(self.cover_path, smaller)
        with self.assertRaisesRegex(ValueError, "matching dimensions and channels"):
            calculate_ssim(self.cover_path, smaller)

    def test_different_image_modes_are_rejected(self):
        rgb = self._save_image(
            "mode_rgb.png",
            np.zeros((32, 32, 3), dtype=np.uint8),
            "RGB",
        )
        grayscale = self._save_image(
            "mode_grayscale.png",
            np.zeros((32, 32), dtype=np.uint8),
            "L",
        )
        with self.assertRaisesRegex(ValueError, "matching dimensions and channels"):
            calculate_mse(rgb, grayscale)

        palette_image = Image.fromarray(
            np.zeros((32, 32), dtype=np.uint8),
            mode="P",
        )
        palette_path = self.root / "mode_palette.png"
        palette_image.save(palette_path)
        grayscale_path = self._save_image(
            "mode_gray_same_shape.png",
            np.zeros((32, 32), dtype=np.uint8),
            "L",
        )
        with self.assertRaisesRegex(ValueError, "same image mode"):
            calculate_mse(palette_path, grayscale_path)

    def test_grayscale_images_are_supported(self):
        original = self._save_image(
            "gray.png",
            np.arange(32 * 32, dtype=np.uint8).reshape(32, 32),
            "L",
        )
        modified_pixels = np.asarray(Image.open(original)).copy()
        modified_pixels[0, 0] ^= 1
        modified = self._save_image("gray_modified.png", modified_pixels, "L")
        self.assertGreater(calculate_mse(original, modified), 0.0)
        self.assertLess(calculate_ssim(original, modified), 1.0)

    def test_rgb_images_are_supported(self):
        pixels = np.arange(32 * 32 * 3, dtype=np.uint8).reshape(32, 32, 3)
        original = self._save_image("rgb.png", pixels, "RGB")
        self.assertAlmostEqual(calculate_ssim(original, original), 1.0, places=6)

    def test_rgba_images_are_compared_without_alpha_embedding_assumptions(self):
        pixels = np.arange(32 * 32 * 4, dtype=np.uint8).reshape(32, 32, 4)
        original = self._save_image("rgba.png", pixels, "RGBA")
        changed = pixels.copy()
        changed[0, 0, 3] ^= 1
        modified = self._save_image("rgba_modified.png", changed, "RGBA")
        self.assertGreater(calculate_mse(original, modified), 0.0)
        self.assertLess(calculate_ssim(original, modified), 1.0)

    def test_quality_metrics_reject_non_8_bit_and_float_images(self):
        uint16 = np.zeros((16, 16), dtype=np.uint16)
        float_image = np.zeros((16, 16), dtype=np.float32)
        for image in (uint16, float_image):
            with self.subTest(dtype=image.dtype):
                for metric in (calculate_mse, calculate_psnr, calculate_ssim):
                    with self.assertRaisesRegex(ValueError, "support 8-bit unsigned"):
                        metric(image, image.copy())

    def test_theoretical_capacity_uses_exact_bit_count(self):
        pixels = np.zeros((7, 11, 3), dtype=np.uint8)
        cover = self._save_image("capacity_cover.png", pixels, "RGB")
        capacity = calculate_hiding_capacity(cover)
        self.assertEqual(capacity["capacity_bits"], 7 * 11 * 3)
        self.assertEqual(capacity["capacity_bytes"], (7 * 11 * 3) / 8)
        self.assertEqual(capacity["capacity_kb"], (7 * 11 * 3) / 8 / 1024)

    def test_rgba_capacity_excludes_alpha(self):
        rgba = np.zeros((13, 9, 4), dtype=np.uint8)
        cover = self._save_image("rgba_capacity.png", rgba, "RGBA")
        capacity = calculate_hiding_capacity(cover)
        self.assertEqual(capacity["capacity_bits"], 13 * 9 * 3)

    def test_payload_size_includes_exact_phase2_header_and_serialized_png(self):
        self.assertEqual(IMAGE_PAYLOAD_HEADER_SIZE_BYTES, _IMAGE_HEADER.size)
        secret = self._secret()
        serialized, _ = serialize_secret_image(secret)
        payload = calculate_payload_size(secret)
        self.assertEqual(
            payload["payload_bytes"],
            IMAGE_PAYLOAD_HEADER_SIZE_BYTES + len(serialized),
        )
        self.assertEqual(payload["payload_bits"], payload["payload_bytes"] * 8)
        self.assertEqual(payload["payload_kb"], payload["payload_bytes"] / 1024)

    def test_capacity_percentage_matches_actual_framed_bits(self):
        secret = self._secret()
        payload = calculate_payload_size(secret)
        capacity = calculate_hiding_capacity(self.cover_path)
        expected = payload["payload_bits"] / capacity["capacity_bits"] * 100
        actual = calculate_capacity_percentage(self.cover_path, secret)
        self.assertAlmostEqual(actual, expected)
        self.assertGreaterEqual(actual, 0.0)
        self.assertLessEqual(actual, 100.0)

    def test_larger_secret_image_uses_more_capacity(self):
        small = self._secret("small.png", width=4, height=4)
        large = self._secret("large.png", width=32, height=32)
        self.assertGreater(
            calculate_payload_size(large)["payload_bits"],
            calculate_payload_size(small)["payload_bits"],
        )
        self.assertGreater(
            calculate_capacity_percentage(self.cover_path, large),
            calculate_capacity_percentage(self.cover_path, small),
        )

    def test_capacity_percentage_rejects_overflow(self):
        too_large = self._secret("too_large.png", width=1024, height=1024)
        with self.assertRaises(CapacityError):
            calculate_capacity_percentage(self.cover_path, too_large)

    def test_invalid_image_is_rejected(self):
        invalid = self.root / "invalid.png"
        invalid.write_text("not an image", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "could not be opened"):
            calculate_mse(invalid, invalid)

    def test_missing_image_is_rejected(self):
        missing = self.root / "missing.png"
        with self.assertRaisesRegex(ValueError, "does not exist"):
            calculate_mse(missing, self.cover_path)

    def test_complete_evaluation_returns_all_required_values(self):
        secret, stego, _, _, _ = self._embedded_secret()
        result = evaluate_steganography(self.cover_path, stego, secret)
        self.assertEqual(
            set(result),
            {
                "mse",
                "psnr",
                "ssim",
                "capacity_bits",
                "capacity_bytes",
                "capacity_kb",
                "payload_bits",
                "payload_bytes",
                "payload_kb",
                "capacity_percentage",
            },
        )
        self.assertGreater(result["mse"], 0.0)
        self.assertGreater(result["psnr"], 0.0)
        self.assertLessEqual(result["ssim"], 1.0)
        self.assertAlmostEqual(
            result["capacity_percentage"],
            result["payload_bits"] / result["capacity_bits"] * 100,
        )

    def test_phase2_embedding_and_extraction_still_work_exactly(self):
        secret, _, recovered, _, _ = self._embedded_secret()
        serialized_secret, _ = serialize_secret_image(secret)
        self.assertEqual(recovered.read_bytes(), serialized_secret)

    def test_recovered_secret_is_valid_and_metadata_matches(self):
        secret, _, recovered, _, extracted = self._embedded_secret()
        with Image.open(secret) as source, Image.open(recovered) as result:
            self.assertEqual(result.size, source.size)
            self.assertEqual(result.mode, source.mode)
            self.assertEqual(result.format, "PNG")
            self.assertEqual(extracted["width"], source.width)
            self.assertEqual(extracted["height"], source.height)

    def test_original_cover_is_unchanged(self):
        original_bytes = self.cover_path.read_bytes()
        self._embedded_secret()
        self.assertEqual(self.cover_path.read_bytes(), original_bytes)

    def test_phase2_integrity_protection_still_detects_corruption(self):
        _, stego, _, _, _ = self._embedded_secret()
        with Image.open(stego) as image:
            pixels = np.array(image)
        pixels.reshape(-1)[IMAGE_PAYLOAD_HEADER_SIZE_BYTES * 8] ^= 1
        Image.fromarray(pixels, mode="RGB").save(stego)
        with self.assertRaisesRegex(ValueError, "Payload integrity check failed"):
            extract_image(stego, self.root / "corrupt_recovered.png")


if __name__ == "__main__":
    unittest.main()
