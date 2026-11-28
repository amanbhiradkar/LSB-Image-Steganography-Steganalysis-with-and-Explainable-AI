"""Focused tests for byte-exact image LSB steganography and image metrics."""

import hashlib
import tempfile
import unittest
from pathlib import Path

import numpy as np
from PIL import Image

from steganography.lsb import (
    calculate_capacity,
    check_capacity,
    embed_data,
    embed_image,
    extract_data,
    extract_image,
    serialize_secret_image,
)
from steganography.metrics import calculate_mse, calculate_psnr, calculate_ssim
from steganography.validation import (
    CapacityError,
    payload_size_bytes,
    validate_payload_size,
)


class LSBSteganographyTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.cover_path = self.root / "cover.png"
        pixels = np.random.default_rng(8).integers(
            0, 256, size=(64, 64, 3), dtype=np.uint8
        )
        Image.fromarray(pixels).save(self.cover_path)
        self.original_bytes = self.cover_path.read_bytes()
        self.original_pixels = np.asarray(Image.open(self.cover_path)).copy()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_capacity_calculation(self):
        capacity = calculate_capacity(self.cover_path)
        self.assertEqual(capacity["capacity_bits"], 64 * 64 * 3)
        self.assertEqual(capacity["capacity_bytes"], (64 * 64 * 3) // 8 - 49)
        self.assertGreater(capacity["capacity_kb"], 0)

    def test_capacity_excludes_alpha_channel(self):
        rgba_path = self.root / "rgba.png"
        Image.fromarray(
            np.zeros((20, 20, 4), dtype=np.uint8), mode="RGBA"
        ).save(rgba_path)
        self.assertEqual(calculate_capacity(rgba_path)["capacity_bits"], 20 * 20 * 3)

    def test_text_embedding_and_exact_extraction(self):
        secret = "LSB payload: exact Unicode recovery ✓"
        output = self.root / "text_stego.png"
        embed_data(self.cover_path, secret, output)
        self.assertEqual(extract_data(output), secret.encode("utf-8"))

    def test_binary_embedding_and_exact_extraction(self):
        secret = bytes(range(256)) + b"\x00\xff\x81"
        output = self.root / "binary_stego.png"
        embed_data(self.cover_path, secret, output)
        self.assertEqual(extract_data(output), secret)

    def test_insufficient_capacity_is_rejected_before_output(self):
        small = self.root / "small.png"
        Image.fromarray(np.zeros((8, 8, 3), dtype=np.uint8)).save(small)
        output = self.root / "too_large.png"
        with self.assertRaisesRegex(ValueError, "Payload exceeds available embedding capacity"):
            embed_data(small, b"x" * 100, output)
        self.assertFalse(output.exists())

    def test_invalid_image_is_reported(self):
        invalid = self.root / "not_image.png"
        invalid.write_text("not an image", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Cover image could not be opened"):
            calculate_capacity(invalid)

    def test_non_stego_image_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "No valid LSB payload header"):
            extract_data(self.cover_path)

    def test_corrupted_payload_fails_integrity_validation(self):
        output = self.root / "stego.png"
        embed_data(self.cover_path, b"integrity test", output)
        with Image.open(output) as image:
            pixels = np.array(image)
        pixels.reshape(-1)[49 * 8] ^= 1
        Image.fromarray(pixels).save(output)
        with self.assertRaisesRegex(ValueError, "Payload integrity check failed"):
            extract_data(output)

    def test_mse_calculation(self):
        original = np.zeros((2, 2), dtype=np.uint8)
        modified = original.copy()
        modified[0, 0] = 2
        self.assertEqual(calculate_mse(original, modified), 1.0)

    def test_psnr_calculation(self):
        original = np.zeros((2, 2), dtype=np.uint8)
        modified = original.copy()
        modified[0, 0] = 2
        self.assertAlmostEqual(calculate_psnr(original, modified), 10 * np.log10(255**2))

    def test_ssim_calculation(self):
        original = np.zeros((16, 16, 3), dtype=np.uint8)
        modified = original.copy()
        modified[0, 0] = 1
        score = calculate_ssim(original, modified)
        self.assertIsInstance(score, float)
        self.assertGreaterEqual(score, -1.0)
        self.assertLessEqual(score, 1.0)

    def test_identical_image_psnr_is_infinite(self):
        self.assertEqual(calculate_psnr(self.cover_path, self.cover_path), float("inf"))

    def test_payload_size_validation(self):
        self.assertEqual(payload_size_bytes("abc"), 3)
        capacity = {"capacity_bytes": 3, "raw_capacity_bytes": 52}
        validate_payload_size(3, capacity)
        with self.assertRaisesRegex(ValueError, "Payload exceeds available embedding capacity"):
            validate_payload_size(4, capacity)

    def test_dimensions_and_source_cover_are_preserved(self):
        output = self.root / "preserved_stego.png"
        embed_data(self.cover_path, b"preservation test", output)
        with Image.open(output) as stego:
            self.assertEqual(stego.size, (64, 64))
        self.assertEqual(self.cover_path.read_bytes(), self.original_bytes)
        self.assertTrue(np.array_equal(np.asarray(Image.open(self.cover_path)), self.original_pixels))

    def test_alpha_values_are_preserved(self):
        rgba_path = self.root / "cover_rgba.png"
        rgba = np.random.default_rng(2).integers(0, 256, size=(64, 64, 4), dtype=np.uint8)
        Image.fromarray(rgba, mode="RGBA").save(rgba_path)
        output = self.root / "rgba_stego.png"
        embed_data(rgba_path, b"alpha stays intact", output)
        with Image.open(output) as stego:
            stego_array = np.asarray(stego)
        self.assertTrue(np.array_equal(rgba[..., 3], stego_array[..., 3]))
        self.assertEqual(extract_data(output), b"alpha stays intact")

    def _make_secret(self, name="secret.png", size=(6, 5), mode="RGBA"):
        secret_path = self.root / name
        channels = len(mode)
        pixels = np.arange(size[0] * size[1] * channels, dtype=np.uint8).reshape(
            size[1], size[0], channels
        )
        Image.fromarray(pixels, mode=mode).save(secret_path, format="PNG")
        return secret_path

    def test_secret_image_capacity_check_accepts_small_payload(self):
        secret_path = self._make_secret()
        result = check_capacity(self.cover_path, secret_path)
        self.assertTrue(result["fits"])
        self.assertGreater(result["payload_capacity_bytes"], result["payload_size_bytes"])

    def test_secret_image_larger_than_capacity_is_rejected(self):
        small_cover = self.root / "small_cover.png"
        Image.fromarray(
            np.zeros((16, 16, 3), dtype=np.uint8), mode="RGB"
        ).save(small_cover)
        secret_path = self.root / "large_secret.png"
        noise = np.random.default_rng(5).integers(
            0, 256, size=(128, 128, 3), dtype=np.uint8
        )
        Image.fromarray(noise, mode="RGB").save(secret_path)
        output = self.root / "no_output.png"
        with self.assertRaises(CapacityError):
            embed_image(small_cover, secret_path, output)
        self.assertFalse(output.exists())

    def test_secret_image_embedding_and_exact_extraction(self):
        secret_path = self._make_secret()
        cover_path = self.root / "large_cover.png"
        Image.fromarray(
            np.random.default_rng(7).integers(0, 256, size=(128, 128, 3), dtype=np.uint8),
            mode="RGB",
        ).save(cover_path)
        stego_path = self.root / "secret_stego.png"
        recovered_path = self.root / "recovered.png"

        embedded = embed_image(cover_path, secret_path, stego_path)
        extracted = extract_image(stego_path, recovered_path)
        expected_payload, expected_metadata = serialize_secret_image(secret_path)

        self.assertTrue(stego_path.exists())
        self.assertTrue(recovered_path.exists())
        self.assertEqual(recovered_path.read_bytes(), expected_payload)
        self.assertEqual(extracted["payload_sha256"], embedded["payload_sha256"])
        self.assertEqual(extracted["payload_sha256"], hashlib.sha256(expected_payload).hexdigest())
        self.assertEqual(
            (extracted["width"], extracted["height"]),
            (expected_metadata["width"], expected_metadata["height"]),
        )
        self.assertEqual(extracted["mode"], expected_metadata["mode"])

    def test_secret_image_original_files_and_stego_dimensions_are_preserved(self):
        cover_path = self.root / "large_cover.png"
        Image.fromarray(
            np.full((128, 128, 3), 111, dtype=np.uint8), mode="RGB"
        ).save(cover_path)
        secret_path = self._make_secret()
        original_cover_bytes = cover_path.read_bytes()
        original_secret_bytes = secret_path.read_bytes()
        stego_path = self.root / "dimension_stego.png"

        embed_image(cover_path, secret_path, stego_path)

        self.assertEqual(cover_path.read_bytes(), original_cover_bytes)
        self.assertEqual(secret_path.read_bytes(), original_secret_bytes)
        with Image.open(cover_path) as cover, Image.open(stego_path) as stego:
            self.assertEqual(stego.size, cover.size)
            self.assertEqual(stego.format, "PNG")

    def test_invalid_and_non_stego_image_rejected_by_image_extractor(self):
        output = self.root / "not_recovered.png"
        with self.assertRaisesRegex(ValueError, "expected image payload magic"):
            extract_image(self.cover_path, output)

    def test_corrupted_secret_image_payload_detected(self):
        cover_path = self.root / "large_cover.png"
        Image.fromarray(
            np.full((128, 128, 3), 111, dtype=np.uint8), mode="RGB"
        ).save(cover_path)
        secret_path = self._make_secret()
        stego_path = self.root / "corrupted_image_stego.png"
        embed_image(cover_path, secret_path, stego_path)
        with Image.open(stego_path) as image:
            pixels = np.array(image)
        pixels.reshape(-1)[60 * 8] ^= 1
        Image.fromarray(pixels, mode="RGB").save(stego_path)
        with self.assertRaisesRegex(ValueError, "Payload integrity check failed"):
            extract_image(stego_path, self.root / "corrupted_recovered.png")

    def test_image_stego_output_must_be_png(self):
        secret_path = self._make_secret()
        with self.assertRaisesRegex(ValueError, "Stego output must use PNG"):
            embed_image(self.cover_path, secret_path, self.root / "stego.jpg")

    def test_secret_image_modes_round_trip(self):
        cover_path = self.root / "mode_cover.png"
        Image.fromarray(
            np.full((128, 128, 3), 101, dtype=np.uint8), mode="RGB"
        ).save(cover_path)
        cases = {
            "L": np.arange(20, dtype=np.uint8).reshape(4, 5),
            "LA": np.arange(40, dtype=np.uint8).reshape(4, 5, 2),
            "RGB": np.arange(60, dtype=np.uint8).reshape(4, 5, 3),
            "RGBA": np.arange(80, dtype=np.uint8).reshape(4, 5, 4),
        }
        for mode, pixels in cases.items():
            with self.subTest(mode=mode):
                secret = self.root / f"secret_{mode}.png"
                Image.fromarray(pixels, mode=mode).save(secret)
                stego = self.root / f"stego_{mode}.png"
                recovered = self.root / f"recovered_{mode}.png"
                embed_image(cover_path, secret, stego)
                metadata = extract_image(stego, recovered)
                self.assertEqual(metadata["mode"], mode)
                self.assertEqual(recovered.read_bytes(), serialize_secret_image(secret)[0])

        palette_secret = self.root / "secret_P.png"
        palette_image = Image.fromarray(
            np.arange(20, dtype=np.uint8).reshape(4, 5), mode="P"
        )
        palette_image.putpalette(
            [component for index in range(256) for component in (index, 255 - index, index // 2)]
        )
        palette_image.save(palette_secret)
        palette_stego = self.root / "stego_P.png"
        palette_recovered = self.root / "recovered_P.png"
        embed_image(cover_path, palette_secret, palette_stego)
        palette_metadata = extract_image(palette_stego, palette_recovered)
        self.assertEqual(palette_metadata["mode"], "P")
        self.assertEqual(
            palette_recovered.read_bytes(),
            serialize_secret_image(palette_secret)[0],
        )

    def test_secret_image_validation_and_png_cover_requirement(self):
        invalid_secret = self.root / "invalid_secret.png"
        invalid_secret.write_text("not an image", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Secret image could not be opened"):
            serialize_secret_image(invalid_secret)

        jpeg_cover = self.root / "cover.jpg"
        Image.fromarray(
            np.zeros((64, 64, 3), dtype=np.uint8), mode="RGB"
        ).save(jpeg_cover)
        secret_path = self._make_secret()
        with self.assertRaisesRegex(ValueError, "Please use a PNG image"):
            check_capacity(jpeg_cover, secret_path)


if __name__ == "__main__":
    unittest.main()
