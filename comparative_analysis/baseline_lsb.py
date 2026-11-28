"""Simple baseline LSB steganography for comparative analysis.

This implements a basic LSB embedding method without headers, checksums,
or complex metadata. It serves as a baseline for comparison with the
sophisticated Phase 2 implementation.
"""

import hashlib
import io
import struct
import tempfile
from pathlib import Path
from typing import Dict, Union

import numpy as np
from PIL import Image


class BaselineLSB:
    """Simple baseline LSB steganography without headers or checksums."""

    # Simple header: magic[4] + payload_length[4] = 8 bytes
    _MAGIC = b"BSLS"
    _HEADER_SIZE = 8

    @staticmethod
    def _calculate_capacity(image_path: Union[str, Path]) -> Dict[str, int]:
        """Calculate basic LSB capacity (all channels, including alpha)."""
        with Image.open(image_path) as img:
            img.load()
            width, height = img.size
            if img.mode in ('L', 'LA'):
                channels = 1
            elif img.mode in ('RGB', 'RGBA'):
                channels = 3
            elif img.mode == 'P':
                channels = 3  # Treat palette as RGB
            else:
                # Convert to RGB for unsupported modes
                img = img.convert('RGB')
                channels = 3

        capacity_bits = width * height * channels
        capacity_bytes = capacity_bits // 8
        max_payload = max(0, capacity_bytes - BaselineLSB._HEADER_SIZE)

        return {
            "width": width,
            "height": height,
            "channels": channels,
            "capacity_bits": capacity_bits,
            "capacity_bytes": capacity_bytes,
            "max_payload_bytes": max_payload,
        }

    @staticmethod
    def embed(
        cover_image_path: Union[str, Path],
        secret_image_path: Union[str, Path],
        output_path: Union[str, Path],
    ) -> Dict[str, Union[str, int, float]]:
        """Embed secret image using simple LSB without headers/checksums.

        Args:
            cover_image_path: Path to cover image.
            secret_image_path: Path to secret image to embed.
            output_path: Path for output stego image.

        Returns:
            Dictionary with embedding results.
        """
        cover_path = Path(cover_image_path)
        secret_path = Path(secret_image_path)
        output = Path(output_path)

        if output.suffix.lower() != ".png":
            raise ValueError("Stego output must be PNG to preserve LSB data.")
        if output.resolve() == cover_path.resolve():
            raise ValueError("Stego output must not overwrite the cover image.")

        # Serialize secret image as PNG bytes
        with Image.open(secret_path) as img:
            img.load()
            buffer = io.BytesIO()
            img.save(buffer, format="PNG")
            secret_data = buffer.getvalue()

        capacity = BaselineLSB._calculate_capacity(cover_path)
        payload_length = len(secret_data)

        if payload_length > capacity["max_payload_bytes"]:
            raise ValueError(
                f"Secret data too large: {payload_length} bytes exceeds "
                f"maximum payload of {capacity['max_payload_bytes']} bytes."
            )

        # Build simple header: magic + payload length
        header = struct.pack(">4sI", BaselineLSB._MAGIC, payload_length)
        framed_data = header + secret_data

        # Convert to bits
        bits = np.unpackbits(np.frombuffer(framed_data, dtype=np.uint8), bitorder="big")

        # Load and modify image
        with Image.open(cover_path) as img:
            img.load()
            if img.mode not in ('L', 'LA', 'RGB', 'RGBA', 'P'):
                img = img.convert('RGB')

            image_array = np.array(img, copy=True)

            # Get all channels (simpler than Phase 2 which excludes alpha)
            if len(image_array.shape) == 2:
                flat_pixels = image_array.reshape(-1)
            else:
                flat_pixels = image_array.reshape(-1)

            # Embed bits
            if bits.size > flat_pixels.size:
                raise ValueError("Payload exceeds image capacity.")

            flat_pixels[:bits.size] = (flat_pixels[:bits.size] & 0xFE) | bits

            # Save
            output.parent.mkdir(parents=True, exist_ok=True)
            Image.fromarray(image_array, mode=img.mode).save(output, format="PNG")

        return {
            "output_path": str(output),
            "payload_size": payload_length,
            "capacity_bits": capacity["capacity_bits"],
            "capacity_bytes": capacity["capacity_bytes"],
            "capacity_utilization": (bits.size / capacity["capacity_bits"]) * 100.0,
        }

    @staticmethod
    def extract(stego_image_path: Union[str, Path]) -> Dict[str, Union[str, bytes, int]]:
        """Extract secret data from stego image.

        Args:
            stego_image_path: Path to stego image.

        Returns:
            Dictionary with extracted data and metadata.
        """
        with Image.open(stego_image_path) as img:
            img.load()
            image_array = np.array(img)

            # Get all channels
            if len(image_array.shape) == 2:
                flat_pixels = image_array.reshape(-1)
            else:
                flat_pixels = image_array.reshape(-1)

        # Read header
        header_bits = BaselineLSB._HEADER_SIZE * 8
        if flat_pixels.size < header_bits:
            raise ValueError("Invalid stego image: too small for header.")

        header_bytes = np.packbits(flat_pixels[:header_bits] & 1, bitorder="big").tobytes()

        try:
            magic, payload_length = struct.unpack(">4sI", header_bytes)
        except struct.error as exc:
            raise ValueError("Invalid header format.") from exc

        if magic != BaselineLSB._MAGIC:
            raise ValueError("Invalid stego image: expected baseline LSB magic.")

        # Read payload
        payload_end = header_bits + payload_length * 8
        if payload_end > flat_pixels.size:
            raise ValueError("Payload truncated or invalid.")

        payload = np.packbits(flat_pixels[header_bits:payload_end] & 1, bitorder="big").tobytes()

        return {
            "payload": payload,
            "payload_size": payload_length,
            "payload_hash": hashlib.sha256(payload).hexdigest(),
        }
