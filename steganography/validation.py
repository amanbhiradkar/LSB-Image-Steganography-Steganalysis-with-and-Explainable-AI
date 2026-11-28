"""Input validation for lossless image LSB embedding."""

from pathlib import Path
from typing import Any, Dict, Union

from PIL import Image, UnidentifiedImageError


SUPPORTED_FORMATS = {"PNG", "BMP", "TIFF", "JPEG"}
USABLE_CHANNELS = {"L": 1, "LA": 1, "RGB": 3, "RGBA": 3}
HEADER_SIZE_BYTES = 49
IMAGE_PAYLOAD_HEADER_SIZE_BYTES = 60
SUPPORTED_SECRET_FORMATS = {"PNG", "BMP", "TIFF", "JPEG"}


def inspect_image(image_path: Union[str, Path]) -> Dict[str, Any]:
    """Validate an image and return its dimensions, mode, and LSB channels."""
    path = Path(image_path)
    if not path.exists() or not path.is_file():
        raise ValueError("Cover image could not be opened.")

    try:
        with Image.open(path) as image:
            image_format = (image.format or "").upper()
            if image_format not in SUPPORTED_FORMATS:
                raise ValueError(
                    "Unsupported image format. Use PNG, BMP, or TIFF; PNG is recommended."
                )
            image.load()
            if image.mode not in USABLE_CHANNELS:
                raise ValueError(
                    f"Unsupported image mode '{image.mode}'. Convert the image to RGB, RGBA, "
                    "grayscale (L), or grayscale with alpha (LA)."
                )
            width, height = image.size
            if width <= 0 or height <= 0:
                raise ValueError("Image dimensions must be greater than zero.")

            return {
                "path": path,
                "format": image_format,
                "width": width,
                "height": height,
                "mode": image.mode,
                "channels": USABLE_CHANNELS[image.mode],
                "png_recommended": image_format != "PNG",
            }
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as exc:
        raise ValueError("Cover image could not be opened.") from exc


def validate_cover_image(image_path: Union[str, Path]) -> Dict[str, Any]:
    """Validate a cover image, requiring PNG for reliable LSB preservation."""
    info = inspect_image(image_path)
    if info["format"] != "PNG":
        raise ValueError("Please use a PNG image for lossless LSB embedding.")
    return info


def validate_secret_image(image_path: Union[str, Path]) -> Dict[str, Any]:
    """Validate a readable secret image and return its decoded image metadata."""
    path = Path(image_path)
    try:
        with Image.open(path) as image:
            image_format = (image.format or "").upper()
            if image_format not in SUPPORTED_SECRET_FORMATS:
                raise ValueError(
                    "Unsupported secret image format. Use PNG, BMP, TIFF, or JPEG."
                )
            image.load()
            width, height = image.size
            if width <= 0 or height <= 0:
                raise ValueError("Secret image dimensions must be greater than zero.")
            return {
                "path": path,
                "format": image_format,
                "width": width,
                "height": height,
                "mode": image.mode,
            }
    except (
        FileNotFoundError,
        UnidentifiedImageError,
        OSError,
        Image.DecompressionBombError,
    ) as exc:
        raise ValueError("Secret image could not be opened.") from exc


class CapacityError(ValueError):
    """Raised when the serialized secret image does not fit the cover image."""


def payload_size_bytes(payload: Union[str, bytes, bytearray, memoryview, int]) -> int:
    """Return the payload byte count, validating supported payload inputs."""
    if isinstance(payload, bool):
        raise ValueError("Payload size must be a non-negative number of bytes.")
    if isinstance(payload, int):
        size = payload
    elif isinstance(payload, str):
        size = len(payload.encode("utf-8"))
    elif isinstance(payload, (bytes, bytearray, memoryview)):
        size = len(payload)
    else:
        raise TypeError("Payload must be text or bytes.")

    if size < 0:
        raise ValueError("Payload size must be a non-negative number of bytes.")
    return size


def validate_payload_size(payload_size: int, capacity: Dict[str, Any]) -> None:
    """Raise a clear error when a payload cannot fit with its extraction header."""
    size = payload_size_bytes(payload_size)
    maximum = int(capacity["capacity_bytes"])
    if int(capacity["raw_capacity_bytes"]) < HEADER_SIZE_BYTES or size > maximum:
        raise ValueError(
            "Payload exceeds available embedding capacity "
            f"({size} bytes required; maximum payload is {maximum} bytes)."
        )
