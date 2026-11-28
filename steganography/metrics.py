"""Image-quality and capacity metrics for LSB steganography evaluation."""

from pathlib import Path
from typing import Dict, Union

import numpy as np
from PIL import Image, UnidentifiedImageError
from skimage.metrics import structural_similarity

from .lsb import check_capacity, serialize_secret_image
from .validation import (
    IMAGE_PAYLOAD_HEADER_SIZE_BYTES,
    CapacityError,
    validate_cover_image,
)

ImagePath = Union[str, Path]
ImageInput = Union[ImagePath, Image.Image, np.ndarray]


def _load_image(image_path: ImageInput) -> tuple[np.ndarray, str]:
    """Read image pixels and mode without resizing or changing either."""
    if isinstance(image_path, np.ndarray):
        array = image_path
        if array.ndim == 2 or (array.ndim == 3 and array.shape[2] == 1):
            mode = "L"
        elif array.ndim == 3 and array.shape[2] == 3:
            mode = "RGB"
        elif array.ndim == 3 and array.shape[2] == 4:
            mode = "RGBA"
        else:
            mode = f"ARRAY-{array.ndim}-{array.shape[-1] if array.ndim else 0}"
        if array.size == 0:
            raise ValueError("Image must not be empty.")
        return array.copy(), mode
    if isinstance(image_path, Image.Image):
        image = image_path
        if image.width <= 0 or image.height <= 0:
            raise ValueError("Image must not be empty.")
        return np.asarray(image).copy(), image.mode

    path = Path(image_path)
    if not path.exists() or not path.is_file():
        raise ValueError(f"Image file does not exist: {path}")
    try:
        with Image.open(path) as image:
            image.load()
            return np.asarray(image).copy(), image.mode
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as exc:
        raise ValueError(f"Image could not be opened: {path}") from exc


def _matching_images(
    original_image_path: ImageInput,
    modified_image_path: ImageInput,
) -> tuple[np.ndarray, np.ndarray]:
    """Load images and require matching dimensions and channel structure."""
    original, original_mode = _load_image(original_image_path)
    modified, modified_mode = _load_image(modified_image_path)
    if original.shape != modified.shape:
        raise ValueError(
            "Cover and stego images must have matching dimensions and channels."
        )
    if original_mode != modified_mode:
        raise ValueError("Cover and stego images must use the same image mode.")
    if original.dtype != modified.dtype:
        raise ValueError("Cover and stego images must use matching pixel data types.")
    if original.dtype != np.uint8:
        raise ValueError(
            "Image quality metrics support 8-bit unsigned images only; "
            f"received {original.dtype}."
        )
    return original.astype(np.float64), modified.astype(np.float64)


def calculate_mse(
    original_image_path: ImageInput,
    modified_image_path: ImageInput,
) -> float:
    """Calculate pixel-wise MSE for matching 8-bit cover and stego images."""
    original, modified = _matching_images(original_image_path, modified_image_path)
    return float(np.mean(np.square(original - modified)))


def calculate_psnr(
    original_image_path: ImageInput,
    modified_image_path: ImageInput,
) -> float:
    """Calculate 8-bit PSNR in dB; identical inputs yield infinity.

    Inputs must be uint8 images so the fixed peak signal value of 255 is valid.
    """
    mse = calculate_mse(original_image_path, modified_image_path)
    if mse == 0.0:
        return float("inf")
    return float(10.0 * np.log10((255.0**2) / mse))


def calculate_ssim(
    original_image_path: ImageInput,
    modified_image_path: ImageInput,
) -> float:
    """Calculate 8-bit grayscale or multichannel SSIM without resizing.

    Inputs must be uint8 images; higher-bit-depth and floating-point images
    are rejected rather than evaluated with an incorrect data range.
    """
    original, modified = _matching_images(
        original_image_path,
        modified_image_path,
    )
    if original.ndim not in (2, 3):
        raise ValueError("SSIM supports grayscale and multichannel images.")

    spatial_dimensions = original.shape[:2]
    smallest_dimension = min(spatial_dimensions)
    window_size = min(7, smallest_dimension if smallest_dimension % 2 else smallest_dimension - 1)
    if window_size < 3:
        raise ValueError("SSIM requires image dimensions of at least 3×3.")

    if original.ndim == 3 and original.shape[2] not in (1, 3, 4):
        raise ValueError("SSIM supports grayscale, RGB, or RGBA images.")

    data_range = float(np.iinfo(np.uint8).max)
    score = structural_similarity(
        original,
        modified,
        data_range=data_range,
        channel_axis=-1 if original.ndim == 3 else None,
        win_size=window_size,
    )
    return float(score)


def calculate_hiding_capacity(cover_image_path: ImagePath) -> Dict[str, Union[int, float]]:
    """Return theoretical one-LSB capacity using Phase 2 usable channels.

    Alpha is excluded through the same validated channel count used by the
    Phase 2 embedding implementation. The exact bit count is retained even
    when its byte equivalent is fractional.
    """
    cover = validate_cover_image(cover_image_path)
    capacity_bits = cover["width"] * cover["height"] * cover["channels"]
    capacity_bytes = capacity_bits / 8
    return {
        "capacity_bits": capacity_bits,
        "capacity_bytes": capacity_bytes,
        "capacity_kb": capacity_bytes / 1024,
    }


def calculate_payload_size(secret_image_path: ImagePath) -> Dict[str, int | float]:
    """Return the exact Phase 2 framed payload size for a secret image.

    Payload bytes include the lossless PNG bytes created by Phase 2 plus its
    fixed image metadata and SHA-256 header. They do not use the source file's
    raw byte size as a substitute.
    """
    serialized_payload, _ = serialize_secret_image(secret_image_path)
    payload_bytes = IMAGE_PAYLOAD_HEADER_SIZE_BYTES + len(serialized_payload)
    payload_bits = payload_bytes * 8
    return {
        "payload_bits": payload_bits,
        "payload_bytes": payload_bytes,
        "payload_kb": payload_bytes / 1024,
    }


def calculate_capacity_percentage(
    cover_image_path: ImagePath,
    secret_image_path: ImagePath,
) -> float:
    """Calculate percent of theoretical usable LSB bits occupied by the frame."""
    capacity = calculate_hiding_capacity(cover_image_path)
    payload = calculate_payload_size(secret_image_path)
    check_capacity(cover_image_path, secret_image_path)
    capacity_bits = int(capacity["capacity_bits"])
    payload_bits = int(payload["payload_bits"])
    if payload_bits > capacity_bits:
        raise CapacityError(
            "Secret image payload exceeds available embedding capacity "
            f"({payload_bits} bits required; {capacity_bits} bits available)."
        )
    if capacity_bits == 0:
        raise CapacityError("Cover image has no usable embedding capacity.")
    return float(payload_bits / capacity_bits * 100)


def evaluate_steganography(
    cover_image_path: ImagePath,
    stego_image_path: ImagePath,
    secret_image_path: ImagePath,
) -> Dict[str, Union[int, float]]:
    """Calculate image quality, theoretical capacity, and actual payload use."""
    capacity = calculate_hiding_capacity(cover_image_path)
    payload = calculate_payload_size(secret_image_path)
    check_capacity(cover_image_path, secret_image_path)
    capacity_bits = int(capacity["capacity_bits"])
    payload_bits = int(payload["payload_bits"])
    if payload_bits > capacity_bits:
        raise CapacityError(
            "Secret image payload exceeds available embedding capacity "
            f"({payload_bits} bits required; {capacity_bits} bits available)."
        )
    if capacity_bits == 0:
        raise CapacityError("Cover image has no usable embedding capacity.")

    return {
        "mse": calculate_mse(cover_image_path, stego_image_path),
        "psnr": calculate_psnr(cover_image_path, stego_image_path),
        "ssim": calculate_ssim(cover_image_path, stego_image_path),
        **capacity,
        **payload,
        "capacity_percentage": float(payload_bits / capacity_bits * 100),
    }
