"""Byte-exact image LSB embedding using a checksummed payload header."""

import hashlib
import hmac
import io
import struct
from pathlib import Path
from typing import Any, Dict, Tuple, Union

import numpy as np
from PIL import Image

from .validation import (
    HEADER_SIZE_BYTES,
    IMAGE_PAYLOAD_HEADER_SIZE_BYTES,
    CapacityError,
    inspect_image,
    validate_cover_image,
    validate_payload_size,
    validate_secret_image,
)

_MAGIC = b"STEGDL01"
_VERSION = 1
_HEADER = struct.Struct(">8sBQ32s")

_IMAGE_MAGIC = b"STGIMG01"
_IMAGE_VERSION = 1
_IMAGE_PAYLOAD_TYPE = 1
_IMAGE_FORMAT_PNG = 1
# Image header: magic[8], version[1], payload type[1], format[1], mode[1],
# width[4], height[4], payload length[8], and SHA-256 digest[32], all big-endian.
# Format code 1 means PNG/.png; mode codes are defined in _MODE_TO_CODE.
_IMAGE_HEADER = struct.Struct(">8sBBBBIIQ32s")
_MODE_TO_CODE = {"L": 1, "LA": 2, "P": 3, "RGB": 4, "RGBA": 5}
_CODE_TO_MODE = {value: key for key, value in _MODE_TO_CODE.items()}


def _usable_channel_view(array: np.ndarray, mode: str) -> np.ndarray:
    """Return a writable view of non-alpha channels only."""
    if mode == "L":
        return array.reshape(-1)
    if mode == "LA":
        return array.reshape(-1, 2)[:, :1]
    if mode == "RGB":
        return array.reshape(-1)
    if mode == "RGBA":
        return array.reshape(-1, 4)[:, :3]
    raise ValueError(f"Unsupported image mode '{mode}'.")


def _to_payload_bytes(secret_data: Union[str, bytes, bytearray, memoryview]) -> bytes:
    if isinstance(secret_data, str):
        return secret_data.encode("utf-8")
    if isinstance(secret_data, (bytes, bytearray, memoryview)):
        return bytes(secret_data)
    raise TypeError("Secret data must be text or bytes.")


def calculate_capacity(image_path: Union[str, Path]) -> Dict[str, Any]:
    """Calculate usable LSB capacity, excluding alpha and the extraction header.

    ``capacity_bits`` is the total number of usable channel LSBs. ``capacity_bytes``
    and ``capacity_kb`` are the maximum payload size after reserving the header.
    """
    info = inspect_image(image_path)
    capacity_bits = info["width"] * info["height"] * info["channels"]
    raw_capacity_bytes = capacity_bits // 8
    max_payload_bytes = max(0, raw_capacity_bytes - HEADER_SIZE_BYTES)
    return {
        "width": info["width"],
        "height": info["height"],
        "mode": info["mode"],
        "channels": info["channels"],
        "capacity_bits": capacity_bits,
        "raw_capacity_bytes": raw_capacity_bytes,
        "capacity_bytes": max_payload_bytes,
        "capacity_kb": max_payload_bytes / 1024.0,
        "header_size_bytes": HEADER_SIZE_BYTES,
    }


def serialize_secret_image(
    secret_image_path: Union[str, Path],
) -> Tuple[bytes, Dict[str, Any]]:
    """Serialize a readable secret image as lossless PNG bytes.

    Palette, grayscale, grayscale-alpha, RGB, and RGBA modes are preserved.
    Bilevel images are normalized to grayscale and CMYK images to RGB.
    """
    info = validate_secret_image(secret_image_path)
    with Image.open(info["path"]) as source:
        source.load()
        if source.mode in _MODE_TO_CODE:
            serialized_image = source.copy()
        elif source.mode == "1":
            serialized_image = source.convert("L")
        elif source.mode == "CMYK":
            serialized_image = source.convert("RGB")
        else:
            raise ValueError(
                f"Unsupported secret image mode '{source.mode}'. "
                "Use grayscale, palette, RGB, or RGBA."
            )

        buffer = io.BytesIO()
        serialized_image.save(buffer, format="PNG")
        payload = buffer.getvalue()

    with Image.open(io.BytesIO(payload)) as serialized:
        serialized.load()
        metadata = {
            "format": "PNG",
            "extension": ".png",
            "width": serialized.width,
            "height": serialized.height,
            "mode": serialized.mode,
        }
    return payload, metadata


def check_capacity(
    cover_image_path: Union[str, Path],
    secret_image_path: Union[str, Path],
) -> Dict[str, Any]:
    """Check whether a serialized secret PNG plus its header fits in a PNG cover.

    Raises:
        CapacityError: if the fixed metadata header and serialized secret image
            exceed the cover's usable LSB capacity.
    """
    cover = validate_cover_image(cover_image_path)
    payload, secret = serialize_secret_image(secret_image_path)
    return _capacity_for_payload(cover, payload, secret)


def _capacity_for_payload(
    cover: Dict[str, Any],
    payload: bytes,
    secret: Dict[str, Any],
) -> Dict[str, Any]:
    """Build a capacity report for an already-serialized image payload."""
    capacity_bits = cover["width"] * cover["height"] * cover["channels"]
    available_payload_bytes = max(
        0,
        (capacity_bits - IMAGE_PAYLOAD_HEADER_SIZE_BYTES * 8) // 8,
    )
    result = {
        "width": cover["width"],
        "height": cover["height"],
        "channels": cover["channels"],
        "capacity_bits": capacity_bits,
        "capacity_bytes": capacity_bits // 8,
        "capacity_kb": capacity_bits / 8 / 1024,
        "payload_capacity_bytes": available_payload_bytes,
        "header_size_bytes": IMAGE_PAYLOAD_HEADER_SIZE_BYTES,
        "payload_size_bytes": len(payload),
        "payload_size": len(payload),
        "payload_format": secret["format"],
        "payload_extension": secret["extension"],
        "payload_width": secret["width"],
        "payload_height": secret["height"],
        "payload_mode": secret["mode"],
        "capacity_usage_percent": (
            (IMAGE_PAYLOAD_HEADER_SIZE_BYTES + len(payload)) * 8
            / capacity_bits
            * 100.0
            if capacity_bits
            else 0.0
        ),
        "fits": len(payload) <= available_payload_bytes,
    }
    if not result["fits"]:
        raise CapacityError(
            "Secret image exceeds available embedding capacity "
            f"({len(payload)} bytes required; maximum payload is "
            f"{available_payload_bytes} bytes)."
        )
    return result


def _image_payload_header(payload: bytes, metadata: Dict[str, Any]) -> bytes:
    """Build the fixed image payload header with format, dimensions, mode, and hash."""
    try:
        mode_code = _MODE_TO_CODE[metadata["mode"]]
    except KeyError as exc:
        raise ValueError(
            f"Unsupported serialized payload mode '{metadata['mode']}'."
        ) from exc
    return _IMAGE_HEADER.pack(
        _IMAGE_MAGIC,
        _IMAGE_VERSION,
        _IMAGE_PAYLOAD_TYPE,
        _IMAGE_FORMAT_PNG,
        mode_code,
        metadata["width"],
        metadata["height"],
        len(payload),
        hashlib.sha256(payload).digest(),
    )


def _embed_framed_bytes(
    cover_image_path: Union[str, Path],
    framed_data: bytes,
    output_path: Union[str, Path],
    *,
    require_png_cover: bool,
) -> Path:
    """Embed preframed bytes, validating capacity before creating output."""
    cover_path = Path(cover_image_path)
    output = Path(output_path)
    info = (
        validate_cover_image(cover_path)
        if require_png_cover
        else inspect_image(cover_path)
    )
    if output.suffix.lower() != ".png":
        raise ValueError("Stego output must use PNG to preserve LSB data.")
    if output.resolve() == cover_path.resolve():
        raise ValueError("Stego output must not overwrite the original cover image.")

    capacity_bits = info["width"] * info["height"] * info["channels"]
    bits = np.unpackbits(np.frombuffer(framed_data, dtype=np.uint8), bitorder="big")
    if bits.size > capacity_bits:
        raise CapacityError(
            "Payload exceeds available embedding capacity "
            f"({len(framed_data)} framed bytes required; cover provides "
            f"{capacity_bits // 8} bytes total)."
        )

    with Image.open(cover_path) as source:
        source.load()
        image_array = np.array(source, copy=True)
    channel_view = _usable_channel_view(image_array, info["mode"])
    flat_channels = channel_view.flat
    current_values = flat_channels[: bits.size]
    flat_channels[: bits.size] = (current_values & 0xFE) | bits

    output.parent.mkdir(parents=True, exist_ok=True)
    Image.fromarray(image_array, mode=info["mode"]).save(output, format="PNG")
    return output


def embed_image(
    cover_image_path: Union[str, Path],
    secret_image_path: Union[str, Path],
    output_path: Union[str, Path],
) -> Dict[str, Any]:
    """Embed a secret image's lossless PNG serialization into a PNG cover.

    The source images are never modified. The output is always PNG. The fixed
    60-byte header contains magic/version/type, PNG format, image mode,
    dimensions, payload length, and SHA-256 digest.
    """
    cover_path = Path(cover_image_path)
    secret_path = Path(secret_image_path)
    output = Path(output_path)
    if output.suffix.lower() != ".png":
        raise ValueError("Stego output must use PNG to preserve LSB data.")
    if output.resolve() in {cover_path.resolve(), secret_path.resolve()}:
        raise ValueError("Stego output must not overwrite the cover or secret image.")

    cover_info = validate_cover_image(cover_path)
    payload, metadata = serialize_secret_image(secret_path)
    capacity = _capacity_for_payload(cover_info, payload, metadata)
    framed_data = _image_payload_header(payload, metadata) + payload
    _embed_framed_bytes(cover_path, framed_data, output, require_png_cover=True)

    return {
        **capacity,
        "output_path": str(output),
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
        "payload_type": "image",
    }


def extract_image(
    stego_image_path: Union[str, Path],
    output_path: Union[str, Path],
) -> Dict[str, Any]:
    """Extract, verify, and save the secret image embedded in a stego PNG."""
    info = validate_cover_image(stego_image_path)
    output = Path(output_path)
    if output.suffix.lower() != ".png":
        raise ValueError("Unsupported payload format. Recovered image output must be PNG.")
    if output.resolve() == Path(stego_image_path).resolve():
        raise ValueError("Recovered image output must not overwrite the stego image.")

    with Image.open(info["path"]) as source:
        source.load()
        array = np.asarray(source)
        channels = np.asarray(_usable_channel_view(array, info["mode"])).reshape(-1)

    header_bits = _IMAGE_HEADER.size * 8
    if channels.size < header_bits:
        raise ValueError("Invalid stego image: image is too small for a payload header.")
    header_bytes = np.packbits(channels[:header_bits] & 1, bitorder="big").tobytes()
    try:
        (
            magic,
            version,
            payload_type,
            format_code,
            mode_code,
            width,
            height,
            payload_length,
            expected_digest,
        ) = _IMAGE_HEADER.unpack(header_bytes)
    except struct.error as exc:
        raise ValueError("Invalid payload header.") from exc

    if magic != _IMAGE_MAGIC:
        raise ValueError("Invalid stego image: expected image payload magic identifier.")
    if (
        version != _IMAGE_VERSION
        or payload_type != _IMAGE_PAYLOAD_TYPE
        or format_code != _IMAGE_FORMAT_PNG
        or mode_code not in _CODE_TO_MODE
        or width <= 0
        or height <= 0
    ):
        raise ValueError("Invalid payload header.")

    capacity_bits = info["width"] * info["height"] * info["channels"]
    max_payload_bytes = max(
        0,
        (capacity_bits - header_bits) // 8,
    )
    if payload_length > max_payload_bytes:
        raise ValueError("Invalid payload header: payload length exceeds image capacity.")

    payload_end = header_bits + payload_length * 8
    if payload_end > channels.size:
        raise ValueError("Payload is truncated.")
    payload = np.packbits(
        channels[header_bits:payload_end] & 1,
        bitorder="big",
    ).tobytes()
    actual_digest = hashlib.sha256(payload).digest()
    if not hmac.compare_digest(actual_digest, expected_digest):
        raise ValueError("Payload integrity check failed.")

    try:
        with Image.open(io.BytesIO(payload)) as recovered:
            recovered.load()
            if (
                recovered.format != "PNG"
                or recovered.size != (width, height)
                or recovered.mode != _CODE_TO_MODE[mode_code]
            ):
                raise ValueError("Unsupported payload format or inconsistent image metadata.")
    except (OSError, Image.DecompressionBombError) as exc:
        raise ValueError("Unsupported payload format: recovered payload is not a valid PNG.") from exc

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(payload)
    return {
        "output_path": str(output),
        "format": "PNG",
        "extension": ".png",
        "width": width,
        "height": height,
        "mode": _CODE_TO_MODE[mode_code],
        "payload_size_bytes": payload_length,
        "payload_sha256": actual_digest.hex(),
    }


def embed_data(
    cover_image_path: Union[str, Path],
    secret_data: Union[str, bytes, bytearray, memoryview],
    output_path: Union[str, Path],
) -> Dict[str, Any]:
    """Embed UTF-8 text or arbitrary bytes into a PNG without altering the source."""
    cover_path = Path(cover_image_path)
    output = Path(output_path)
    if output.suffix.lower() != ".png":
        raise ValueError("Stego output must use PNG to preserve LSB data.")
    if cover_path.resolve() == output.resolve():
        raise ValueError("Stego output must not overwrite the original cover image.")

    info = inspect_image(cover_path)
    payload = _to_payload_bytes(secret_data)
    capacity = calculate_capacity(cover_path)
    validate_payload_size(len(payload), capacity)

    header = _HEADER.pack(
        _MAGIC,
        _VERSION,
        len(payload),
        hashlib.sha256(payload).digest(),
    )
    framed_data = header + payload
    bits = np.unpackbits(np.frombuffer(framed_data, dtype=np.uint8), bitorder="big")
    _embed_framed_bytes(
        cover_path,
        framed_data,
        output,
        require_png_cover=False,
    )

    return {
        "output_path": str(output),
        "payload_size": len(payload),
        "payload_size_bytes": len(payload),
        "capacity_bits": capacity["capacity_bits"],
        "capacity_bytes": capacity["capacity_bytes"],
        "capacity_kb": capacity["capacity_kb"],
        "capacity_usage_percent": (
            bits.size / capacity["capacity_bits"] * 100.0
            if capacity["capacity_bits"]
            else 0.0
        ),
        "png_recommended": info["png_recommended"],
    }


def extract_data(stego_image_path: Union[str, Path]) -> bytes:
    """Extract and checksum-validate the exact byte payload from a stego image."""
    info = inspect_image(stego_image_path)
    with Image.open(stego_image_path) as source:
        source.load()
        image_array = np.asarray(source)
        flat_channels = np.asarray(
            _usable_channel_view(image_array, info["mode"])
        ).reshape(-1)
        if flat_channels.size < _HEADER.size * 8:
            raise ValueError("No valid LSB payload header found in this image.")

        header_bytes = np.packbits(
            flat_channels[: _HEADER.size * 8] & 1,
            bitorder="big",
        ).tobytes()
        try:
            magic, version, payload_length, expected_digest = _HEADER.unpack(header_bytes)
        except struct.error as exc:
            raise ValueError("Invalid or corrupted LSB payload header.") from exc

        if magic != _MAGIC or version != _VERSION:
            raise ValueError("No valid LSB payload header found in this image.")

        capacity = calculate_capacity(stego_image_path)
        if payload_length > capacity["capacity_bytes"]:
            raise ValueError("Corrupted payload header reports an impossible payload size.")

        end_bit = (_HEADER.size + payload_length) * 8
        if end_bit > flat_channels.size:
            raise ValueError("Payload is truncated or the stego image is corrupted.")
        payload = np.packbits(flat_channels[_HEADER.size * 8 : end_bit] & 1, bitorder="big").tobytes()

        if not hmac.compare_digest(hashlib.sha256(payload).digest(), expected_digest):
            raise ValueError("Payload integrity check failed; the stego image may be corrupted.")
        return payload
