import math
import os

import cv2
import numpy as np


def load_image(file_path):
    """Load an image from disk using OpenCV and return the image object."""
    if not file_path:
        raise ValueError("File path cannot be empty")

    if not os.path.exists(file_path):
        raise FileNotFoundError(f"File does not exist: {file_path}")

    if not os.path.isfile(file_path):
        raise ValueError(f"Path is not a file: {file_path}")

    image = cv2.imread(file_path, cv2.IMREAD_UNCHANGED)
    if image is None:
        raise ValueError(f"Unable to load image from: {file_path}")

    return image


def extract_metadata(image, file_size):
    """Extract basic metadata from an image array."""
    if image is None:
        raise ValueError("Image data is empty")

    height, width = image.shape[:2]
    channels = 1 if len(image.shape) == 2 else image.shape[2]

    return {
        "width": int(width),
        "height": int(height),
        "channels": int(channels),
        "file_size": int(file_size),
    }


def lsb_analysis(image):
    """Inspect the least significant bit plane of the image and summarize its distribution."""
    if image is None:
        raise ValueError("Image data is empty")

    if len(image.shape) == 2:
        grayscale = image.astype(np.uint8)
    else:
        grayscale = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)

    lsb_plane = (grayscale & 1).astype(np.uint8)
    total_pixels = int(lsb_plane.size)
    if total_pixels == 0:
        return {
            "lsb_zero_percentage": 0.0,
            "lsb_one_percentage": 0.0,
            "lsb_entropy": 0.0,
        }

    zero_count = int(np.count_nonzero(lsb_plane == 0))
    one_count = int(np.count_nonzero(lsb_plane == 1))
    zero_percentage = round((zero_count / total_pixels) * 100.0, 4)
    one_percentage = round((one_count / total_pixels) * 100.0, 4)

    p_one = one_count / total_pixels
    p_zero = zero_count / total_pixels
    entropy = 0.0
    if p_one > 0:
        entropy -= p_one * math.log2(p_one)
    if p_zero > 0:
        entropy -= p_zero * math.log2(p_zero)

    return {
        "lsb_zero_percentage": zero_percentage,
        "lsb_one_percentage": one_percentage,
        "lsb_entropy": round(entropy, 6),
    }


def histogram_analysis(image):
    """Compute histograms for each channel and estimate an anomaly score."""
    if image is None:
        raise ValueError("Image data is empty")

    if len(image.shape) == 2:
        channel_images = [image]
    else:
        channel_images = [image[:, :, channel] for channel in range(image.shape[2])]

    histograms = []
    anomaly_score = 0.0

    for channel_image in channel_images:
        histogram = cv2.calcHist([channel_image], [0], None, [256], [0, 256]).flatten()
        histogram = histogram.astype(float)
        histogram_sum = float(histogram.sum())
        if histogram_sum > 0:
            probabilities = histogram / histogram_sum
            histogram_entropy = -np.sum(probabilities[probabilities > 0] * np.log2(probabilities[probabilities > 0]))
            max_bin_ratio = float(np.max(histogram) / histogram_sum)
            channel_anomaly = min(1.0, max(0.0, (1.0 - (histogram_entropy / 8.0)) * 0.5 + max_bin_ratio * 0.5))
            anomaly_score = max(anomaly_score, channel_anomaly)
        histograms.append(histogram.tolist())

    return {
        "histograms": histograms,
        "histogram_anomaly_score": round(anomaly_score, 6),
    }


def analyze_image(file_path):
    """Run the image analysis pipeline and return a structured steganography screening result."""
    try:
        if not file_path:
            raise ValueError("File path cannot be empty")

        if not os.path.exists(file_path):
            raise FileNotFoundError(f"File does not exist: {file_path}")

        if not os.path.isfile(file_path):
            raise ValueError(f"Path is not a file: {file_path}")

        image = load_image(file_path)
        file_size = os.path.getsize(file_path)

        metadata = extract_metadata(image, file_size)
        lsb_metrics = lsb_analysis(image)
        histogram_metrics = histogram_analysis(image)

        balance_component = max(0.0, 1.0 - abs(lsb_metrics["lsb_zero_percentage"] - lsb_metrics["lsb_one_percentage"]) / 100.0) * 40.0
        entropy_component = min(25.0, lsb_metrics["lsb_entropy"] * 25.0)
        histogram_component = histogram_metrics["histogram_anomaly_score"] * 35.0

        confidence = round(min(100.0, balance_component + entropy_component + histogram_component), 2)
        steganography_detected = bool(confidence >= 65.0)
        confidence = float(confidence)

        message = (
            "Possible steganographic modification detected."
            if steganography_detected
            else "No obvious steganographic artifacts detected."
        )

        return {
            "steganography_detected": steganography_detected,
            "confidence": confidence,
            "analysis": {
                "width": metadata["width"],
                "height": metadata["height"],
                "channels": metadata["channels"],
                "file_size": metadata["file_size"],
                "lsb_zero_percentage": lsb_metrics["lsb_zero_percentage"],
                "lsb_one_percentage": lsb_metrics["lsb_one_percentage"],
                "lsb_entropy": lsb_metrics["lsb_entropy"],
                "histogram_anomaly_score": float(histogram_metrics["histogram_anomaly_score"]),
            },
            "message": message,
        }
    except Exception as exc:
        return {
            "steganography_detected": False,
            "confidence": 0.0,
            "analysis": {
                "width": 0,
                "height": 0,
                "channels": 0,
                "file_size": 0,
                "lsb_zero_percentage": 0.0,
                "lsb_one_percentage": 0.0,
                "lsb_entropy": 0.0,
                "histogram_anomaly_score": 0.0,
            },
            "message": f"Image analysis failed: {exc}",
        }
