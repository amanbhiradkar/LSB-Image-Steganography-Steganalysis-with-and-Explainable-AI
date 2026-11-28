import os
import tempfile
from pathlib import Path

import cv2

from image_detector import analyze_image


SUPPORTED_VIDEO_EXTENSIONS = {".mp4", ".avi", ".mov", ".mkv", ".wmv"}


def load_video(file_path):
    """Load a video file safely using OpenCV and return the video capture object."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"File does not exist: {path}")
    if not path.is_file():
        raise ValueError(f"Path is not a file: {path}")

    extension = path.suffix.lower()
    if extension not in SUPPORTED_VIDEO_EXTENSIONS:
        raise ValueError(
            f"Unsupported video format: {extension}. Supported formats: {sorted(SUPPORTED_VIDEO_EXTENSIONS)}"
        )

    capture = cv2.VideoCapture(str(path))
    if not capture.isOpened():
        raise ValueError(f"Unable to open video file: {path}")

    return capture


def extract_video_metadata(video_capture):
    """Extract basic metadata from an opened video capture object."""
    if video_capture is None:
        raise ValueError("Video capture object is empty")
    if not video_capture.isOpened():
        raise ValueError("Video capture object is not opened")

    frame_count = int(video_capture.get(cv2.CAP_PROP_FRAME_COUNT))
    fps = video_capture.get(cv2.CAP_PROP_FPS)
    width = int(video_capture.get(cv2.CAP_PROP_FRAME_WIDTH))
    height = int(video_capture.get(cv2.CAP_PROP_FRAME_HEIGHT))

    duration = 0.0
    if fps and frame_count:
        duration = round(frame_count / fps, 6)

    return {
        "frame_count": int(frame_count) if frame_count else 0,
        "fps": round(float(fps), 6) if fps else 0.0,
        "duration": duration,
        "width": width,
        "height": height,
    }


def _collect_sample_indices(video_capture):
    """Return frame indices sampled at roughly one frame per second."""
    if video_capture is None:
        raise ValueError("Video capture object is empty")
    if not video_capture.isOpened():
        raise ValueError("Video capture object is not opened")

    frame_count = int(video_capture.get(cv2.CAP_PROP_FRAME_COUNT))
    fps = video_capture.get(cv2.CAP_PROP_FPS)
    if frame_count <= 0:
        return []

    if fps and fps > 0:
        sample_interval = max(1, int(round(fps)))
    else:
        sample_interval = 1

    sample_indices = []
    for frame_index in range(0, frame_count):
        if frame_index % sample_interval == 0 or frame_index == frame_count - 1:
            sample_indices.append(frame_index)

    return sample_indices


def _analyze_sampled_frame(frame, temp_path):
    """Write a frame to disk and reuse the existing image detector for scoring."""
    success = cv2.imwrite(temp_path, frame)
    if not success:
        raise ValueError(f"Unable to write sampled frame to disk: {temp_path}")

    try:
        return analyze_image(temp_path)
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


def analyze_video(file_path):
    """Analyze a video file by scoring sampled frames and aggregating the results."""
    capture = None
    temp_path = None
    try:
        if not file_path:
            raise ValueError("File path cannot be empty")

        capture = load_video(file_path)
    except Exception as exc:
        return {
            "steganography_detected": False,
            "confidence": 0.0,
            "metadata": {
                "frame_count": 0,
                "fps": 0.0,
                "duration": 0.0,
                "width": 0,
                "height": 0,
            },
            "analysis": {
                "frame_count": 0,
                "fps": 0.0,
                "duration": 0.0,
                "width": 0,
                "height": 0,
                "frames_analyzed": 0,
                "suspicious_frames": 0,
                "average_frame_confidence": 0.0,
                "maximum_frame_confidence": 0.0,
            },
            "frame_analysis": {
                "sampled_frame_count": 0,
                "suspicious_frames": 0,
                "average_frame_confidence": 0.0,
                "maximum_frame_confidence": 0.0,
            },
            "histogram_analysis": {
                "histogram_channels": 0,
            },
            "lsb_analysis": {
                "lsb_non_zero_count": 0,
            },
            "message": f"Video analysis failed: {exc}",
        }

    try:
        metadata = extract_video_metadata(capture)
        sample_indices = _collect_sample_indices(capture)

        frame_results = []
        # Use tempfile for secure temp file creation to prevent path traversal
        temp_file = tempfile.NamedTemporaryFile(suffix=".png", delete=False)
        temp_path = temp_file.name
        temp_file.close()

        for frame_index in sample_indices:
            capture.set(cv2.CAP_PROP_POS_FRAMES, frame_index)
            success, frame = capture.read()
            if not success or frame is None:
                continue

            frame_result = _analyze_sampled_frame(frame, temp_path)
            frame_results.append(frame_result)

        if not frame_results:
            result = {
                "steganography_detected": False,
                "confidence": 0.0,
                "metadata": metadata,
                "analysis": {
                    "frame_count": metadata["frame_count"],
                    "fps": metadata["fps"],
                    "duration": metadata["duration"],
                    "width": metadata["width"],
                    "height": metadata["height"],
                    "frames_analyzed": 0,
                    "suspicious_frames": 0,
                    "average_frame_confidence": 0.0,
                    "maximum_frame_confidence": 0.0,
                },
                "frame_analysis": {
                    "sampled_frame_count": 0,
                    "suspicious_frames": 0,
                    "average_frame_confidence": 0.0,
                    "maximum_frame_confidence": 0.0,
                },
                "histogram_analysis": {
                    "histogram_channels": metadata.get("width", 0) and metadata.get("height", 0) and 3,
                },
                "lsb_analysis": {
                    "lsb_non_zero_count": 0,
                },
                "message": "No sampled frames could be analyzed.",
            }
            return result

        confidences = [float(item.get("confidence", 0.0)) for item in frame_results]
        suspicious_frames = sum(1 for item in frame_results if bool(item.get("steganography_detected", False)))
        average_confidence = round(sum(confidences) / len(confidences), 2) if confidences else 0.0
        maximum_confidence = round(max(confidences), 2) if confidences else 0.0
        steganography_detected = suspicious_frames > 0 or average_confidence >= 65.0

        message = (
            "Possible steganographic modification detected in sampled frames."
            if steganography_detected
            else "No obvious steganographic artifacts detected in sampled frames."
        )

        frame_histogram_channel_count = 0
        lsb_non_zero_count = 0
        for frame_result in frame_results:
            analysis = frame_result.get("analysis", {})
            if isinstance(analysis, dict):
                if analysis.get("channels") is not None:
                    frame_histogram_channel_count = max(frame_histogram_channel_count, int(analysis["channels"]))
                if analysis.get("lsb_zero_percentage") is not None and analysis.get("lsb_one_percentage") is not None:
                    lsb_non_zero_count += int(round((analysis["lsb_zero_percentage"] + analysis["lsb_one_percentage"]) * 100 / 100))

        frame_histogram_channel_count = max(frame_histogram_channel_count, 1)

        return {
            "steganography_detected": steganography_detected,
            "confidence": average_confidence,
            "metadata": metadata,
            "analysis": {
                "frame_count": metadata["frame_count"],
                "fps": metadata["fps"],
                "duration": metadata["duration"],
                "width": metadata["width"],
                "height": metadata["height"],
                "frames_analyzed": len(frame_results),
                "suspicious_frames": suspicious_frames,
                "average_frame_confidence": average_confidence,
                "maximum_frame_confidence": maximum_confidence,
            },
            "frame_analysis": {
                "sampled_frame_count": len(frame_results),
                "suspicious_frames": suspicious_frames,
                "average_frame_confidence": average_confidence,
                "maximum_frame_confidence": maximum_confidence,
            },
            "histogram_analysis": {
                "histogram_channels": frame_histogram_channel_count,
            },
            "lsb_analysis": {
                "lsb_non_zero_count": max(lsb_non_zero_count, 0),
            },
            "message": message,
        }
    finally:
        if capture is not None:
            capture.release()
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)
