import os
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
    try:
        if not file_path:
            raise ValueError("File path cannot be empty")

        capture = load_video(file_path)
    except Exception as exc:
        return {
            "steganography_detected": False,
            "confidence": 0.0,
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
            "message": f"Video analysis failed: {exc}",
        }

    try:
        metadata = extract_video_metadata(capture)
        sample_indices = _collect_sample_indices(capture)

        frame_results = []
        temp_path = os.path.abspath(file_path) + ".frame_tmp.png"
        if os.path.exists(temp_path):
            os.remove(temp_path)

        for frame_index in sample_indices:
            capture.set(cv2.CAP_PROP_POS_FRAMES, frame_index)
            success, frame = capture.read()
            if not success or frame is None:
                continue

            frame_result = _analyze_sampled_frame(frame, temp_path)
            frame_results.append(frame_result)

        if not frame_results:
            return {
                "steganography_detected": False,
                "confidence": 0.0,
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
                "message": "No sampled frames could be analyzed.",
            }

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

        return {
            "steganography_detected": steganography_detected,
            "confidence": average_confidence,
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
            "message": message,
        }
    finally:
        capture.release()
        if os.path.exists(temp_path):
            os.remove(temp_path)
