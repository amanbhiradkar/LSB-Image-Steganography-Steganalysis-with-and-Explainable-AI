"""Backward-compatible import path for the canonical detection service."""

from detection_service import MODEL_PATH, analyze_file

__all__ = ["MODEL_PATH", "analyze_file"]
