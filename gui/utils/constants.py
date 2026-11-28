# StegDetect AI Global Constants

PROJECT_NAME = "StegDetect AI"
VERSION = "1.0.0"
BUILD_ID = "SD-2026.07.22.A"
DEVELOPER = "Project contributors"
LICENSE = "No license declared"

SUPPORTED_FORMATS = {
    "Images": [".png", ".jpg", ".jpeg", ".bmp", ".gif", ".tif", ".tiff"],
    "Audio": [".mp3", ".wav", ".flac"],
    "Video": [".mp4", ".mkv", ".avi", ".mov", ".wmv"],
    "Documents": [".pdf", ".docx", ".xlsx", ".pptx"],
    "Text": [".txt", ".csv", ".json", ".xml", ".md", ".log", ".ini"]
}

# Mapping of file categories to default icons
FILE_TYPES_ICONS = {
    "Images": "image",
    "Audio": "music",
    "Video": "video",
    "Documents": "document",
    "Text": "text"
}

# Scan steps definitions for scanning screen simulation
SCANNING_STEPS = [
    "Initializing Steganography Detector Engine...",
    "Scanning File Structure & Integrity Checks...",
    "Reading Metadata & Header Structures...",
    "Performing Structural Discrepancy Scans...",
    "Executing Statistical Entropy Profiling...",
    "Running Least Significant Bit (LSB) Extraction...",
    "Running detector-derived ML classification when a compatible model is available...",
    "Preparing the analysis report..."
]
