from pathlib import Path

import numpy as np
import pytest
import soundfile as sf
from docx import Document
from PIL import Image
from pypdf import PdfWriter

from audio_detector import analyze_audio
from detection_service import analyze_file
from exceptions import EmptyFileError, FileMissingError, FileTooLargeError, UnsupportedExtensionError
from file_identifier import identify_file_type
from file_validator import validate_all
from image_detector import analyze_image
from office_detector import analyze_office_file
from pdf_detector import analyze_pdf
from text_detector import analyze_text
from video_detector import analyze_video


def _write_pdf(path: Path) -> None:
    writer = PdfWriter()
    writer.add_blank_page(width=72, height=72)
    with path.open("wb") as stream:
        writer.write(stream)


def test_image_detector_valid_and_corrupt_inputs(tmp_path):
    image_path = tmp_path / "image.png"
    Image.new("RGB", (24, 24), color=(20, 40, 60)).save(image_path)

    result = analyze_image(image_path)

    assert result["analysis"]["width"] == 24
    assert result["analysis"]["height"] == 24
    assert 0 <= result["confidence"] <= 100

    corrupt_path = tmp_path / "corrupt.png"
    corrupt_path.write_bytes(b"\x89PNG\r\n\x1a\nnot an image")
    corrupt_result = analyze_file(corrupt_path)
    assert corrupt_result["success"] is False
    assert "analysis failed" in corrupt_result["analysis_result"]["message"].lower()


def test_audio_detector_reads_valid_wav_and_reports_corrupt_input(tmp_path):
    audio_path = tmp_path / "tone.wav"
    samples = np.zeros(800, dtype=np.float32)
    sf.write(audio_path, samples, 8000)

    result = analyze_audio(audio_path)

    assert result["analysis"]["sample_rate"] == 8000
    assert result["analysis"]["number_of_samples"] == len(samples)

    corrupt_path = tmp_path / "broken.wav"
    corrupt_path.write_bytes(b"not a wav")
    assert "analysis failed" in analyze_audio(corrupt_path)["message"].lower()


def test_video_detector_handles_missing_and_unsupported_inputs(tmp_path):
    missing_result = analyze_video(tmp_path / "missing.mp4")
    assert "analysis failed" in missing_result["message"].lower()

    unsupported_path = tmp_path / "clip.flv"
    unsupported_path.write_bytes(b"video")
    assert "unsupported video format" in analyze_video(unsupported_path)["message"].lower()


def test_pdf_detector_reads_valid_pdf_and_reports_corrupt_pdf(tmp_path):
    pdf_path = tmp_path / "document.pdf"
    _write_pdf(pdf_path)

    assert analyze_pdf(pdf_path)["analysis"]["page_count"] == 1

    corrupt_path = tmp_path / "broken.pdf"
    corrupt_path.write_bytes(b"%PDF-not-valid")
    assert "analysis failed" in analyze_pdf(corrupt_path)["message"].lower()


def test_office_detector_reads_docx_and_reports_corrupt_docx(tmp_path):
    docx_path = tmp_path / "document.docx"
    document = Document()
    document.add_paragraph("A document paragraph.")
    document.save(docx_path)

    result = analyze_office_file(docx_path)
    assert result["analysis"]["total_words"] == 3

    corrupt_path = tmp_path / "broken.docx"
    corrupt_path.write_bytes(b"not a zipped Office document")
    assert "analysis failed" in analyze_office_file(corrupt_path)["message"].lower()


def test_text_detector_reports_unicode_indicators(tmp_path):
    text_path = tmp_path / "message.txt"
    text_path.write_text("hidden\u200bmark\n", encoding="utf-8")

    result = analyze_text(text_path)
    assert result["analysis"]["zero_width_character_count"] == 1
    assert result["confidence"] == 40.0
    assert result["steganography_detected"] is False

    unsupported_path = tmp_path / "source.py"
    unsupported_path.write_text("print('x')", encoding="utf-8")
    assert "unsupported text format" in analyze_text(unsupported_path)["message"].lower()


def test_file_validation_and_identification_reject_invalid_paths(tmp_path, monkeypatch):
    valid_text = tmp_path / "sample.txt"
    valid_text.write_text("hello", encoding="utf-8")
    assert validate_all(valid_text) is True
    assert identify_file_type(valid_text) == "text"

    empty_text = tmp_path / "empty.txt"
    empty_text.write_bytes(b"")
    with pytest.raises(EmptyFileError):
        validate_all(empty_text)

    unsupported = tmp_path / "program.exe"
    unsupported.write_bytes(b"data")
    with pytest.raises(UnsupportedExtensionError):
        validate_all(unsupported)

    with pytest.raises(FileMissingError):
        validate_all(tmp_path / "missing.txt")

    monkeypatch.setattr("file_validator.MAX_UPLOAD_SIZE", 1)
    with pytest.raises(FileTooLargeError, match="exceeds the maximum"):
        validate_all(valid_text)


def test_file_identifier_uses_signatures_for_tiff_avi_and_wmv(tmp_path):
    signatures = {
        "picture.tif": (b"II*\x00", "image"),
        "movie.avi": (b"RIFF\x00\x00\x00\x00AVI ", "video"),
        "movie.wmv": (b"\x30\x26\xB2\x75\x8E\x66\xCF\x11", "video"),
    }

    for filename, (signature, expected_type) in signatures.items():
        path = tmp_path / filename
        path.write_bytes(signature)
        assert identify_file_type(path) == expected_type
