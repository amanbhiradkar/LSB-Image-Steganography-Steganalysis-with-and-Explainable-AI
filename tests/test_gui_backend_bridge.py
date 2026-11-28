from pathlib import Path

import report_generator

from gui.services.backend_bridge import BACKEND_ROOT, BackendBridge, _build_ai_summary


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_bridge_resolves_backend_from_source_not_current_directory(tmp_path, monkeypatch):
    sample = tmp_path / "note.txt"
    sample.write_text("ordinary text for detector integration", encoding="utf-8")
    monkeypatch.setattr(report_generator, "REPORT_FOLDER", tmp_path / "reports")
    monkeypatch.chdir(tmp_path)

    progress = []
    completed = []
    errors = []
    BackendBridge().execute(
        str(sample),
        progress_callback=lambda percent, message: progress.append(percent),
        complete_callback=completed.append,
        error_callback=errors.append,
    )

    assert BACKEND_ROOT == PROJECT_ROOT
    assert completed
    assert not errors
    assert progress[-1] == 100.0
    assert completed[0]["file_path"] == str(sample)
    assert Path(completed[0]["report_path"]).is_file()


def test_bridge_surfaces_detector_failure_without_safe_result(tmp_path):
    corrupt_image = tmp_path / "corrupt.png"
    corrupt_image.write_bytes(b"\x89PNG\r\n\x1a\nnot an image")

    completed = []
    errors = []
    BackendBridge().execute(
        str(corrupt_image),
        progress_callback=lambda *_: None,
        complete_callback=completed.append,
        error_callback=errors.append,
    )

    assert not completed
    assert errors
    assert "analysis failed" in errors[0].lower()


def test_ml_summary_displays_percentage_without_scaling_twice():
    summary = _build_ai_summary(
        {"prediction_label": "Stego", "confidence": 81.5},
        confidence=77.0,
        status="Threat",
    )

    assert "81.5%" in summary
    assert "8150.0%" not in summary
