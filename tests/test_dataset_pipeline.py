import csv
from pathlib import Path

import pandas as pd
import pytest

from dataset import dataset_builder
from dataset.dataset_validator import DatasetValidator
from feature_extraction.feature_extractor import FEATURE_SCHEMA
from ml.build_dataset import _resolve_dataset_folders
from ml.train import prepare_data, split_train_validation_test


def test_training_csv_template_has_schema_but_no_samples():
    template = Path(__file__).resolve().parents[1] / "datasets" / "train_dataset.csv"
    dataframe = pd.read_csv(template)

    assert set(FEATURE_SCHEMA).issubset(dataframe.columns)
    assert {"file_type", "label"}.issubset(dataframe.columns)
    assert dataframe.empty


def test_empty_folder_build_does_not_replace_existing_dataset(tmp_path):
    clean_folder = tmp_path / "clean"
    stego_folder = tmp_path / "stego"
    clean_folder.mkdir()
    stego_folder.mkdir()
    output = tmp_path / "training.csv"
    output.write_text("existing dataset must remain untouched\n", encoding="utf-8")

    result = dataset_builder.build_dataset(clean_folder, stego_folder, output)

    assert result["dataset_size"] == 0
    assert result["status"] == "failed"
    assert output.read_text(encoding="utf-8") == "existing dataset must remain untouched\n"


def test_feature_builder_rejects_failed_detector_result(tmp_path, monkeypatch):
    sample = tmp_path / "sample.txt"
    sample.write_text("not a verified sample", encoding="utf-8")
    monkeypatch.setattr(
        dataset_builder,
        "analyze_file",
        lambda _: {
            "success": False,
            "analysis_result": {"message": "Text analysis failed: invalid file"},
        },
    )

    assert dataset_builder._build_feature_row(sample, label=0) is None


def test_labels_reader_rejects_fractional_and_path_escape_labels(tmp_path):
    labels = tmp_path / "labels.csv"
    labels.write_text("filename,label\nsample.txt,0.5\n", encoding="utf-8")
    with pytest.raises(ValueError, match="labels must be 0 or 1"):
        dataset_builder._read_labels_csv(labels)

    with pytest.raises(ValueError, match="relative path"):
        dataset_builder._resolve_labeled_file_path(tmp_path, "../outside.txt")


def test_labels_reader_uses_only_training_split(tmp_path):
    labels = tmp_path / "labels.csv"
    with labels.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(["filename", "label", "split"])
        writer.writerows(
            [
                ["train/clean.txt", 0, "train"],
                ["val/clean.txt", 0, "val"],
                ["test/stego.txt", 1, "test"],
            ]
        )

    assert dataset_builder._read_labels_csv(labels) == [("train/clean.txt", 0)]


def test_dataset_folder_discovery_does_not_select_test_split(tmp_path):
    train_clean = tmp_path / "train" / "clean"
    train_stego = tmp_path / "train" / "stego"
    test_cover = tmp_path / "test" / "cover"
    test_stego = tmp_path / "test" / "stego"
    for folder in (train_clean, train_stego, test_cover, test_stego):
        folder.mkdir(parents=True)

    assert _resolve_dataset_folders(tmp_path) == (train_clean, train_stego)


def test_training_rejects_invalid_labels_and_feature_schema():
    with pytest.raises(ValueError, match="whole-number"):
        prepare_data(pd.DataFrame({"feature": [1.0, 2.0], "label": [0, 0.5]}))

    with pytest.raises(ValueError, match="feature schema"):
        prepare_data(pd.DataFrame({"unexpected_feature": [1.0, 2.0], "label": [0, 1]}))


def test_training_requires_both_classes_and_sufficient_split_samples():
    features = pd.DataFrame({"one": range(6)})
    labels = pd.Series([0, 0, 0, 1, 1, 1])

    with pytest.raises(ValueError, match="At least four samples per class"):
        split_train_validation_test(features, labels)


def test_dataset_validator_rejects_paths_outside_dataset_root(tmp_path):
    dataset_root = tmp_path / "dataset"
    labels = dataset_root / "labels.csv"
    dataset_root.mkdir()
    labels.write_text("filename,label,split\n../outside.txt,0,train\n", encoding="utf-8")

    validator = DatasetValidator(dataset_root)
    validator.validate_all()

    assert any("outside the dataset root" in error for error in validator.errors)
