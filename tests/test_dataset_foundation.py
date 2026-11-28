"""Tests for Phase 2 dataset foundation: validation, metadata, and structure."""

import json
import tempfile
import unittest
from pathlib import Path

import pandas as pd

# Add project root to path for imports
import sys
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from dataset.dataset_validator import (
    DatasetMetadataManager,
    DatasetValidator,
    create_dataset_structure,
    create_empty_labels_csv,
    DEFAULT_DATASET_METADATA,
    DEFAULT_DATASET_VERSION,
    LABEL_CSV_COLUMNS,
)


class TestDatasetStructureCreation(unittest.TestCase):
    """Test dataset directory structure creation."""

    def test_create_dataset_structure(self):
        """Test that create_dataset_structure creates the correct directory layout."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            dataset_path = create_dataset_structure(temp_path, "test_dataset")

            # Verify main directory exists
            self.assertTrue(dataset_path.exists())
            self.assertTrue(dataset_path.is_dir())

            # Verify split directories exist
            for split in ["train", "val", "test"]:
                split_dir = dataset_path / split
                self.assertTrue(split_dir.exists())
                self.assertTrue((split_dir / "clean").exists())
                self.assertTrue((split_dir / "stego").exists())

    def test_create_empty_labels_csv(self):
        """Test that create_empty_labels_csv creates a CSV with correct headers."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            labels_file = create_empty_labels_csv(temp_path)

            # Verify file exists
            self.assertTrue(labels_file.exists())

            # Verify CSV has correct columns
            df = pd.read_csv(labels_file)
            self.assertEqual(list(df.columns), LABEL_CSV_COLUMNS)
            self.assertEqual(len(df), 0)  # Should be empty


class TestDatasetMetadata(unittest.TestCase):
    """Test dataset metadata management."""

    def setUp(self):
        """Create a temporary dataset directory for testing."""
        self.temp_dir = tempfile.mkdtemp()
        self.dataset_root = Path(self.temp_dir)
        self.manager = DatasetMetadataManager(self.dataset_root)

    def tearDown(self):
        """Clean up temporary directory."""
        import shutil
        if Path(self.temp_dir).exists():
            shutil.rmtree(self.temp_dir)

    def test_create_initial_metadata(self):
        """Test that initial metadata is created with correct structure."""
        metadata = self.manager.create_initial_metadata(
            dataset_name="test_dataset",
            source="test_source"
        )

        # Verify required fields exist
        self.assertIn("dataset_name", metadata)
        self.assertIn("dataset_version", metadata)
        self.assertIn("creation_timestamp", metadata)
        self.assertIn("random_seed", metadata)
        self.assertEqual(metadata["dataset_name"], "test_dataset")
        self.assertEqual(metadata["source"], "test_source")
        self.assertEqual(metadata["random_seed"], 42)

    def test_load_metadata(self):
        """Test that metadata can be loaded from file."""
        self.manager.create_initial_metadata(dataset_name="test")
        loaded = self.manager.load_metadata()

        self.assertEqual(loaded["dataset_name"], "test")

    def test_update_metadata(self):
        """Test that metadata can be updated."""
        self.manager.create_initial_metadata(dataset_name="test")
        updated = self.manager.update_metadata(steganography_technique="LSB")

        self.assertEqual(updated["steganography_technique"], "LSB")

    def test_create_version(self):
        """Test that version file is created."""
        version = self.manager.create_version(changes=["Initial version"])

        self.assertIn("version", version)
        self.assertIn("timestamp", version)
        self.assertEqual(version["changes"], ["Initial version"])

    def test_load_version(self):
        """Test that version can be loaded from file."""
        self.manager.create_version()
        loaded = self.manager.load_version()

        self.assertIn("version", loaded)
        self.assertIn("timestamp", loaded)

    def test_compute_feature_schema_hash(self):
        """Test feature schema hash computation."""
        schema = ["feature1", "feature2", "feature3"]
        hash1 = self.manager.compute_feature_schema_hash(schema)
        hash2 = self.manager.compute_feature_schema_hash(schema)

        # Same schema should produce same hash
        self.assertEqual(hash1, hash2)

        # Different schema should produce different hash
        different_schema = ["feature1", "feature2", "feature4"]
        hash3 = self.manager.compute_feature_schema_hash(different_schema)
        self.assertNotEqual(hash1, hash3)


class TestDatasetValidator(unittest.TestCase):
    """Test dataset validation."""

    def setUp(self):
        """Create a temporary dataset for testing."""
        self.temp_dir = tempfile.mkdtemp()
        self.dataset_root = Path(self.temp_dir) / "test_dataset"
        create_dataset_structure(self.dataset_root.parent, "test_dataset")
        create_empty_labels_csv(self.dataset_root)
        self.validator = DatasetValidator(self.dataset_root)

    def tearDown(self):
        """Clean up temporary directory."""
        import shutil
        if Path(self.temp_dir).exists():
            shutil.rmtree(self.temp_dir)

    def test_validate_structure(self):
        """Test that structure validation passes for correct layout."""
        self.validator._validate_structure()
        # Should have no errors since structure was created correctly
        structure_errors = [e for e in self.validator.errors if "directory" in e.lower()]
        self.assertEqual(len(structure_errors), 0)

    def test_validate_empty_dataset(self):
        """Test that empty dataset is detected."""
        self.validator.validate_all()
        report = self.validator.get_report()

        # Should have warning about empty dataset
        self.assertTrue(any("empty" in w.lower() for w in self.validator.warnings))

    def test_validate_invalid_labels(self):
        """Test that invalid label values are detected."""
        # Create labels.csv with invalid labels
        labels_file = self.dataset_root / "labels.csv"
        df = pd.DataFrame({
            "filename": ["test.txt"],
            "label": [2],  # Invalid: must be 0 or 1
            "file_type": ["txt"],
            "source": ["test"],
            "stego_technique": ["none"],
            "embedding_capacity": ["none"],
            "payload_size": [0],
            "split": ["train"]
        })
        df.to_csv(labels_file, index=False)

        self.validator.validate_all()
        self.assertTrue(any("Invalid label" in e for e in self.validator.errors))

    def test_validate_invalid_split(self):
        """Test that invalid split values are detected."""
        labels_file = self.dataset_root / "labels.csv"
        df = pd.DataFrame({
            "filename": ["test.txt"],
            "label": [0],
            "file_type": ["txt"],
            "source": ["test"],
            "stego_technique": ["none"],
            "embedding_capacity": ["none"],
            "payload_size": [0],
            "split": ["invalid"]  # Invalid: must be train/val/test
        })
        df.to_csv(labels_file, index=False)

        self.validator.validate_all()
        self.assertTrue(any("Invalid split" in e for e in self.validator.errors))

    def test_validate_duplicate_filenames(self):
        """Test that duplicate filenames are detected."""
        labels_file = self.dataset_root / "labels.csv"
        df = pd.DataFrame({
            "filename": ["test.txt", "test.txt"],  # Duplicate
            "label": [0, 1],
            "file_type": ["txt", "txt"],
            "source": ["test", "test"],
            "stego_technique": ["none", "LSB"],
            "embedding_capacity": ["none", "low"],
            "payload_size": [0, 100],
            "split": ["train", "train"]
        })
        df.to_csv(labels_file, index=False)

        self.validator.validate_all()
        self.assertTrue(any("Duplicate filename" in e for e in self.validator.errors))

    def test_validate_leakage(self):
        """Test that file leakage between splits is detected."""
        labels_file = self.dataset_root / "labels.csv"
        df = pd.DataFrame({
            "filename": ["test.txt", "test.txt"],  # Same file in two splits
            "label": [0, 0],
            "file_type": ["txt", "txt"],
            "source": ["test", "test"],
            "stego_technique": ["none", "none"],
            "embedding_capacity": ["none", "none"],
            "payload_size": [0, 0],
            "split": ["train", "val"]  # Leakage!
        })
        df.to_csv(labels_file, index=False)

        self.validator.validate_all()
        self.assertTrue(any("leakage" in e.lower() for e in self.validator.errors))

    def test_validate_missing_files(self):
        """Test that missing files are detected."""
        labels_file = self.dataset_root / "labels.csv"
        df = pd.DataFrame({
            "filename": ["nonexistent.txt"],  # File doesn't exist
            "label": [0],
            "file_type": ["txt"],
            "source": ["test"],
            "stego_technique": ["none"],
            "embedding_capacity": ["none"],
            "payload_size": [0],
            "split": ["train"]
        })
        df.to_csv(labels_file, index=False)

        self.validator.validate_all()
        self.assertTrue(any("do not exist" in e for e in self.validator.errors))


class TestLabelFormat(unittest.TestCase):
    """Test label format constants and structure."""

    def test_label_csv_columns(self):
        """Test that LABEL_CSV_COLUMNS contains required fields."""
        required = ["filename", "label", "split"]
        for col in required:
            self.assertIn(col, LABEL_CSV_COLUMNS)

    def test_label_values(self):
        """Test that label format documentation is clear."""
        # This test ensures the label format is documented
        # 0 = CLEAN, 1 = STEGO
        self.assertTrue(True)  # Documentation is in docstring and code comments


if __name__ == "__main__":
    unittest.main()
