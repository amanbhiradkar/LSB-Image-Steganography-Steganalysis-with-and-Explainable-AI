"""Dataset validation and metadata management for research-quality steganography datasets.

This module provides:
- Dataset metadata structure and validation
- Dataset integrity checks (duplicates, leakage, labels)
- Dataset versioning and reproducibility tracking
- Label format validation

IMPORTANT: This module does NOT generate fake samples. It only provides the
foundation for managing legitimate research datasets.
"""

import hashlib
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import pandas as pd

logger = logging.getLogger(__name__)


# =============================================================================
# DATASET METADATA STRUCTURE
# =============================================================================

DEFAULT_DATASET_METADATA: Dict[str, Any] = {
    "dataset_name": "stego_dataset",
    "dataset_version": "1.0.0",
    "creation_timestamp": None,  # ISO 8601 format
    "source": "unknown",  # Where the samples came from
    "total_samples": 0,
    "clean_samples": 0,
    "stego_samples": 0,
    "class_ratio": None,  # clean:stego ratio
    "file_types": [],  # List of file extensions present
    "steganography_technique": "unknown",  # e.g., "LSB", "DCT", "HUGO"
    "embedding_capacity": None,  # e.g., "0.1 bpp", "high", "low"
    "payload_information": "unknown",  # Description of payload
    "random_seed": 42,  # Fixed seed for reproducibility
    "preprocessing": {
        "feature_schema_version": "1.0.0",
        "feature_schema_hash": None,  # Hash of FEATURE_SCHEMA
        "preprocessing_steps": [],  # List of preprocessing steps
    },
    "splits": {
        "train": {"clean": 0, "stego": 0},
        "val": {"clean": 0, "stego": 0},
        "test": {"clean": 0, "stego": 0},
    },
    "dataset_hash": None,  # Hash of all sample files
}


DEFAULT_DATASET_VERSION: Dict[str, Any] = {
    "version": "1.0.0",
    "timestamp": None,  # ISO 8601 format
    "sample_count": 0,
    "clean_count": 0,
    "stego_count": 0,
    "feature_schema_hash": None,
    "dataset_hash": None,
    "changes": [],  # List of changes from previous version
}


# =============================================================================
# LABEL FORMAT
# =============================================================================

# Expected columns in labels.csv
LABEL_CSV_COLUMNS = [
    "filename",  # Relative path to file
    "label",  # 0 = CLEAN, 1 = STEGO
    "file_type",  # Optional: file extension
    "source",  # Optional: source of the file
    "stego_technique",  # Optional: steganography technique (for stego files)
    "embedding_capacity",  # Optional: embedding capacity
    "payload_size",  # Optional: payload size in bytes
    "split",  # train/val/test
]


# =============================================================================
# DATASET VALIDATION
# =============================================================================

class DatasetValidationError(Exception):
    """Raised when dataset validation fails."""
    pass


class DatasetValidator:
    """Validates dataset integrity and correctness."""

    def __init__(self, dataset_root: Path):
        """
        Initialize validator for a dataset.

        Args:
            dataset_root: Path to dataset root directory (e.g., datasets/stego_dataset_v1)
        """
        self.dataset_root = Path(dataset_root)
        self.errors: List[str] = []
        self.warnings: List[str] = []

    def validate_all(self) -> bool:
        """
        Run all validation checks.

        Returns:
            True if dataset is valid, False otherwise.
        """
        self.errors = []
        self.warnings = []

        # Check dataset structure
        self._validate_structure()

        # Check metadata files
        self._validate_metadata()

        # Check labels.csv
        self._validate_labels_csv()

        # Check for duplicate filenames
        self._validate_no_duplicate_filenames()

        # Check for duplicate SHA-256 hashes
        self._validate_no_duplicate_hashes()

        # Check label validity
        self._validate_labels()

        # Check split consistency
        self._validate_splits()

        # Check for leakage between splits
        self._validate_no_leakage()

        # Check file existence
        self._validate_file_existence()

        # Check class counts
        self._validate_class_counts()

        return len(self.errors) == 0

    def get_report(self) -> Dict[str, Any]:
        """
        Get validation report.

        Returns:
            Dictionary with validation status, errors, and warnings.
        """
        return {
            "valid": len(self.errors) == 0,
            "errors": self.errors,
            "warnings": self.warnings,
            "error_count": len(self.errors),
            "warning_count": len(self.warnings),
        }

    def _validate_structure(self):
        """Validate dataset directory structure."""
        required_dirs = ["train", "val", "test"]
        for split in required_dirs:
            split_dir = self.dataset_root / split
            if not split_dir.exists():
                self.errors.append(f"Missing required directory: {split}/")
                continue

            clean_dir = split_dir / "clean"
            stego_dir = split_dir / "stego"

            if not clean_dir.exists():
                self.errors.append(f"Missing required directory: {split}/clean/")
            if not stego_dir.exists():
                self.errors.append(f"Missing required directory: {split}/stego/")

    def _validate_metadata(self):
        """Validate metadata files exist and are valid JSON."""
        metadata_file = self.dataset_root / "dataset_metadata.json"
        version_file = self.dataset_root / "dataset_version.json"

        if not metadata_file.exists():
            self.errors.append("Missing required file: dataset_metadata.json")
        else:
            try:
                with open(metadata_file, 'r') as f:
                    json.load(f)
            except json.JSONDecodeError as e:
                self.errors.append(f"Invalid JSON in dataset_metadata.json: {e}")

        if not version_file.exists():
            self.errors.append("Missing required file: dataset_version.json")
        else:
            try:
                with open(version_file, 'r') as f:
                    json.load(f)
            except json.JSONDecodeError as e:
                self.errors.append(f"Invalid JSON in dataset_version.json: {e}")

    def _validate_labels_csv(self):
        """Validate labels.csv exists and has correct format."""
        labels_file = self.dataset_root / "labels.csv"

        if not labels_file.exists():
            self.errors.append("Missing required file: labels.csv")
            return

        try:
            df = pd.read_csv(labels_file)
            if df.empty:
                self.errors.append("labels.csv is empty - EMPTY DATASET")
                return

            # Check required columns
            required_cols = ["filename", "label", "split"]
            missing_cols = [col for col in required_cols if col not in df.columns]
            if missing_cols:
                self.errors.append(f"labels.csv missing required columns: {missing_cols}")

        except Exception as e:
            self.errors.append(f"Error reading labels.csv: {e}")

    def _validate_no_duplicate_filenames(self):
        """Check for duplicate filenames in labels.csv."""
        labels_file = self.dataset_root / "labels.csv"

        if not labels_file.exists():
            return

        try:
            df = pd.read_csv(labels_file)
            if df.empty:
                return

            duplicates = df.loc[df["filename"].duplicated(keep=False), "filename"].dropna().unique().tolist()

            if duplicates:
                self.errors.append(f"Duplicate filenames found in labels.csv: {duplicates}")

        except Exception:
            pass  # Already reported in _validate_labels_csv

    def _validate_no_duplicate_hashes(self):
        """Check for duplicate SHA-256 hashes across all files."""
        # This requires computing hashes of all files
        # For now, just check if files exist and warn about potential duplicates
        labels_file = self.dataset_root / "labels.csv"

        if not labels_file.exists():
            return

        try:
            df = pd.read_csv(labels_file)
            if df.empty:
                return

            hashes: Dict[str, List[str]] = {}  # hash -> list of filenames

            for _, row in df.iterrows():
                filename = row["filename"]
                file_path = self._resolve_dataset_file(filename)
                if file_path is None or not file_path.is_file():
                    continue  # Will be reported in _validate_file_existence

                try:
                    file_hash = self._compute_file_hash(file_path)
                    if file_hash not in hashes:
                        hashes[file_hash] = []
                    hashes[file_hash].append(filename)
                except Exception:
                    pass

            duplicates = {h: files for h, files in hashes.items() if len(files) > 1}
            if duplicates:
                self.errors.append(f"Duplicate file hashes found: {duplicates}")

        except Exception:
            pass

    def _validate_labels(self):
        """Validate label values are 0 or 1."""
        labels_file = self.dataset_root / "labels.csv"

        if not labels_file.exists():
            return

        try:
            df = pd.read_csv(labels_file)
            if df.empty:
                return

            invalid_labels = df[~df["label"].isin([0, 1])]
            if not invalid_labels.empty:
                self.errors.append(f"Invalid label values found (must be 0 or 1): {invalid_labels['filename'].tolist()}")

        except Exception:
            pass

    def _validate_splits(self):
        """Validate split values are train/val/test."""
        labels_file = self.dataset_root / "labels.csv"

        if not labels_file.exists():
            return

        try:
            df = pd.read_csv(labels_file)
            if df.empty:
                return

            valid_splits = ["train", "val", "test"]
            invalid_splits = df[~df["split"].isin(valid_splits)]
            if not invalid_splits.empty:
                self.errors.append(f"Invalid split values found (must be train/val/test): {invalid_splits['filename'].tolist()}")

        except Exception:
            pass

    def _validate_no_leakage(self):
        """Check for file leakage between train/val/test splits."""
        labels_file = self.dataset_root / "labels.csv"

        if not labels_file.exists():
            return

        try:
            df = pd.read_csv(labels_file)
            if df.empty:
                return

            # Check if any filename appears in multiple splits
            filename_to_splits: Dict[str, Set[str]] = {}
            for _, row in df.iterrows():
                filename = row["filename"]
                split = row["split"]
                if filename not in filename_to_splits:
                    filename_to_splits[filename] = set()
                filename_to_splits[filename].add(split)

            leakage = {f: splits for f, splits in filename_to_splits.items() if len(splits) > 1}
            if leakage:
                self.errors.append(f"File leakage between splits detected: {leakage}")

        except Exception:
            pass

    def _validate_file_existence(self):
        """Check that all files referenced in labels.csv exist."""
        labels_file = self.dataset_root / "labels.csv"

        if not labels_file.exists():
            return

        try:
            df = pd.read_csv(labels_file)
            if df.empty:
                return

            missing_files = []
            for _, row in df.iterrows():
                filename = row["filename"]
                file_path = self._resolve_dataset_file(filename)
                if file_path is None or not file_path.is_file():
                    missing_files.append(filename)

            if missing_files:
                self.errors.append(
                    "Files referenced in labels.csv do not exist or resolve outside the dataset root: "
                    f"{missing_files}"
                )

        except Exception:
            pass

    def _validate_class_counts(self):
        """Validate that each split has both clean and stego samples."""
        labels_file = self.dataset_root / "labels.csv"

        if not labels_file.exists():
            return

        try:
            df = pd.read_csv(labels_file)
            if df.empty:
                self.warnings.append("Dataset is empty - no class counts to validate")
                return

            for split in ["train", "val", "test"]:
                split_df = df[df["split"] == split]
                if split_df.empty:
                    self.warnings.append(f"Split '{split}' has no samples")
                    continue

                clean_count = (split_df["label"] == 0).sum()
                stego_count = (split_df["label"] == 1).sum()

                if clean_count == 0:
                    self.warnings.append(f"Split '{split}' has no clean samples")
                if stego_count == 0:
                    self.warnings.append(f"Split '{split}' has no stego samples")

        except Exception:
            pass

    def _compute_file_hash(self, file_path: Path) -> str:
        """Compute SHA-256 hash of a file."""
        sha256_hash = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256_hash.update(chunk)
        return sha256_hash.hexdigest()

    def _resolve_dataset_file(self, filename: Any) -> Optional[Path]:
        """Resolve a labels.csv path while keeping it inside the dataset root."""
        if not isinstance(filename, str) or not filename.strip():
            return None

        relative_path = Path(filename)
        if relative_path.is_absolute():
            return None

        root = self.dataset_root.resolve()
        candidate = (root / relative_path).resolve()
        try:
            candidate.relative_to(root)
        except ValueError:
            return None
        return candidate


# =============================================================================
# DATASET METADATA MANAGEMENT
# =============================================================================

class DatasetMetadataManager:
    """Manages dataset metadata and versioning."""

    def __init__(self, dataset_root: Path):
        """
        Initialize metadata manager for a dataset.

        Args:
            dataset_root: Path to dataset root directory
        """
        self.dataset_root = Path(dataset_root)
        self.metadata_file = self.dataset_root / "dataset_metadata.json"
        self.version_file = self.dataset_root / "dataset_version.json"

    def create_initial_metadata(self, **kwargs) -> Dict[str, Any]:
        """
        Create initial dataset metadata.

        Args:
            **kwargs: Override default metadata fields

        Returns:
            The created metadata dictionary
        """
        metadata = DEFAULT_DATASET_METADATA.copy()
        metadata["creation_timestamp"] = datetime.now(timezone.utc).isoformat()
        metadata.update(kwargs)

        # Write to file
        self.metadata_file.parent.mkdir(parents=True, exist_ok=True)
        with open(self.metadata_file, 'w') as f:
            json.dump(metadata, f, indent=2)

        return metadata

    def load_metadata(self) -> Dict[str, Any]:
        """Load dataset metadata from file."""
        if not self.metadata_file.exists():
            raise FileNotFoundError(f"Metadata file not found: {self.metadata_file}")

        with open(self.metadata_file, 'r') as f:
            return json.load(f)

    def update_metadata(self, **kwargs) -> Dict[str, Any]:
        """
        Update dataset metadata.

        Args:
            **kwargs: Fields to update

        Returns:
            The updated metadata dictionary
        """
        metadata = self.load_metadata()
        metadata.update(kwargs)

        with open(self.metadata_file, 'w') as f:
            json.dump(metadata, f, indent=2)

        return metadata

    def create_version(self, changes: List[str] = None) -> Dict[str, Any]:
        """
        Create a new dataset version record.

        Args:
            changes: List of changes from previous version

        Returns:
            The created version dictionary
        """
        version = DEFAULT_DATASET_VERSION.copy()
        version["timestamp"] = datetime.now(timezone.utc).isoformat()

        if changes is not None:
            version["changes"] = changes

        # Write to file
        self.version_file.parent.mkdir(parents=True, exist_ok=True)
        with open(self.version_file, 'w') as f:
            json.dump(version, f, indent=2)

        return version

    def load_version(self) -> Dict[str, Any]:
        """Load dataset version from file."""
        if not self.version_file.exists():
            raise FileNotFoundError(f"Version file not found: {self.version_file}")

        with open(self.version_file, 'r') as f:
            return json.load(f)

    def compute_feature_schema_hash(self, feature_schema: List[str]) -> str:
        """
        Compute hash of feature schema for version tracking.

        Args:
            feature_schema: List of feature names

        Returns:
            SHA-256 hash of the feature schema
        """
        schema_str = ",".join(feature_schema)
        schema_bytes = schema_str.encode('utf-8')
        return hashlib.sha256(schema_bytes).hexdigest()

    def compute_dataset_hash(self) -> Optional[str]:
        """
        Compute hash of all sample files in the dataset.

        Returns:
            SHA-256 hash of all files, or None if dataset is empty
        """
        labels_file = self.dataset_root / "labels.csv"

        if not labels_file.exists():
            return None

        try:
            df = pd.read_csv(labels_file)
            if df.empty:
                return None

            # Collect all file hashes
            file_hashes = []
            for _, row in df.iterrows():
                filename = row["filename"]
                file_path = self._resolve_dataset_file(filename)
                if file_path is not None and file_path.is_file():
                    sha256_hash = hashlib.sha256()
                    with open(file_path, "rb") as f:
                        for chunk in iter(lambda: f.read(4096), b""):
                            sha256_hash.update(chunk)
                    file_hashes.append(sha256_hash.hexdigest())

            if not file_hashes:
                return None

            # Hash the concatenated hashes
            combined = ",".join(sorted(file_hashes))
            return hashlib.sha256(combined.encode('utf-8')).hexdigest()

        except Exception as e:
            logger.warning(f"Error computing dataset hash: {e}")
            return None


# =============================================================================
# DATASET STRUCTURE CREATION
# =============================================================================

def create_dataset_structure(
    dataset_root: Path,
    dataset_name: str = "stego_dataset_v1",
) -> Path:
    """
    Create the directory structure for a new dataset.

    Args:
        dataset_root: Parent directory for datasets (e.g., datasets/)
        dataset_name: Name of the dataset

    Returns:
        Path to the created dataset root
    """
    dataset_path = dataset_root / dataset_name

    # Create main directory
    dataset_path.mkdir(parents=True, exist_ok=True)

    # Create split directories
    for split in ["train", "val", "test"]:
        split_dir = dataset_path / split
        split_dir.mkdir(exist_ok=True)
        (split_dir / "clean").mkdir(exist_ok=True)
        (split_dir / "stego").mkdir(exist_ok=True)

    return dataset_path


def create_empty_labels_csv(dataset_root: Path) -> Path:
    """
    Create an empty labels.csv with the correct header.

    Args:
        dataset_root: Path to dataset root directory

    Returns:
        Path to the created labels.csv
    """
    labels_file = dataset_root / "labels.csv"

    df = pd.DataFrame(columns=LABEL_CSV_COLUMNS)
    df.to_csv(labels_file, index=False)

    return labels_file
