"""Train and evaluate a simple machine-learning classifier for steganography detection."""

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split


# Labels are strictly binary: 0 = clean sample, 1 = stego sample.
VALID_LABELS = {0, 1}


def load_dataset(csv_path: str) -> pd.DataFrame:
    """Load and validate a dataset CSV file."""
    path = Path(csv_path)
    if not path.exists():
        raise FileNotFoundError(f"Dataset file does not exist: {path}")
    if not path.is_file():
        raise ValueError(f"Path is not a file: {path}")

    dataframe = pd.read_csv(path)
    if dataframe.empty:
        raise ValueError(f"Dataset file is empty: {path}")

    return dataframe


def _validate_labels(labels: pd.Series) -> pd.Series:
    """Validate that a label column contains only the values 0 and 1.

    Accepts labels stored as ints, floats (e.g. 0.0 / 1.0), or bools, and
    normalizes them to a clean int Series. Raises a helpful ValueError for
    anything else (missing values, out-of-range values, non-numeric values).
    """
    if labels.isna().any():
        raise ValueError(
            "The 'label' column contains missing values. Every row must be "
            "labeled 0 (clean) or 1 (stego)."
        )

    try:
        numeric_labels = labels.astype(float)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            "The 'label' column must contain only numeric values (0 or 1)."
        ) from exc

    # Reject anything that isn't a whole number (e.g. 0.5) before rounding to int.
    if not np.all(np.isclose(numeric_labels, numeric_labels.round())):
        raise ValueError(
            "The 'label' column must contain only whole-number values 0 or 1."
        )

    int_labels = numeric_labels.round().astype(int)
    unique_values = set(int_labels.unique().tolist())

    if not unique_values.issubset(VALID_LABELS):
        invalid = sorted(unique_values - VALID_LABELS)
        raise ValueError(
            f"The 'label' column must contain only 0 (clean) or 1 (stego). "
            f"Found invalid label value(s): {invalid}"
        )

    if not unique_values:
        raise ValueError("The 'label' column contains no values.")

    return int_labels


def prepare_data(dataframe: pd.DataFrame) -> Tuple[pd.DataFrame, pd.Series]:
    """Separate features and labels from the dataset.

    This also performs the cleanup required to safely train a single model on
    a mixed-file-type dataset produced by the fixed feature schema in
    feature_extraction.feature_extractor:

    - Missing values (NaN) in feature columns are replaced with 0.
    - Any non-numeric (object/string) columns, such as the dataset's
      `file_type` column, are automatically dropped -- only numeric feature
      columns are kept for training.
    - The 'label' column is validated to contain only 0 or 1.
    - Basic dataset statistics are printed before the train/test split.
    """
    if not isinstance(dataframe, pd.DataFrame):
        raise TypeError("Input must be a pandas DataFrame")

    if "label" not in dataframe.columns:
        raise ValueError("Dataset must contain a 'label' column")

    working_frame = dataframe.copy()

    # Validate and normalize the label column first, then drop it from the
    # pool of candidate feature columns.
    y = _validate_labels(working_frame["label"])
    candidate_columns = [column for column in working_frame.columns if column != "label"]

    if not candidate_columns:
        raise ValueError("Dataset must contain at least one feature column")

    # Keep only numeric feature columns. Anything non-numeric (e.g. the
    # `file_type` column, or any stray string/object column from a detector)
    # is dropped automatically rather than crashing training.
    numeric_columns = [
        column for column in candidate_columns if pd.api.types.is_numeric_dtype(working_frame[column])
    ]
    dropped_columns = [column for column in candidate_columns if column not in numeric_columns]

    if dropped_columns:
        print(f"Dropping non-numeric column(s): {dropped_columns}")

    if not numeric_columns:
        raise ValueError(
            "Dataset must contain at least one numeric feature column after "
            "removing non-numeric columns."
        )

    feature_columns = numeric_columns
    X = working_frame[feature_columns].copy()

    # Replace any missing feature values with 0. This keeps the pipeline
    # robust even if a detector failed to populate a subset of the fixed
    # feature schema for a given file type.
    X = X.fillna(0)

    clean_samples = int((y == 0).sum())
    stego_samples = int((y == 1).sum())

    print("Dataset statistics:")
    print(f"  Total samples:   {len(X)}")
    print(f"  Number of features: {len(feature_columns)}")
    print(f"  Clean samples:   {clean_samples}")
    print(f"  Stego samples:   {stego_samples}")

    return X, y


def split_dataset(X: pd.DataFrame, y: pd.Series) -> Tuple[pd.DataFrame, pd.DataFrame, pd.Series, pd.Series]:
    """Split the dataset into training and testing sets."""
    if not isinstance(X, pd.DataFrame):
        raise TypeError("X must be a pandas DataFrame")
    if not isinstance(y, pd.Series):
        raise TypeError("y must be a pandas Series")

    try:
        return train_test_split(
            X,
            y,
            test_size=0.2,
            random_state=42,
            stratify=y,
        )
    except ValueError:
        return train_test_split(
            X,
            y,
            test_size=0.2,
            random_state=42,
        )


def train_model(X_train: pd.DataFrame, y_train: pd.Series) -> RandomForestClassifier:
    """Train a RandomForestClassifier on the provided training data."""
    if not isinstance(X_train, pd.DataFrame):
        raise TypeError("X_train must be a pandas DataFrame")
    if not isinstance(y_train, pd.Series):
        raise TypeError("y_train must be a pandas Series")

    # n_estimators=300 and class_weight="balanced" give a more robust model
    # for a mixed-file-type dataset where the clean/stego ratio can vary
    # across file types. n_jobs=-1 uses all available CPU cores.
    model = RandomForestClassifier(
        n_estimators=300,
        max_depth=None,
        random_state=42,
        n_jobs=-1,
        class_weight="balanced",
    )
    model.fit(X_train, y_train)
    return model


def evaluate_model(
    model: RandomForestClassifier,
    X_test: pd.DataFrame,
    y_test: pd.Series,
    X_train: Optional[pd.DataFrame] = None,
) -> Dict[str, Any]:
    """Evaluate the trained classifier and return the requested metrics.

    `X_train` is optional and only used to report the number of training
    samples in the returned metrics; passing it does not change how the
    model is evaluated.
    """
    if not isinstance(X_test, pd.DataFrame):
        raise TypeError("X_test must be a pandas DataFrame")
    if not isinstance(y_test, pd.Series):
        raise TypeError("y_test must be a pandas Series")

    predictions = model.predict(X_test)

    f1 = float(f1_score(y_test, predictions, zero_division=0))

    return {
        "accuracy": float(accuracy_score(y_test, predictions)),
        "precision": float(precision_score(y_test, predictions, zero_division=0)),
        "recall": float(recall_score(y_test, predictions, zero_division=0)),
        "f1_score": f1,
        "f1": f1,
        "confusion_matrix": confusion_matrix(y_test, predictions).tolist(),
        "number_of_training_samples": int(len(X_train)) if X_train is not None else 0,
        "number_of_test_samples": int(len(X_test)),
        "number_of_features": int(X_test.shape[1]),
    }


def save_model(model: RandomForestClassifier, output_path: str) -> str:
    """Persist the trained model to disk."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, path)
    return str(path)


def _save_feature_importance(
    model: RandomForestClassifier, feature_names: List[str], output_dir: Path
) -> str:
    """Save feature importances (sorted descending) to models/feature_importance.csv.

    Works automatically for any feature count/order produced by the current
    feature schema -- nothing about the feature names or count is hardcoded.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    importance_path = output_dir / "feature_importance.csv"

    importances = getattr(model, "feature_importances_", None)
    if importances is None or len(importances) != len(feature_names):
        # Defensive fallback: if the model doesn't expose importances (or the
        # lengths don't line up for some reason), still write a valid file
        # with zeroed importances rather than crashing the pipeline.
        importances = [0.0] * len(feature_names)

    importance_frame = pd.DataFrame(
        {"feature": feature_names, "importance": importances}
    ).sort_values(by="importance", ascending=False, ignore_index=True)

    importance_frame.to_csv(importance_path, index=False)
    return str(importance_path)


def _save_feature_schema(feature_names: List[str], output_dir: Path) -> str:
    """Save the exact feature column order used during training to models/feature_schema.pkl.

    This must be loaded and applied at prediction time so incoming feature
    vectors are always aligned to the same column order the model was
    trained on, regardless of file type.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    schema_path = output_dir / "feature_schema.pkl"
    joblib.dump(list(feature_names), schema_path)
    return str(schema_path)


def train_pipeline(csv_path: str, model_output_path: str) -> Dict[str, Any]:
    """Run the full training workflow and return the saved model path and metrics."""
    print("Loading dataset...")
    dataframe = load_dataset(csv_path)

    print("Preparing data...")
    X, y = prepare_data(dataframe)

    X_train, X_test, y_train, y_test = split_dataset(X, y)

    print("Training RandomForest...")
    model = train_model(X_train, y_train)

    print("Evaluating...")
    metrics = evaluate_model(model, X_test, y_test, X_train=X_train)

    print("Saving model...")
    model_path = save_model(model, model_output_path)

    model_dir = Path(model_path).parent
    feature_names = list(X.columns)
    feature_importance_path = _save_feature_importance(model, feature_names, model_dir)
    feature_schema_path = _save_feature_schema(feature_names, model_dir)

    print("Done.")

    return {
        "success": True,
        "model_path": model_path,
        "feature_importance_path": feature_importance_path,
        "feature_schema_path": feature_schema_path,
        "metrics": metrics,
    }


def main() -> None:
    """Run the training pipeline from the project root using the default dataset and model paths."""
    try:
        project_root = Path(__file__).resolve().parents[1]
        dataset_path = project_root / "datasets" / "train_dataset.csv"
        model_output_path = project_root / "models" / "trained_model.pkl"

        summary = train_pipeline(str(dataset_path), str(model_output_path))
        print(summary)
    except Exception as exc:  # pragma: no cover - CLI error handling
        error_summary: Dict[str, Any] = {
            "success": False,
            "error": str(exc),
        }
        print(error_summary)


if __name__ == "__main__":
    main()