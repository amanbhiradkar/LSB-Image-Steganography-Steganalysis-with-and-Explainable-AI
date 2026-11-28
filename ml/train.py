"""Train and evaluate a simple machine-learning classifier for steganography detection."""

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, train_test_split

from feature_extraction.feature_extractor import FEATURE_SCHEMA


# Labels are strictly binary: 0 = clean sample, 1 = stego sample.
VALID_LABELS = {0, 1}


def load_dataset(csv_path: str) -> pd.DataFrame:
    """Load and validate a dataset CSV file."""
    path = Path(csv_path)
    if not path.exists():
        raise FileNotFoundError(f"Dataset file does not exist: {path}")
    if not path.is_file():
        raise ValueError(f"Path is not a file: {path}")

    try:
        dataframe = pd.read_csv(path)
    except pd.errors.EmptyDataError as exc:
        raise ValueError(
            f"Dataset file contains no training samples: {path}. "
            "Add labeled clean/stego rows with numeric feature columns before training."
        ) from exc
    if dataframe.empty:
        raise ValueError(
            f"Dataset file contains no training samples: {path}. "
            "Add labeled clean/stego rows with numeric feature columns before training."
        )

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
            "Dataset has no numeric training features after non-numeric columns "
            "were removed. Rebuild the feature CSV with numeric detector features "
            "and clean/stego labels before training."
        )

    missing_features = sorted(set(FEATURE_SCHEMA) - set(numeric_columns))
    unexpected_features = sorted(set(numeric_columns) - set(FEATURE_SCHEMA))
    if missing_features or unexpected_features:
        raise ValueError(
            "Dataset feature schema does not match the current 43-feature model "
            f"schema. Missing: {missing_features}; unexpected: {unexpected_features}."
        )

    feature_columns = numeric_columns
    X = working_frame[feature_columns].copy()

    # Replace any missing feature values with 0. This keeps the pipeline
    # robust even if a detector failed to populate a subset of the fixed
    # feature schema for a given file type.
    X = X.fillna(0)
    if not np.isfinite(X.to_numpy(dtype=float)).all():
        raise ValueError("Dataset features must contain only finite numeric values.")

    clean_samples = int((y == 0).sum())
    stego_samples = int((y == 1).sum())

    print("Dataset statistics:")
    print(f"  Total samples:   {len(X)}")
    print(f"  Number of features: {len(feature_columns)}")
    print(f"  Clean samples:   {clean_samples}")
    print(f"  Stego samples:   {stego_samples}")

    return X, y


def _safe_divide(numerator: float, denominator: float) -> float:
    """Return a safe division result that handles zero denominators."""
    if denominator == 0:
        return 0.0
    return float(numerator) / float(denominator)


def compute_binary_metrics(
    y_true: Sequence[int], y_pred: Sequence[int], y_prob: Optional[Sequence[float]] = None
) -> Dict[str, Any]:
    """Compute classification metrics and edge-case-safe rates for binary labels."""
    if not isinstance(y_true, (list, tuple, np.ndarray, pd.Series)):
        raise TypeError("y_true must be a sequence of binary labels")
    if not isinstance(y_pred, (list, tuple, np.ndarray, pd.Series)):
        raise TypeError("y_pred must be a sequence of predicted labels")

    true_values = np.asarray(y_true, dtype=int)
    pred_values = np.asarray(y_pred, dtype=int)
    cm = confusion_matrix(true_values, pred_values, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel().tolist() if cm.size == 4 else (0, 0, 0, 0)

    accuracy = float(accuracy_score(true_values, pred_values))
    precision = float(precision_score(true_values, pred_values, zero_division=0))
    recall = float(recall_score(true_values, pred_values, zero_division=0))
    f1 = float(f1_score(true_values, pred_values, zero_division=0))

    specificity = _safe_divide(tn, tn + fp)
    false_positive_rate = _safe_divide(fp, fp + tn)
    false_negative_rate = _safe_divide(fn, fn + tp)

    roc_auc = None
    if y_prob is not None:
        probability_values = np.asarray(y_prob, dtype=float)
        if len(np.unique(true_values)) > 1 and probability_values.size == len(true_values):
            try:
                roc_auc = float(roc_auc_score(true_values, probability_values))
            except ValueError:
                roc_auc = None

    metrics: Dict[str, Any] = {
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "f1_score": f1,
        "specificity": specificity,
        "false_positive_rate": false_positive_rate,
        "fpr": false_positive_rate,
        "false_negative_rate": false_negative_rate,
        "fnr": false_negative_rate,
        "confusion_matrix": cm.tolist(),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
    }
    if roc_auc is not None:
        metrics["roc_auc"] = roc_auc
        metrics["ROC-AUC"] = roc_auc
    return metrics


def split_dataset(X: pd.DataFrame, y: pd.Series, *, test_size: float = 0.2, random_state: int = 42) -> Tuple[pd.DataFrame, pd.DataFrame, pd.Series, pd.Series]:
    """Legacy 80/20 train/test splitter kept for compatibility."""
    if not isinstance(X, pd.DataFrame):
        raise TypeError("X must be a pandas DataFrame")
    if not isinstance(y, pd.Series):
        raise TypeError("y must be a pandas Series")

    try:
        return train_test_split(
            X,
            y,
            test_size=test_size,
            random_state=random_state,
            stratify=y,
        )
    except ValueError:
        return train_test_split(
            X,
            y,
            test_size=test_size,
            random_state=random_state,
        )


def split_train_validation_test(
    X: pd.DataFrame,
    y: pd.Series,
    *,
    validation_size: float = 0.15,
    test_size: float = 0.15,
    random_state: int = 42,
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.Series, pd.Series, pd.Series]:
    """Split the dataset into train, validation, and test sets with a deterministic seed."""
    if not isinstance(X, pd.DataFrame):
        raise TypeError("X must be a pandas DataFrame")
    if not isinstance(y, pd.Series):
        raise TypeError("y must be a pandas Series")

    if validation_size + test_size >= 1.0:
        raise ValueError("validation_size + test_size must be less than 1.0")

    class_counts = y.value_counts()
    if set(class_counts.index.tolist()) != VALID_LABELS:
        raise ValueError("Training data must contain both clean (0) and stego (1) samples.")
    if int(class_counts.min()) < 4:
        raise ValueError(
            "At least four samples per class are required for stratified "
            "train/validation/test splits."
        )

    X_train, X_temp, y_train, y_temp = train_test_split(
        X,
        y,
        test_size=validation_size + test_size,
        random_state=random_state,
        stratify=y,
    )

    relative_test_size = test_size / (validation_size + test_size)
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp,
        y_temp,
        test_size=relative_test_size,
        random_state=random_state,
        stratify=y_temp,
    )

    return X_train, X_val, X_test, y_train, y_val, y_test


def cross_validate_model(
    X: pd.DataFrame,
    y: pd.Series,
    model_factory: Optional[Any] = None,
    *,
    cv: int = 5,
    random_state: int = 42,
) -> Dict[str, Any]:
    """Perform stratified cross-validation on the training data only."""
    if model_factory is None:
        model_factory = lambda: RandomForestClassifier(
            n_estimators=300,
            max_depth=None,
            random_state=random_state,
            n_jobs=-1,
            class_weight="balanced",
        )

    min_class_count = int((y == 0).sum())
    min_class_count = min(min_class_count, int((y == 1).sum()))
    if min_class_count <= 1:
        cv_value = 2
    else:
        cv_value = min(cv, min_class_count)
        cv_value = max(2, cv_value)

    kfold = StratifiedKFold(n_splits=cv_value, shuffle=True, random_state=random_state)
    fold_metrics: List[Dict[str, Any]] = []

    for fold_index, (train_index, valid_index) in enumerate(kfold.split(X, y), start=1):
        model = model_factory()
        model.fit(X.iloc[train_index], y.iloc[train_index])
        predictions = model.predict(X.iloc[valid_index])
        probabilities = model.predict_proba(X.iloc[valid_index])[:, 1]
        metrics = compute_binary_metrics(y.iloc[valid_index], predictions, probabilities)
        metrics["fold"] = fold_index
        fold_metrics.append(metrics)

    metric_names = [
        "accuracy",
        "precision",
        "recall",
        "f1",
        "specificity",
        "false_positive_rate",
        "false_negative_rate",
    ]
    if fold_metrics and any("roc_auc" in item for item in fold_metrics):
        metric_names.append("roc_auc")

    summary: Dict[str, Any] = {
        "n_splits": cv_value,
        "folds": fold_metrics,
    }
    for metric_name in metric_names:
        values = [float(item[metric_name]) for item in fold_metrics if metric_name in item]
        if values:
            summary[f"mean_{metric_name}"] = float(np.mean(values))
            summary[f"std_{metric_name}"] = float(np.std(values))

    return summary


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
    probabilities = model.predict_proba(X_test)[:, 1] if hasattr(model, "predict_proba") else None
    metrics = compute_binary_metrics(y_test, predictions, probabilities)
    metrics.update(
        {
            "number_of_training_samples": int(len(X_train)) if X_train is not None else 0,
            "number_of_test_samples": int(len(X_test)),
            "number_of_features": int(X_test.shape[1]),
        }
    )
    return metrics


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


def _save_json(path: Path, payload: Dict[str, Any]) -> str:
    """Persist JSON content for metrics or experiment metadata."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
    return str(path)


def save_experiment_artifacts(
    model: RandomForestClassifier,
    feature_names: List[str],
    output_dir: Path,
    validation_metrics: Dict[str, Any],
    test_metrics: Dict[str, Any],
    cross_validation: Dict[str, Any],
    random_seed: int = 42,
    model_output_path: Optional[Path] = None,
) -> Dict[str, str]:
    """Save model, schema, metrics, and reproducibility metadata as artifacts."""
    output_dir.mkdir(parents=True, exist_ok=True)
    destination = model_output_path or output_dir / "trained_model.pkl"
    model_path = save_model(model, str(destination))
    feature_importance_path = _save_feature_importance(model, feature_names, output_dir)
    feature_schema_path = _save_feature_schema(feature_names, output_dir)
    _save_json(output_dir / "validation_metrics.json", validation_metrics)
    _save_json(output_dir / "test_metrics.json", test_metrics)
    _save_json(output_dir / "cross_validation.json", cross_validation)
    _save_json(
        output_dir / "experiment_metadata.json",
        {
            "random_seed": random_seed,
            "model_type": "RandomForestClassifier",
            "model_params": {
                "n_estimators": 300,
                "max_depth": None,
                "random_state": random_seed,
                "class_weight": "balanced",
                "n_jobs": -1,
            },
            "feature_count": len(feature_names),
            "feature_names": feature_names,
        },
    )
    return {
        "model_path": model_path,
        "feature_importance_path": feature_importance_path,
        "feature_schema_path": feature_schema_path,
        "validation_metrics_path": str(output_dir / "validation_metrics.json"),
        "test_metrics_path": str(output_dir / "test_metrics.json"),
        "cross_validation_path": str(output_dir / "cross_validation.json"),
        "experiment_metadata_path": str(output_dir / "experiment_metadata.json"),
    }


def train_pipeline(
    csv_path: str,
    model_output_path: str,
    *,
    overwrite: bool = False,
) -> Dict[str, Any]:
    """Run the full training workflow and return the saved model path and metrics."""
    print("Loading dataset...")
    dataframe = load_dataset(csv_path)

    print("Preparing data...")
    X, y = prepare_data(dataframe)

    model_path = Path(model_output_path)
    if model_path.exists() and not overwrite:
        raise FileExistsError(
            f"Refusing to overwrite existing model: {model_path}. "
            "Pass overwrite=True only after reviewing the dataset and evaluation metrics."
        )

    X_train, X_val, X_test, y_train, y_val, y_test = split_train_validation_test(
        X,
        y,
        validation_size=0.15,
        test_size=0.15,
        random_state=42,
    )

    print("Running cross-validation on the training split...")
    cross_validation = cross_validate_model(X_train, y_train, cv=5, random_state=42)

    print("Training RandomForest...")
    model = train_model(X_train, y_train)

    print("Evaluating validation and test splits...")
    validation_metrics = evaluate_model(model, X_val, y_val, X_train=X_train)
    test_metrics = evaluate_model(model, X_test, y_test, X_train=X_train)

    print("Saving model and metrics...")
    model_dir = Path(model_output_path).parent
    artifact_paths = save_experiment_artifacts(
        model,
        list(X.columns),
        model_dir,
        validation_metrics,
        test_metrics,
        cross_validation,
        random_seed=42,
        model_output_path=model_path,
    )

    print("Done.")

    return {
        "success": True,
        "model_path": artifact_paths["model_path"],
        "feature_importance_path": artifact_paths["feature_importance_path"],
        "feature_schema_path": artifact_paths["feature_schema_path"],
        "validation_metrics": validation_metrics,
        "test_metrics": test_metrics,
        "cross_validation": cross_validation,
        "artifacts": artifact_paths,
    }


def main() -> None:
    """Run the training pipeline from the project root using the default dataset and model paths."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Replace the existing bundled model after validating and evaluating the dataset.",
    )
    arguments = parser.parse_args()
    project_root = Path(__file__).resolve().parents[1]
    dataset_path = project_root / "datasets" / "train_dataset.csv"
    model_output_path = project_root / "models" / "trained_model.pkl"

    try:
        summary = train_pipeline(
            str(dataset_path),
            str(model_output_path),
            overwrite=arguments.overwrite,
        )
    except Exception as exc:  # pragma: no cover - CLI error handling
        print({"success": False, "error": str(exc)})
        raise SystemExit(1) from exc
    print(summary)


if __name__ == "__main__":
    main()