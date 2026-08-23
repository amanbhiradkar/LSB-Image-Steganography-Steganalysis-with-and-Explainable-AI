"""Load a trained model and make predictions from detector-derived feature vectors."""

from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import joblib
import pandas as pd


def load_model(model_path: str) -> Any:
    """Load a trained scikit-learn model from disk."""
    path = Path(model_path)
    if not path.exists():
        raise FileNotFoundError(f"Model file does not exist: {path}")
    if not path.is_file():
        raise ValueError(f"Path is not a file: {path}")

    try:
        model = joblib.load(path)
    except Exception as exc:
        raise RuntimeError(f"Unable to load model from {path}: {exc}") from exc

    return model


def prepare_features(features: Union[List[float], Dict[str, Any], None]) -> pd.DataFrame:
    """Convert input features into a one-row pandas DataFrame for prediction.

    Accepts either:
    - a plain list of numeric values, or
    - a feature-extractor style dictionary: {"features": [...], "feature_names": [...]}

    When `feature_names` are supplied alongside `features`, the returned
    DataFrame's columns are labeled with those names (in the same order the
    values were given). This lets `predict()` later realign the columns to
    whatever order the trained model expects, rather than assuming the
    incoming order already matches the model.

    When no `feature_names` are supplied (a plain list was passed, or the
    dictionary omitted them), the DataFrame keeps pandas' default
    positional column labels (0, 1, 2, ...), exactly like before.
    """
    if features is None:
        raise ValueError("Features cannot be None")

    feature_names: Optional[List[str]] = None

    if isinstance(features, dict):
        if "features" in features and isinstance(features["features"], list):
            values = features["features"]
        else:
            raise ValueError("Feature dictionary must contain a 'features' list")

        supplied_names = features.get("feature_names")
        if supplied_names is not None:
            if not isinstance(supplied_names, list):
                raise TypeError("'feature_names' must be a list of strings")
            feature_names = supplied_names
    elif isinstance(features, list):
        values = features
    else:
        raise TypeError("Features must be provided as a list or a feature-extractor dictionary")

    if not values:
        raise ValueError("Feature list cannot be empty")

    if not all(isinstance(value, (int, float, bool)) for value in values):
        raise TypeError("All feature values must be numeric")

    if feature_names is not None and len(feature_names) != len(values):
        raise ValueError(
            f"'feature_names' length ({len(feature_names)}) does not match "
            f"'features' length ({len(values)})"
        )

    numeric_values = [float(value) for value in values]

    if feature_names is not None:
        return pd.DataFrame([numeric_values], columns=feature_names)

    return pd.DataFrame([numeric_values])


def _align_features_to_model_schema(
    prepared_features: pd.DataFrame, model_feature_names: List[str]
) -> pd.DataFrame:
    """Reorder/complete `prepared_features` to match `model.feature_names_in_`.

    Two cases are handled:

    1. Named columns (feature_extractor supplied `feature_names`):
       A new DataFrame is built with exactly `model_feature_names` as its
       columns. Any column the model expects that is present in
       `prepared_features` is copied over by name (regardless of its
       original position); any expected column that is missing is filled
       with 0. Any column in `prepared_features` that the model does not
       expect is simply ignored. This never raises a pandas length-mismatch
       error, since the target frame is always built at the model's exact
       width.

    2. Unnamed/positional columns (a plain list was passed with no
       `feature_names`): there is no name to align by, so the only safe
       option is a strict length check against `model_feature_names`. If the
       lengths match, the columns are renamed positionally (old behavior).
       If they don't, a clear, actionable exception is raised instead of
       letting pandas raise a raw "Length mismatch" error.
    """
    has_named_columns = all(isinstance(column, str) for column in prepared_features.columns)

    if has_named_columns:
        overlap = set(prepared_features.columns) & set(model_feature_names)
        if not overlap:
            raise ValueError(
                "Missing required feature names: none of the supplied "
                "feature_names match the features the model was trained on."
            )

        aligned = pd.DataFrame(0.0, index=prepared_features.index, columns=model_feature_names)
        for column in overlap:
            aligned[column] = prepared_features[column].values
        return aligned

    # No usable names were supplied -- fall back to strict positional
    # alignment, which requires the exact same number of features.
    supplied_count = prepared_features.shape[1]
    expected_count = len(model_feature_names)

    if supplied_count != expected_count:
        raise ValueError(
            f"Model expects {expected_count} features but received {supplied_count}. "
            "Pass a feature-extractor dictionary with 'feature_names' so features "
            "can be aligned by name instead of position."
        )

    aligned = prepared_features.copy()
    aligned.columns = model_feature_names
    return aligned


def predict(model: Any, features: Union[List[float], Dict[str, Any], None]) -> Dict[str, Any]:
    """Predict the class label for a single feature vector.

    If the model exposes `feature_names_in_` (as scikit-learn models trained
    on a DataFrame do), the prepared features are realigned to that exact
    column order before prediction -- filling any feature the model expects
    but wasn't supplied with 0, and ignoring any extra features that aren't
    part of the model's schema. This makes prediction safe for a model
    trained on the unified, fixed feature schema (see
    feature_extraction.feature_extractor.FEATURE_SCHEMA), even when a caller
    supplies features in a different order or a partial subset.

    If the model does not expose `feature_names_in_`, prediction falls back
    to the original behavior of using the prepared features exactly as
    built by `prepare_features`.
    """
    prepared_features = prepare_features(features)

    if not hasattr(model, "predict"):
        raise TypeError("Loaded model does not support prediction")

    model_feature_names = getattr(model, "feature_names_in_", None)
    if model_feature_names is not None:
        prepared_features = _align_features_to_model_schema(
            prepared_features, list(model_feature_names)
        )
    # else: no schema exposed by the model -- use prepared_features as-is,
    # preserving the original (pre-schema) behavior.

    prediction = int(model.predict(prepared_features)[0])
    prediction_label = "Stego" if prediction == 1 else "Clean"

    probabilities = None
    if hasattr(model, "predict_proba"):
        try:
            probability_values = model.predict_proba(prepared_features)[0]
            if len(probability_values) >= 2:
                clean_probability = float(probability_values[0])
                stego_probability = float(probability_values[1])
                probabilities = {
                    "clean": clean_probability,
                    "stego": stego_probability,
                }
        except Exception:
            probabilities = None

    if probabilities is None:
        probabilities = {
            "clean": 0.0,
            "stego": 0.0,
        }

    confidence = 0.0
    if probabilities is not None:
        if prediction == 1:
            confidence = float(probabilities.get("stego", 0.0) * 100.0)
        else:
            confidence = float(probabilities.get("clean", 0.0) * 100.0)

    return {
        "prediction": prediction,
        "prediction_label": prediction_label,
        "confidence": round(confidence, 2),
        "probabilities": {
            "clean": round(float(probabilities.get("clean", 0.0)), 4),
            "stego": round(float(probabilities.get("stego", 0.0)), 4),
        },
    }


def predict_pipeline(model_path: str, features: Union[List[float], Dict[str, Any], None]) -> Dict[str, Any]:
    """Load a model, prepare features, and return the prediction result."""
    model = load_model(model_path)
    return predict(model, features)