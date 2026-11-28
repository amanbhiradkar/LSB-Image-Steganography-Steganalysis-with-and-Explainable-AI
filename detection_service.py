from pathlib import Path

from audio_detector import analyze_audio
from feature_extraction.feature_extractor import extract_features
from file_identifier import identify_file_type
from image_detector import analyze_image
from ml.predict import predict_pipeline
from office_detector import analyze_office_file
from pdf_detector import analyze_pdf
from text_detector import analyze_text
from video_detector import analyze_video


MODEL_PATH = Path(__file__).resolve().parent / "models" / "trained_model.pkl"


def _build_ml_prediction(detector_result):
    """Try to build an ML prediction from the detector result without breaking analysis."""
    try:
        feature_data = extract_features(detector_result)
        features = feature_data.get("features", [])
        if not features:
            return {
                "prediction": None,
                "prediction_label": None,
                "confidence": None,
                "probabilities": {},
                "message": "Feature extraction produced no numeric features.",
            }

        if not MODEL_PATH.exists():
            return {
                "prediction": None,
                "prediction_label": None,
                "confidence": None,
                "probabilities": {},
                "message": f"ML model not found at {MODEL_PATH}",
            }

        prediction_result = predict_pipeline(str(MODEL_PATH), feature_data)
        if not isinstance(prediction_result, dict):
            raise ValueError("Prediction pipeline returned an invalid result")

        return prediction_result
    except Exception as exc:
        return {
            "prediction": None,
            "prediction_label": None,
            "confidence": None,
            "probabilities": {},
            "message": f"ML prediction failed: {exc}",
        }


def analyze_file(file_path):
    """Dispatch a file to the appropriate detector based on its identified type."""
    try:
        file_type = identify_file_type(file_path)
    except Exception as exc:
        return {
            "success": False,
            "file_type": "unknown",
            "detector_used": None,
            "analysis_result": {"message": f"Unable to identify file type: {exc}"},
            "ml_prediction": {
                "prediction": None,
                "prediction_label": None,
                "confidence": None,
                "probabilities": {},
                "message": f"ML prediction failed: {exc}",
            },
        }

    detector_map = {
        "image": ("image_detector.analyze_image", analyze_image),
        "audio": ("audio_detector.analyze_audio", analyze_audio),
        "video": ("video_detector.analyze_video", analyze_video),
        "text": ("text_detector.analyze_text", analyze_text),
        "pdf": ("pdf_detector.analyze_pdf", analyze_pdf),
        "office": ("office_detector.analyze_office_file", analyze_office_file),
    }

    if file_type not in detector_map:
        return {
            "success": False,
            "file_type": file_type,
            "detector_used": None,
            "analysis_result": {"message": f"Detector not implemented for file type '{file_type}'."},
            "ml_prediction": {
                "prediction": None,
                "prediction_label": None,
                "confidence": None,
                "probabilities": {},
                "message": f"ML prediction failed: Detector not implemented for file type '{file_type}'.",
            },
        }

    detector_name, detector_function = detector_map[file_type]
    try:
        analysis_result = detector_function(file_path)
        if not isinstance(analysis_result, dict):
            raise ValueError("Detector returned an invalid result")
        detector_message = analysis_result.get("message")
        if isinstance(detector_message, str) and " analysis failed:" in detector_message.lower():
            raise ValueError(detector_message)

        ml_prediction = _build_ml_prediction(analysis_result)
        return {
            "success": True,
            "file_type": file_type,
            "detector_used": detector_name,
            "analysis_result": analysis_result,
            "ml_prediction": ml_prediction,
        }
    except Exception as exc:
        return {
            "success": False,
            "file_type": file_type,
            "detector_used": detector_name,
            "analysis_result": {"message": f"{detector_name} failed: {exc}"},
            "ml_prediction": {
                "prediction": None,
                "prediction_label": None,
                "confidence": None,
                "probabilities": {},
                "message": f"ML prediction failed: {exc}",
            },
        }
