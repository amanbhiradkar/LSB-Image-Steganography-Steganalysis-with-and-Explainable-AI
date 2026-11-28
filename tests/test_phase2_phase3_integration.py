"""Regression tests for the detector/ML and LSB/report integration paths."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import joblib
import numpy as np
import pandas as pd
from PIL import Image

import detection_service
import processing.detection_service as processing_detection_service
import report_generator
from feature_extraction.feature_extractor import FEATURE_SCHEMA, extract_features
from image_detector import analyze_image
from ml.predict import load_model, predict
from ml.train import prepare_data, train_pipeline
from steganography import (
    calculate_mse,
    calculate_payload_size,
    calculate_psnr,
    calculate_ssim,
    embed_image,
    evaluate_steganography,
    extract_image,
)
from steganography.validation import IMAGE_PAYLOAD_HEADER_SIZE_BYTES


PROJECT_ROOT = Path(__file__).resolve().parents[1]
MODEL_PATH = PROJECT_ROOT / "models" / "trained_model.pkl"
FEATURE_SCHEMA_PATH = PROJECT_ROOT / "models" / "feature_schema.pkl"


class DetectorFeatureIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.cover_path = self.root / "cover.png"
        self.secret_path = self.root / "secret.png"
        self.stego_path = self.root / "stego.png"

        cover = np.random.default_rng(41).integers(
            0, 256, size=(128, 128, 3), dtype=np.uint8
        )
        secret = np.arange(8 * 8 * 3, dtype=np.uint8).reshape(8, 8, 3)
        Image.fromarray(cover).save(self.cover_path)
        Image.fromarray(secret).save(self.secret_path)
        embed_image(self.cover_path, self.secret_path, self.stego_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_detector_confidence_is_kept_in_the_43_feature_vector(self):
        detector_result = analyze_image(str(self.stego_path))
        feature_data = extract_features(detector_result)
        confidence_index = FEATURE_SCHEMA.index("confidence")

        self.assertEqual(len(FEATURE_SCHEMA), 43)
        self.assertEqual(feature_data["feature_names"], FEATURE_SCHEMA)
        self.assertEqual(feature_data["features"][confidence_index], detector_result["confidence"])
        self.assertEqual(
            feature_data["features"][FEATURE_SCHEMA.index("width")],
            detector_result["analysis"]["width"],
        )
        top_level_only = extract_features({"confidence": 13.5})
        self.assertEqual(top_level_only["features"][confidence_index], 13.5)

    def test_detection_service_passes_detector_confidence_to_inference(self):
        detector_result = analyze_image(str(self.stego_path))
        observed = {}

        def capture_prediction(model_path, feature_data):
            observed["model_path"] = model_path
            observed.update(feature_data)
            return {"prediction": 0, "prediction_label": "Clean", "confidence": 50.0}

        with patch.object(detection_service, "predict_pipeline", capture_prediction):
            result = detection_service.analyze_file(str(self.stego_path))

        self.assertTrue(result["success"])
        self.assertEqual(observed["model_path"], str(detection_service.MODEL_PATH))
        self.assertEqual(
            observed["features"][observed["feature_names"].index("confidence")],
            detector_result["confidence"],
        )
        self.assertEqual(len(observed["features"]), 43)

    def test_processing_service_uses_the_canonical_model(self):
        self.assertEqual(processing_detection_service.MODEL_PATH, detection_service.MODEL_PATH)
        self.assertEqual(processing_detection_service.analyze_file, detection_service.analyze_file)
        self.assertTrue(detection_service.MODEL_PATH.is_file())

    def test_missing_model_message_is_deterministic(self):
        missing_model = self.root / "missing_model.pkl"
        with patch.object(detection_service, "MODEL_PATH", missing_model):
            result = detection_service._build_ml_prediction(
                {"confidence": 42.5, "analysis": {"width": 20}}
            )
        self.assertEqual(
            result["message"],
            f"ML model not found at {missing_model}",
        )

    def test_bundled_model_and_schema_keep_exactly_43_named_features(self):
        stored_schema = joblib.load(FEATURE_SCHEMA_PATH)
        model = load_model(str(MODEL_PATH))
        model_schema = list(model.feature_names_in_)

        self.assertEqual(len(FEATURE_SCHEMA), 43)
        self.assertEqual(len(stored_schema), 43)
        self.assertEqual(len(model_schema), 43)
        self.assertEqual(set(stored_schema), set(FEATURE_SCHEMA))
        self.assertEqual(set(model_schema), set(FEATURE_SCHEMA))

        feature_data = extract_features(
            {"confidence": 88.25, "analysis": {"width": 128, "height": 128}}
        )
        shuffled = list(reversed(range(len(FEATURE_SCHEMA))))
        shuffled_data = {
            "features": [feature_data["features"][index] for index in shuffled],
            "feature_names": [FEATURE_SCHEMA[index] for index in shuffled],
        }
        prediction = predict(model, shuffled_data)
        original_order_prediction = predict(model, feature_data)
        self.assertEqual(prediction, original_order_prediction)
        self.assertIn(prediction["prediction"], (0, 1))
        self.assertIn(prediction["prediction_label"], ("Clean", "Stego"))

    def test_detector_to_bundled_model_inference_completes(self):
        result = processing_detection_service.analyze_file(str(self.stego_path))
        self.assertTrue(result["success"])
        self.assertIn(result["ml_prediction"]["prediction"], (0, 1))
        self.assertNotIn("model not found", result["ml_prediction"].get("message", "").lower())


class EmptyTrainingDataTests(unittest.TestCase):
    def test_empty_training_csv_fails_clearly_without_overwriting_artifact(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            dataset_path = root / "empty.csv"
            dataset_path.write_text("file_type,label\n", encoding="utf-8")
            model_path = root / "models" / "trained_model.pkl"
            model_path.parent.mkdir()
            model_path.write_bytes(b"existing model artifact")

            with self.assertRaisesRegex(ValueError, "no training samples"):
                train_pipeline(str(dataset_path), str(model_path))

            self.assertEqual(model_path.read_bytes(), b"existing model artifact")

    def test_dataset_without_numeric_features_fails_actionably(self):
        dataframe = pd.DataFrame(
            {"file_type": ["image", "image"], "label": [0, 1]}
        )
        with self.assertRaisesRegex(ValueError, "no numeric training features"):
            prepare_data(dataframe)

    def test_nonempty_43_feature_dataset_trains_to_temporary_artifacts(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            csv_path = root / "training.csv"
            rows = []
            for index in range(40):
                row = {name: float(index + offset) for offset, name in enumerate(FEATURE_SCHEMA)}
                row["file_type"] = "image"
                row["label"] = index % 2
                rows.append(row)
            pd.DataFrame(rows).to_csv(csv_path, index=False)

            model_path = root / "models" / "trained_model.pkl"
            result = train_pipeline(str(csv_path), str(model_path))

            self.assertTrue(result["success"])
            self.assertTrue(model_path.is_file())
            self.assertEqual(result["test_metrics"]["number_of_features"], 43)


class MetricsReportIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.cover_path = self.root / "cover.png"
        self.secret_path = self.root / "secret.png"
        self.stego_path = self.root / "stego.png"
        self.recovered_path = self.root / "recovered.png"

        cover = np.random.default_rng(12).integers(
            0, 256, size=(128, 128, 3), dtype=np.uint8
        )
        secret = np.arange(6 * 5 * 3, dtype=np.uint8).reshape(5, 6, 3)
        Image.fromarray(cover).save(self.cover_path)
        Image.fromarray(secret).save(self.secret_path)
        embed_image(self.cover_path, self.secret_path, self.stego_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_detector_report_without_pair_preserves_existing_shape(self):
        result = {
            "success": True,
            "file_type": "text",
            "detector_used": "Text detector",
            "analysis_result": {"steganography_detected": False, "message": "Clean"},
            "ml_prediction": {},
        }

        report = report_generator.generate_report(result)

        self.assertEqual(report["file_type"], "text")
        self.assertEqual(report["analysis_result"], result["analysis_result"])
        self.assertNotIn("steganography_metrics", report)

    def test_report_includes_actual_metrics_for_valid_pair(self):
        recovered = extract_image(self.stego_path, self.recovered_path)
        expected = evaluate_steganography(
            self.cover_path, self.stego_path, self.secret_path
        )
        report = report_generator.generate_report(
            {
                "success": True,
                "file_type": "image",
                "detector_used": "Image detector",
                "analysis_result": {"steganography_detected": True},
                "ml_prediction": {"prediction_label": "Stego"},
            },
            cover_image_path=self.cover_path,
            stego_image_path=self.stego_path,
            secret_image_path=self.secret_path,
        )

        metrics = report["steganography_metrics"]
        self.assertEqual(metrics["mse"], calculate_mse(self.cover_path, self.stego_path))
        self.assertEqual(metrics["psnr"], calculate_psnr(self.cover_path, self.stego_path))
        self.assertEqual(metrics["ssim"], calculate_ssim(self.cover_path, self.stego_path))
        self.assertEqual(metrics["payload_size"], calculate_payload_size(self.secret_path)["payload_bytes"])
        self.assertAlmostEqual(metrics["capacity_utilization"], expected["capacity_percentage"])
        self.assertEqual(
            metrics["maximum_capacity"],
            int(
                expected["capacity_bits"]
                - IMAGE_PAYLOAD_HEADER_SIZE_BYTES * 8
            )
            // 8,
        )
        self.assertEqual(metrics["payload_size_unit"], "bytes")
        self.assertEqual(metrics["maximum_capacity_unit"], "bytes")
        self.assertEqual(report["file_type"], "image")
        self.assertTrue(recovered["output_path"])
        self.assertEqual(
            Path(recovered["output_path"]).read_bytes(),
            self.recovered_path.read_bytes(),
        )
        report_path = self.root / "metrics_report.json"
        report_generator.save_json_report(report, report_path)
        self.assertEqual(
            json.loads(report_path.read_text(encoding="utf-8"))["steganography_metrics"],
            metrics,
        )

    def test_partial_metrics_pair_is_rejected_and_unrelated_reports_are_clean(self):
        result = {"success": True, "file_type": "text", "analysis_result": {}}
        with self.assertRaisesRegex(ValueError, "must all be provided"):
            report_generator.generate_report(result, cover_image_path=self.cover_path)

        report = report_generator.generate_report(result)
        self.assertNotIn("steganography_metrics", report)

    def test_phase2_detection_and_phase3_report_work_in_one_chain(self):
        extracted = extract_image(self.stego_path, self.recovered_path)
        detection = processing_detection_service.analyze_file(str(self.stego_path))
        report = report_generator.generate_report(
            detection,
            cover_image_path=self.cover_path,
            stego_image_path=self.stego_path,
            secret_image_path=self.secret_path,
        )

        self.assertTrue(detection["success"])
        self.assertIn(detection["ml_prediction"]["prediction"], (0, 1))
        self.assertTrue(extracted["payload_sha256"])
        self.assertEqual(report["analysis_result"], detection["analysis_result"])
        self.assertIn("steganography_metrics", report)


if __name__ == "__main__":
    unittest.main()
