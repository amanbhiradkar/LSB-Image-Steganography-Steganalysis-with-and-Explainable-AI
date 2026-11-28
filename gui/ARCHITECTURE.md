# Architecture

## Application entry and GUI

`main.py` launches `gui.app.StegDetectApp`. The GUI pages and widgets live under `gui/`; the app adds that directory to the import path for its existing package layout. GUI scans run in a worker thread through `gui/controllers/detection_controller.py`. Its callbacks are scheduled on the Tk event loop with `after()`.

## GUI-to-backend boundary

`gui/services/backend_bridge.py` is the integration boundary. It resolves the repository root from its own file location, temporarily makes that directory importable, then calls the repository's existing backend modules:

1. `file_validator.validate_all()` checks existence, size, and supported extension.
2. `file_identifier.identify_file_type()` uses file suffix/signature to select a category.
3. `detection_service.analyze_file()` dispatches to the image, audio, video, text, PDF, or Office detector and optional ML prediction.
4. `report_generator` creates and saves a JSON report. Report failures are logged and surfaced as an empty report path while retaining the analysis result.
5. The bridge adapts the backend response to the GUI's unified result shape and reports completion/errors through the controller callbacks.

The GUI does not duplicate detector logic. Run the application from the repository root with `python main.py`; no machine-specific backend path is required.

## Detection and machine learning

`feature_extraction/feature_extractor.py` defines a stable, ordered 43-feature schema. It produces numeric values for detector-provided fields and zero for fields not supplied by that detector. `ml/predict.py` aligns named features to the model's stored feature names. The bundled model and schema are in `models/`.

`dataset/dataset_builder.py` extracts features only from successfully analyzed files. `ml/build_dataset.py` selects training data, excluding validation/test splits, and `ml/train.py` rejects empty data, invalid binary labels, and mismatched feature schemas. The current repository does not include a validated labeled training set; do not infer model quality from the presence of the bundled model.

## Image steganography

`steganography/` provides LSB framing, validation, extraction, capacity calculations, and image-quality metrics. The GUI's LSB page and the experiment/comparison/security modules use these shared functions rather than maintaining separate implementations.

## History and reports

`gui/utils/scan_store.py` stores completed scan results in `gui/data/scan_history.json`. Fresh installs start with empty history; no demonstration detections are seeded. The JSON file is runtime state and is ignored by Git. Reports and evaluation output are generated at runtime and should not be committed unless intentionally curated.
