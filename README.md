# SteganographyDetector

SteganographyDetector is a Python desktop application for screening supported files for statistical or structural indicators that may be associated with hidden data. It combines file-specific analysis, an optional bundled Random Forest model, JSON reports, and a CustomTkinter GUI. It also includes image LSB embedding/extraction and evaluation tools.

Detection output is indicative, not a guarantee. A clean result does not prove that a file contains no hidden information, and a suspicious result is not proof of malicious activity.

## Features

- GUI workflow for file selection, scanning, results, scan history, and JSON report generation.
- Dashboard charts use persisted scan results and show empty states when history is unavailable.
- Statistical/structural detectors for images, audio, video, PDF, Office Open XML, and text.
- Fixed 43-value feature extractor and optional Random Forest prediction.
- Image LSB steganography: embed and recover an image payload in a PNG cover, with capacity checks and SHA-256 integrity verification.
- Image comparison metrics (MSE, PSNR, SSIM), batch evaluation, baseline comparison, and security-evaluation workflows.
- Tests use temporary inputs. A small synthetic feature frame is used only to exercise training code in an isolated temporary directory; it is not project training data or evidence of model performance.

## Supported inputs

| Category | Extensions |
|---|---|
| Images | `.png`, `.jpg`, `.jpeg`, `.bmp`, `.gif`, `.tif`, `.tiff` |
| Audio | `.wav`, `.mp3`, `.flac` |
| Video | `.mp4`, `.avi`, `.mov`, `.mkv`, `.wmv` |
| PDF | `.pdf` |
| Office Open XML | `.docx`, `.xlsx`, `.pptx` |
| Text | `.txt`, `.csv`, `.json`, `.xml`, `.md`, `.log`, `.ini` |

The general detector upload limit is 100 MiB. The LSB image workflow requires a PNG cover and writes a PNG stego image. It accepts a readable image as the secret payload and serializes that image to PNG before embedding.

## Technology and requirements

- Python 3.11 or newer; the current project environment was run with Python 3.14.6.
- NumPy, pandas, scikit-learn, joblib, OpenCV, librosa, SoundFile, SciPy, pypdf, python-docx, openpyxl, python-pptx, Pillow, scikit-image, CustomTkinter, Matplotlib, and chardet.
- Tk support and a desktop session are required to launch the GUI.
- The bundled scikit-learn model was serialized with scikit-learn 1.9.0; the runtime requirement pins that version for model compatibility.

## Installation

From the cloned repository directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

For development and tests:

```powershell
python -m pip install -r requirements-dev.txt
```

On macOS/Linux, activate the environment with `source .venv/bin/activate` instead.

## Run the application

Run from the repository root:

```powershell
python main.py
```

The GUI's backend bridge locates the backend relative to its own source file. Do not edit an installation-specific path. Alternatively, import the analysis service from Python:

```python
from detection_service import analyze_file

result = analyze_file("path/to/input.png")
print(result)
```

The detection service returns a structured result with a success flag, detected file category, detector output, and an ML prediction block. Reports created by the GUI are stored under the configured project reports directory.

## How detection works

The file identifier uses supported extensions and file signatures to route inputs to the appropriate detector. Detectors inspect different signals:

- **Images:** dimensions, LSB distribution/entropy, and channel histograms.
- **Audio:** metadata, waveform and spectrum summaries, and quantized-sample LSB statistics.
- **Video:** metadata plus image analysis of sampled frames (approximately one frame per second).
- **PDF and Office:** document metadata, text and structural indicators, hidden text, and embedded-object information where supported.
- **Text:** text statistics, whitespace, zero-width characters, and selected Unicode irregularities.

The detector outputs are lightweight heuristics. The optional ML stage uses numeric values from the shared 43-feature schema and the bundled Random Forest artifact. Features not supplied by a particular detector are represented as zero; the model does not thereby gain evidence about that feature. The bundled model is not a calibrated probability model, and no accuracy or real-world performance claim is made here.

The bundled model is a joblib/pickle artifact. Only load models from trusted sources.

## Machine-learning dataset preparation

The repository does **not** currently contain a validated labeled training set. `datasets/train_dataset.csv` is an empty schema template; `datasets/stego_dataset_v1/labels.csv` has a header but no labeled rows, and its train/validation directories are empty. Files in a test split are not used as training samples. The bundled model is retained as-is; it has not been retrained as part of this repository preparation.

Supply genuine, legally usable samples with known labels. Labels are binary: `0` means clean/cover and `1` means stego. Do not label files based only on detector predictions. One supported layout is:

```text
datasets/my_dataset/
├── train/
│   ├── clean/
│   │   └── known_clean.png
│   └── stego/
│       └── known_stego.png
└── ...
```

Alternatively, place a `labels.csv` in a dataset folder and reference files relative to that folder:

```csv
filename,label
images/known_clean.png,0
images/known_stego.png,1
```

Optional `split` values may be `train`, `val`, or `test`; only rows marked `train` are used to build the training CSV. Paths must stay inside the dataset directory. The builder runs the actual detector and feature extractor on each file and skips failed detector results; it does not invent feature values or labels.

Build the CSV and train only after supplying valid, representative data:

```powershell
python -m ml.build_dataset
python -m ml.train
```

The builder refuses to replace the existing training CSV if it produces no valid samples. Training rejects empty data, invalid binary labels, and feature columns that do not match the current schema. It requires both classes and enough samples for stratified splits. It will not overwrite the bundled model unless explicitly asked:

```powershell
python -m ml.train --overwrite
```

Review the training data and generated validation/test metrics before using `--overwrite`. Dataset size alone does not establish model quality; use an independent, representative test set and record its provenance.

## Image LSB workflow

The GUI's **LSB Steganography** page embeds the PNG serialization of a secret image into usable LSBs of a PNG cover, excluding alpha channels. The image payload uses a 60-byte header containing format/mode/dimensions/length metadata and a SHA-256 digest. The digest checks accidental corruption; it is not encryption or keyed authentication. The source images are not intentionally overwritten.

Capacity is limited by the number of usable channel LSBs after reserving the header. Embedding fails when the framed payload does not fit. The recovered file is the PNG serialization of the secret image, so it need not be byte-identical to a JPEG/BMP/TIFF source.

The GUI also contains experimental, comparative, and security-evaluation pages. These are implementation tools, not evidence of benchmark superiority or resistance to all steganalysis techniques.

## Project layout

```text
.
├── audio_detector.py, image_detector.py, video_detector.py
├── pdf_detector.py, office_detector.py, text_detector.py
├── detection_service.py, file_identifier.py, file_validator.py
├── feature_extraction/       Shared fixed 43-feature schema
├── ml/                       Dataset builder, training, prediction
├── models/                   Bundled model and feature schema artifacts
├── dataset/                  Dataset construction and validation helpers
├── steganography/            LSB embedding, extraction, and metrics
├── experiments/              Batch evaluation
├── comparative_analysis/     Proposed and baseline comparison
├── security_evaluation/      Input/recovery evaluation scenarios
├── gui/                      CustomTkinter app, pages, bridge, and widgets
├── reports/                  Runtime-generated JSON reports
└── tests/                    Unit and integration tests
```

## Testing

```powershell
python -m pytest -q
```

The tests exercise detector behavior, file identification/validation, dataset and feature-schema validation, model prediction, report generation, GUI/backend bridge integration, and image LSB operations using temporary files where practical. Video tests require a working OpenCV codec; GUI construction requires a desktop/Tk session.

## Implementation status and limitations

**Implemented:** the detector modules and GUI pages are present; the shared feature schema and bundled Random Forest artifact are present; image LSB embed/extract, metrics, and evaluation workflows are implemented; JSON report generation and the GUI/backend bridge are in the repository.

**Partially supported:** the detectors use statistical/document heuristics rather than comprehensive steganalysis. Video detection analyzes sampled frames, not every frame or motion-vector coefficients. The ML model can be invoked, but the repository currently lacks a validated labeled training dataset and published independent evaluation results. The GUI has not been verified on every operating system or file format.

**Not implemented/claimed:** a separate deep-learning/CNN detector, calibrated confidence estimates, encryption of LSB payloads, and proof that a file is safe. Future improvements include collecting properly licensed and independently labeled data, evaluating per-format false-positive/false-negative rates, and expanding parser/resource-limit testing.

## Contributing

1. Open an issue describing the problem or proposed change.
2. Keep changes focused and add tests for new behavior.
3. Use temporary test data; do not check in private files, credentials, generated reports, or unlabeled samples.
4. Run `python -m pytest -q` before submitting a pull request.
5. Document detector limitations and dataset provenance; do not publish unsupported accuracy claims.

## License

No license is currently declared in this repository. Do not assume permission to reuse or redistribute the code or bundled artifacts. If the maintainers intend permissive reuse and have the necessary rights, MIT is a straightforward option; add the chosen license text before publishing.
