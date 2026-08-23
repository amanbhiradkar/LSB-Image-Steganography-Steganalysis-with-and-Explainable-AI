# 🛡️ Steganography Detector

A Python-based Steganography Detection Tool that analyzes images, audio, video, PDF, Office documents, and text files to identify the presence of hidden information using statistical analysis and machine learning techniques.

---

## 📌 Features

- Detect hidden data in:
  - 🖼️ Images (PNG, JPG, BMP)
  - 🎵 Audio (WAV)
  - 🎥 Video (MP4, AVI)
  - 📄 PDF Documents
  - 📑 Office Documents (DOCX)
  - 📃 Text Files
- File validation before analysis
- Automatic file type identification
- Feature extraction
- Machine Learning based prediction
- Detection report generation
- Logging support
- Modular architecture for easy extension

---

## 📂 Project Structure

```
SteganographyDetector/
│
├── feature_extraction/
├── ml/
│   ├── train.py
│   ├── predict.py
│   └── build_dataset.py
│
├── models/
├── tests/
├── test_files/
├── uploads/
├── outputs/
├── reports/
├── logs/
│
├── main.py
├── config.py
├── detection_controller.py
├── detection_service.py
├── file_identifier.py
├── file_validator.py
├── file_utils.py
├── report_generator.py
├── logger.py
├── exceptions.py
│
├── image_detector.py
├── audio_detector.py
├── video_detector.py
├── pdf_detector.py
├── office_detector.py
├── text_detector.py
│
├── requirements.txt
├── README.md
└── .gitignore
```

---

# ⚙️ Installation

## 1. Clone the repository

```bash
git clone https://github.com/<your-username>/SteganographyDetector.git
cd SteganographyDetector
```

---

## 2. Create a virtual environment

Windows

```bash
python -m venv .venv
```

Activate it

```bash
.venv\Scripts\activate
```

---

## 3. Install dependencies

```bash
pip install -r requirements.txt
```

---

# 📦 Dataset

The training dataset is **not included** in this repository because of its large size.

Download the dataset from:

**Dataset Link:**

> 🔗 [**(Add Google Drive / Kaggle / HuggingFace link here)**](https://drive.google.com/drive/folders/1QnMTUWsSQgaS2IJu77QI7itDr3wBDLoQ?usp=drive_link)

After downloading, extract it so the project structure looks like:

```
SteganographyDetector/
│
├── datasets/
├── main.py
└── ...
```

---

# ▶️ Running the Project

Run the application using

```bash
python main.py
```

---

# 🧪 Training the Model

To rebuild the dataset

```bash
python ml/build_dataset.py
```

Train the model

```bash
python ml/train.py
```

Run prediction

```bash
python ml/predict.py
```

---

# 📋 Supported File Types

| Category | Formats |
|----------|----------|
| Images | PNG, JPG, JPEG, BMP |
| Audio | WAV |
| Video | MP4, AVI |
| PDF | PDF |
| Office | DOCX |
| Text | TXT |

---

# 🧠 Detection Techniques

The project uses multiple techniques including:

- Histogram Analysis
- Entropy Analysis
- LSB Analysis
- Statistical Feature Extraction
- Machine Learning Classification

---

# 📊 Output

The application generates

- Detection Result
- Confidence Score
- Analysis Report
- Logs

---

# 🛠 Technologies Used

- Python
- OpenCV
- NumPy
- Scikit-learn
- PyPDF
- python-docx
- Librosa
- TensorFlow / Keras (if applicable)

---

# 👥 Contributors

- Aakanksha Ghare
- (Add other team members)

---

# 📜 License

This project is developed for educational and research purposes.

```

## A couple of suggestions before you push

1. Rename:
   ```
   requirement.txt
   ```
   to
   ```
   requirements.txt
   ```
   This is the standard name expected by most Python tools.

2. If this is a college project, add a few screenshots or GIFs of the application to the README later. It makes the repository much more attractive for evaluators and recruiters.

3. Replace `<your-username>` in the clone URL with your actual GitHub username after you push the repository.