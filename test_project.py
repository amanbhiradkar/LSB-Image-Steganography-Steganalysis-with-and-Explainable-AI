from pathlib import Path

from processing.detection_controller import analyze_uploaded_file


def main():
    """Scan the test_files directory and run analysis against each file."""
    base_dir = Path(__file__).resolve().parent
    test_files_dir = base_dir / "test_files"

    if not test_files_dir.exists():
        print(f"Test folder not found: {test_files_dir}")
        return

    files = [path for path in test_files_dir.iterdir() if path.is_file()]
    if not files:
        print(f"No files found in test folder: {test_files_dir}")
        return

    total_files = 0
    successful_analyses = 0
    failed_analyses = 0

    for file_path in sorted(files):
        total_files += 1
        print("=" * 60)
        print(f"File: {file_path.name}")

        try:
            result = analyze_uploaded_file(str(file_path))
            data = result.get("data") or {}
            file_type = data.get("file_type", "unknown")
            detector_used = data.get("detector_used")
            success = bool(result.get("success", False))
            message = result.get("message", "")

            print(f"Detected file type: {file_type}")
            print(f"Detector used: {detector_used}")
            print(f"Analysis succeeded: {success}")
            print(f"Controller message: {message}")

            if success:
                successful_analyses += 1
            else:
                failed_analyses += 1
                if data and isinstance(data, dict):
                    analysis_result = data.get("analysis_result") or {}
                    if isinstance(analysis_result, dict):
                        error_message = analysis_result.get("message")
                        if error_message:
                            print(f"Error: {error_message}")

        except Exception as exc:
            failed_analyses += 1
            print(f"Detected file type: unknown")
            print("Detector used: None")
            print("Analysis succeeded: False")
            print(f"Controller message: Unexpected exception: {exc}")
            print(f"Error: {exc}")

    print("=" * 60)
    print("Summary")
    print(f"Total files tested: {total_files}")
    print(f"Successful analyses: {successful_analyses}")
    print(f"Failed analyses: {failed_analyses}")

from dataset.dataset_builder_backup import build_dataset

result = build_dataset(
    clean_folder="datasets/train/cover",
    stego_folder="datasets/train/stego",
    output_csv="datasets/train_dataset.csv",
)

print(result)


if __name__ == "__main__":
    main()
