"""Build a training CSV dataset from the downloaded stego dataset."""

import csv
import sys
import tempfile
from pathlib import Path
from typing import List, Optional, Tuple



PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))


from dataset.dataset_builder import build_dataset, build_dataset_from_labels, has_labels_dataset


def _resolve_dataset_folders(datasets_root: Path) -> Tuple[Path, Path]:
    """Locate the clean and stego dataset folders under a given dataset root."""
    if not datasets_root.exists():
        raise FileNotFoundError(f"Datasets directory not found: {datasets_root}")

    train_folder = datasets_root / "train"
    if train_folder.is_dir():
        for clean_name in ("cover", "clean"):
            clean_folder = train_folder / clean_name
            stego_folder = train_folder / "stego"
            if clean_folder.is_dir() and stego_folder.is_dir():
                return clean_folder, stego_folder

    for folder_path in sorted(datasets_root.rglob("*")):
        if not folder_path.is_dir():
            continue

        relative_parts = folder_path.relative_to(datasets_root).parts
        if any(part.lower() in {"test", "val", "validation"} for part in relative_parts):
            continue

        if folder_path.name.lower() == "stego":
            parent = folder_path.parent
            for candidate_name in ("cover", "clean"):
                candidate = parent / candidate_name
                if candidate.exists() and candidate.is_dir():
                    return candidate, folder_path

        if folder_path.name.lower() in {"cover", "clean"}:
            parent = folder_path.parent
            stego_candidate = parent / "stego"
            if stego_candidate.exists() and stego_candidate.is_dir():
                return folder_path, stego_candidate

    raise FileNotFoundError(
        f"Could not locate a clean/stego dataset pair under {datasets_root}"
    )


def _iter_top_level_dataset_folders(datasets_root: Path) -> List[Path]:
    """Return each immediate subfolder of datasets_root."""
    if not datasets_root.exists():
        raise FileNotFoundError(f"Datasets directory not found: {datasets_root}")

    return sorted(
        folder for folder in datasets_root.iterdir() if folder.is_dir()
    )


def _combine_csv_files(csv_paths: List[Path], output_csv: Path) -> int:
    """Combine multiple per-dataset CSV files (same header) into one output CSV."""
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    row_count = 0
    header: Optional[List[str]] = None

    with open(output_csv, "w", newline="", encoding="utf-8") as out_file:
        writer = csv.writer(out_file)

        for csv_path in csv_paths:
            if not csv_path.exists():
                continue
            with open(csv_path, "r", newline="", encoding="utf-8") as in_file:
                reader = csv.reader(in_file)
                rows = list(reader)

            if not rows:
                continue

            if header is None:
                header = rows[0]
                writer.writerow(header)

            for row in rows[1:]:
                writer.writerow(row)
                row_count += 1

    return row_count


def main() -> None:
    """Build a training CSV for every dataset folder under datasets/, then combine them."""
    project_root = Path(__file__).resolve().parents[1]
    datasets_root = project_root / "datasets"
    final_output_csv = datasets_root / "train_dataset.csv"

    dataset_folders = _iter_top_level_dataset_folders(datasets_root)

    per_dataset_csvs: List[Path] = []
    total_files_sum = 0
    successful_sum = 0
    failed_sum = 0
    datasets_processed = 0

    with tempfile.TemporaryDirectory(dir=datasets_root) as temp_dir:
        temp_dir_path = Path(temp_dir)

        for dataset_folder in dataset_folders:
            temp_csv = temp_dir_path / f"{dataset_folder.name}_train_dataset.csv"

            if has_labels_dataset(dataset_folder):
                print(f"Processing dataset: {dataset_folder.name} (labels.csv)")
                result = build_dataset_from_labels(dataset_folder, temp_csv)
            else:
                try:
                    clean_folder, stego_folder = _resolve_dataset_folders(dataset_folder)
                except FileNotFoundError:
                    print(
                        f"Skipping {dataset_folder.name}: no labels.csv and no "
                        f"clean/cover + stego pair found."
                    )
                    continue

                print(f"Processing dataset: {dataset_folder.name} ({clean_folder} / {stego_folder})")
                result = build_dataset(clean_folder, stego_folder, temp_csv)

            print(result)

            total_files_sum += result.get("total_files", 0)
            successful_sum += result.get("successful", 0)
            failed_sum += result.get("failed", 0)
            datasets_processed += 1
            per_dataset_csvs.append(temp_csv)

        if successful_sum == 0:
            raise ValueError(
                "No valid training samples were produced. Check that labeled "
                "clean/stego files exist in a training split; the existing "
                f"training CSV was left unchanged: {final_output_csv}"
            )

        dataset_size = _combine_csv_files(per_dataset_csvs, final_output_csv)

    print("")
    print(f"Datasets processed: {datasets_processed}")
    print(f"Total files: {total_files_sum}")
    print(f"Successful: {successful_sum}")
    print(f"Failed: {failed_sum}")
    print(f"Dataset size: {dataset_size}")
    print(f"Output CSV: {final_output_csv}")


if __name__ == "__main__":
    main()
