"""Honest dataset acquisition helpers for StegoAppDB/BOSSbase.

The project does not ship a real steganography corpus. This module records the
preferred legitimate sources and provides an exact download procedure without
fabricating or duplicating samples.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, Optional


DATASET_PREFERENCES = {
    "StegoAppDB": {
        "name": "StegoAppDB",
        "website": "https://stegoappdb.github.io/",
        "notes": [
            "Use the official public release pages or archive mirrors.",
            "Do not bypass login walls, approval gates, or copyright restrictions.",
        ],
    },
    "BOSSbase": {
        "name": "BOSSbase",
        "website": "http://agents.fel.cvut.cz/boss/",
        "notes": [
            "Download only from official BOSSbase sources or approved mirrors.",
            "Respect licensing and access restrictions if they apply.",
        ],
    },
}


def build_acquisition_plan(source: str = "StegoAppDB", target_dir: Optional[str] = None) -> Dict[str, Any]:
    """Return a step-by-step plan for acquiring a legitimate dataset."""
    source_name = source.strip() or "StegoAppDB"
    if source_name not in DATASET_PREFERENCES:
        raise ValueError(f"Unsupported dataset source: {source_name}")

    plan = {
        "source": source_name,
        "target_directory": str(Path(target_dir or "datasets/stego_dataset_v1").resolve()),
        "preferred_dataset": source_name,
        "website": DATASET_PREFERENCES[source_name]["website"],
        "steps": [
            "Confirm the dataset is public and the current environment has the required access rights.",
            "Download the official archive or release contents to the target directory.",
            "Extract the files preserving the original cover/stego relationships.",
            "Validate the extracted dataset with DatasetValidator before any training step.",
            "Build a balanced train/validation/test split using the real sample counts and seed 42.",
        ],
        "notes": DATASET_PREFERENCES[source_name]["notes"],
        "manual_action_required": True,
    }
    return plan


def verify_target_directory(target_dir: str) -> bool:
    """Return True when a real dataset directory appears to contain samples."""
    path = Path(target_dir)
    if not path.exists() or not path.is_dir():
        return False
    return any(path.iterdir())


def main() -> int:
    parser = argparse.ArgumentParser(description="Create an explicit acquisition plan for a public steganography dataset.")
    parser.add_argument("--source", choices=sorted(DATASET_PREFERENCES), default="StegoAppDB")
    parser.add_argument("--target-dir", default="datasets/stego_dataset_v1")
    parser.add_argument("--dry-run", action="store_true", help="Print the acquisition plan without downloading anything.")
    args = parser.parse_args()

    plan = build_acquisition_plan(args.source, args.target_dir)
    print(json.dumps(plan, indent=2, sort_keys=True))

    if args.dry_run:
        return 0

    if verify_target_directory(args.target_dir):
        print(f"Dataset already exists at {args.target_dir}; no download required.")
        return 0

    print(
        "Manual action is still required: download the official public archive into the target directory "
        "and then run DatasetValidator before any training step."
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
