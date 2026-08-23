# ARCHITECTURE — StegDetect AI

## Project structure

```
app.py                         Entry point / window shell / page router
controllers/
  detection_controller.py      Threading layer between GUI and BackendBridge
services/
  backend_bridge.py            ONLY module allowed to import backend code
pages/
  dashboard.py                 Stats + recent scans + charts   [uses scan_store]
  upload.py                    File picker + pre-scan detail panel
  scanning.py                  Live progress view during a scan  [uses scan_store]
  results.py                   Post-scan findings view          [uses dummy_data — pending]
  history.py                   Searchable scan log              [uses dummy_data — pending]
  settings.py                  Cosmetic-only, out of scope
  about.py                     Static info page, out of scope
widgets/
  stat_card.py, chart_placeholder.py, progress_ring.py,
  sidebar.py, header.py, buttons.py, upload_box.py
utils/
  constants.py                 Supported formats, scan step labels
  dummy_data.py                Original in-memory mock database (kept, now used
                                only as a one-time seed by scan_store)
  scan_store.py                NEW — real, disk-persisted scan history
styles/
  colors.py, fonts.py, theme.py
data/                          NOT shipped in the ZIP — created on first run by
  scan_history.json            scan_store.py, sibling to app.py
```

## Required architecture boundary (already correctly enforced)

```
Pages (GUI)
    │  (only ever call DetectionController / scan_store — never a detector)
    ▼
DetectionController              — spawns a background thread, marshals every
    │                               callback back to the Tk main thread via
    │                               widget.after(0, ...)
    ▼
BackendBridge.execute(...)        — the ONLY module that imports backend code
    │                               (temporarily prepends BACKEND_ROOT to
    │                               sys.path, imports, then removes it again)
    ▼
Backend (external, not in this repo):
  file_validator, exceptions, file_identifier,
  detection_service.analyze_file(), report_generator
```

No page ever imports a detector module directly. This was already true
before this checkpoint and remains true after it — `scan_store.py` is a
plain JSON-file utility, not a detector, so pages importing it does not
violate this boundary.

## Data flow: one full scan, end to end

1. **Upload page** — user picks a file. `handle_file_selection()` reads
   basic OS-level facts only (name, dir, size, extension → category).
   No hashing happens here (fixed this checkpoint — see CHANGELOG).
2. User clicks "Start Security Analysis" → `app.py:start_scanning_flow()`
   → shows the Scanning page → `ScanningPage.start_scan(file_details)`.
3. **Scanning page** calls
   `DetectionController.run_detection(file_path, progress_cb, complete_cb, error_cb)`.
4. **DetectionController** spawns a daemon thread running
   `BackendBridge.execute(...)`, which:
   - validates the file (`file_validator.validate_all`)
   - computes the real SHA-256 (once)
   - identifies file type (`file_identifier.identify_file_type`)
   - selects a detector label (image / audio / video / pdf / office / text)
   - runs `detection_service.analyze_file(file_path)` — the actual
     detection work — while a helper thread pulses progress 40→80%
   - generates a report via the existing `report_generator` (non-fatal
     if this fails — `report_path` becomes `""`)
   - builds the **Unified Result Object** (see schema below)
   - fires `complete_callback(unified_result)`
   All three callback types are wrapped so they run via
   `root.after(0, ...)`, so every widget update on the Tk main thread is
   safe — no GUI freezing, no cross-thread widget access.
5. **Scanning page**'s `_on_complete()` now calls
   `scan_store.add_scan(unified_result)` (this checkpoint's change —
   previously `dummy_data.add_scan(...)`, which was in-memory only),
   then calls `app.finish_scanning_flow(unified_result)`.
6. **`app.py`** forwards the result to `ResultsPage.display_results(...)`
   and shows the Results page.
7. Whenever the user navigates to **Dashboard** or **History**, or
   whenever `app.py`'s generic `show_page()` router detects a
   `refresh_page()` method on the target page, real data is re-read
   from `scan_store` (Dashboard already does this as of this checkpoint;
   History still reads `dummy_data` — see NEXT_STEPS.md).

## The Unified Result Object (the contract every page relies on)

Built by `_build_unified_result()` in `services/backend_bridge.py`.
This is the single most important schema in the project — any page
touching scan data should conform to these keys rather than inventing
new ones:

```python
{
    # Identity
    "file_name": str, "file_path": str, "file_size": str (human-readable),
    "file_type": str (display category e.g. "Images"),
    "sha256": str, "date": str "YYYY-MM-DD HH:MM:SS",

    # Verdict
    "status": "Safe" | "Suspicious" | "Threat",
    "threat_level": "None" | "Low" | "Medium" | "High" | "Critical",
    "confidence": str e.g. "94.2%",
    "entropy": float,

    # Detailed analysis strings (pre-formatted for direct display)
    "metadata_status": str, "lsb_analysis": str, "noise_analysis": str,
    "ai_prediction": str,   # legacy alias, kept for compatibility
    "ml_prediction": str,   # NEW this checkpoint — same content as ai_prediction
    "dl_prediction": str,   # NEW this checkpoint — may be a "not provided" message
    "recommendation": str,

    # Engine metadata — NEW this checkpoint
    "detector_used": str,      # e.g. "Image Steganography Detector"
    "execution_time": str,     # e.g. "2.34s"

    # Report
    "report_path": str,   # "" if report generation failed (non-fatal)

    # Raw data for advanced use
    "_raw_analysis": dict,     # untouched raw backend output, for debugging
}
```

Both real scan results (from `BackendBridge`) and the seeded demo rows
in `scan_store.py` conform to this same shape, which is what lets
Dashboard/History/Results treat them identically without branching
logic.

## Persistence model (introduced this checkpoint)

- `utils/dummy_data.py` is unchanged and still contains the original 6
  hardcoded demo scan records plus a random-mock-scan generator
  (`create_mock_scan`) that appears unused by any page now — it's kept
  as-is per "don't remove working files," but nothing currently calls it.
- `utils/scan_store.py` is the new real source of truth:
  - On first ever access, if `data/scan_history.json` doesn't exist, it
    seeds itself from `dummy_data.MOCK_SCANS_BASE` (so a fresh install
    still looks populated) and immediately writes that seed to disk.
  - Every subsequent real scan is appended and the whole list is
    rewritten to disk (atomic write via a `.tmp` file + `os.replace`).
  - A module-level cache + `threading.Lock` avoids re-reading the file
    on every call within one process run, while still being safe to
    call from the Tk main thread (all `scan_store` calls happen there —
    only the detection pipeline itself runs on a background thread, and
    it doesn't touch `scan_store` directly; `scanning.py`'s
    `_on_complete` callback that calls `scan_store.add_scan()` is
    already marshalled onto the main thread by `DetectionController`).

## Current integration status (see CHANGELOG.md for full narrative)

| Component | Status |
|---|---|
| Upload → Scan → Backend pipeline | ✔ Working, crash fixed |
| Threading / responsiveness | ✔ Working |
| Persistent scan history | ✔ Working (`scan_store.py`) |
| Dashboard | ✔ Real data, real "open report" action |
| Results page | ⚠ Displays original fields only; new schema fields
  (`file_path`, `detector_used`, `execution_time`, `ml_prediction`,
  `dl_prediction`) not yet wired into the UI; report buttons still mock |
| History page | ⚠ Still reads `dummy_data` directly; no open-report action |
| Charts | ❌ Still 100% hardcoded fake data in all four modes |
| Backend itself | Not included in this repo — must exist at the path
  configured in `services/backend_bridge.py`'s `BACKEND_ROOT` |

## Known limitation of this checkpoint's verification

Every `.py` file passes `python -m py_compile` (syntax-level check
only). The app has **not** been executed — the environment used to make
these changes had no display server, no network access, and did not
have the real backend project available. Treat this as "should be
correct on inspection," not "confirmed working." Run
`python app.py` yourself, with the real backend in place, before
relying on this.
