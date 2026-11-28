"""Tests for Phase 1 fixes: history persistence, scan_store, video temp file cleanup."""

import json
import os
import tempfile
import unittest
from pathlib import Path

# Add project root to path for imports
import sys
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

# Add gui directory to path for gui imports
GUI_ROOT = PROJECT_ROOT / "gui"
sys.path.insert(0, str(GUI_ROOT))

from utils import scan_store


class TestScanStorePersistence(unittest.TestCase):
    """Test that scan_store correctly persists and retrieves scan data."""

    def setUp(self):
        """Create a temporary scan store for testing."""
        # Use a temporary directory for test data
        self.temp_dir = tempfile.mkdtemp()
        self.original_data_dir = scan_store._DATA_DIR
        self.original_store_path = scan_store._STORE_PATH
        self.original_cache = scan_store._cache

        # Override the data directory
        scan_store._DATA_DIR = Path(self.temp_dir)
        scan_store._STORE_PATH = scan_store._DATA_DIR / "test_scan_history.json"
        # Set cache to None to force reload from temp directory
        scan_store._cache = None
        # Create an empty JSON file to prevent dummy data seeding
        with open(scan_store._STORE_PATH, 'w') as f:
            json.dump([], f)

    def tearDown(self):
        """Clean up temporary data."""
        # Restore original values
        scan_store._DATA_DIR = self.original_data_dir
        scan_store._STORE_PATH = self.original_store_path
        scan_store._cache = self.original_cache

        # Clean up temp directory
        import shutil
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)

    def test_add_and_retrieve_scan(self):
        """Test that a scan can be added and retrieved."""
        test_scan = {
            "file_name": "test.txt",
            "file_path": "/tmp/test.txt",
            "file_size": "100 B",
            "file_type": "Text",
            "sha256": "abc123",
            "date": "2026-01-01 12:00:00",
            "status": "Safe",
            "threat_level": "None",
            "confidence": "0.0%",
            "entropy": 0.0,
            "metadata_status": "Test metadata",
            "lsb_analysis": "Test LSB",
            "noise_analysis": "Test noise",
            "ai_prediction": "Test AI",
            "ml_prediction": "Test ML",
            "dl_prediction": "Test DL",
            "recommendation": "Test recommendation",
            "detector_used": "Test Detector",
            "execution_time": "1.0s",
            "report_path": "",
            "_raw_analysis": {},
        }

        # Add scan
        scan_store.add_scan(test_scan)

        # Retrieve scan
        scans = scan_store.get_all_scans()
        self.assertEqual(len(scans), 1)
        self.assertEqual(scans[0]["file_name"], "test.txt")
        self.assertEqual(scans[0]["sha256"], "abc123")

    def test_delete_scan(self):
        """Test that a scan can be deleted by SHA-256."""
        test_scan = {
            "file_name": "test.txt",
            "file_path": "/tmp/test.txt",
            "file_size": "100 B",
            "file_type": "Text",
            "sha256": "delete_me",
            "date": "2026-01-01 12:00:00",
            "status": "Safe",
            "threat_level": "None",
            "confidence": "0.0%",
            "entropy": 0.0,
            "metadata_status": "Test metadata",
            "lsb_analysis": "Test LSB",
            "noise_analysis": "Test noise",
            "ai_prediction": "Test AI",
            "ml_prediction": "Test ML",
            "dl_prediction": "Test DL",
            "recommendation": "Test recommendation",
            "detector_used": "Test Detector",
            "execution_time": "1.0s",
            "report_path": "",
            "_raw_analysis": {},
        }

        # Add scan
        scan_store.add_scan(test_scan)
        self.assertEqual(len(scan_store.get_all_scans()), 1)

        # Delete scan
        scan_store.delete_scan("delete_me")
        self.assertEqual(len(scan_store.get_all_scans()), 0)

    def test_stats_calculation(self):
        """Test that stats are calculated correctly."""
        # Add test scans
        scan_store.add_scan({
            "file_name": "safe.txt",
            "file_path": "/tmp/safe.txt",
            "file_size": "100 B",
            "file_type": "Text",
            "sha256": "safe1",
            "date": "2026-01-01 12:00:00",
            "status": "Safe",
            "threat_level": "None",
            "confidence": "0.0%",
            "entropy": 0.0,
            "metadata_status": "Test",
            "lsb_analysis": "Test",
            "noise_analysis": "Test",
            "ai_prediction": "Test",
            "ml_prediction": "Test",
            "dl_prediction": "Test",
            "recommendation": "Test",
            "detector_used": "Test",
            "execution_time": "1.0s",
            "report_path": "",
            "_raw_analysis": {},
        })

        scan_store.add_scan({
            "file_name": "threat.txt",
            "file_path": "/tmp/threat.txt",
            "file_size": "100 B",
            "file_type": "Text",
            "sha256": "threat1",
            "date": "2026-01-01 12:00:00",
            "status": "Threat",
            "threat_level": "High",
            "confidence": "90.0%",
            "entropy": 7.5,
            "metadata_status": "Test",
            "lsb_analysis": "Test",
            "noise_analysis": "Test",
            "ai_prediction": "Test",
            "ml_prediction": "Test",
            "dl_prediction": "Test",
            "recommendation": "Test",
            "detector_used": "Test",
            "execution_time": "1.0s",
            "report_path": "/tmp/report.json",
            "_raw_analysis": {},
        })

        scan_store.add_scan({
            "file_name": "suspicious.txt",
            "file_path": "/tmp/suspicious.txt",
            "file_size": "100 B",
            "file_type": "Text",
            "sha256": "suspicious1",
            "date": "2026-01-01 12:00:00",
            "status": "Suspicious",
            "threat_level": "Low",
            "confidence": "55.0%",
            "entropy": 5.0,
            "metadata_status": "Test",
            "lsb_analysis": "Test",
            "noise_analysis": "Test",
            "ai_prediction": "Test",
            "ml_prediction": "Test",
            "dl_prediction": "Test",
            "recommendation": "Test",
            "detector_used": "Test",
            "execution_time": "1.0s",
            "report_path": "",
            "_raw_analysis": {},
        })

        stats = scan_store.get_stats()
        self.assertEqual(stats["total_scanned"], 3)
        self.assertEqual(stats["threats_detected"], 1)
        self.assertEqual(stats["suspicious_detected"], 1)
        self.assertEqual(stats["safe_detected"], 1)
        self.assertEqual(stats["reports_generated"], 1)

    def test_persistence_across_restart(self):
        """Test that data persists after clearing cache (simulating restart)."""
        test_scan = {
            "file_name": "persist.txt",
            "file_path": "/tmp/persist.txt",
            "file_size": "100 B",
            "file_type": "Text",
            "sha256": "persist1",
            "date": "2026-01-01 12:00:00",
            "status": "Safe",
            "threat_level": "None",
            "confidence": "0.0%",
            "entropy": 0.0,
            "metadata_status": "Test",
            "lsb_analysis": "Test",
            "noise_analysis": "Test",
            "ai_prediction": "Test",
            "ml_prediction": "Test",
            "dl_prediction": "Test",
            "recommendation": "Test",
            "detector_used": "Test",
            "execution_time": "1.0s",
            "report_path": "",
            "_raw_analysis": {},
        }

        # Add scan
        scan_store.add_scan(test_scan)
        self.assertEqual(len(scan_store.get_all_scans()), 1)

        # Clear cache (simulating app restart)
        scan_store._cache = None

        # Retrieve scan - should still be there
        scans = scan_store.get_all_scans()
        self.assertEqual(len(scans), 1)
        self.assertEqual(scans[0]["file_name"], "persist.txt")


class TestVideoTempFileCleanup(unittest.TestCase):
    """Test that video detector properly cleans up temporary files."""

    def test_tempfile_usage(self):
        """Test that video_detector uses tempfile module."""
        # Import the module to verify tempfile is imported
        import video_detector
        self.assertTrue(hasattr(video_detector, 'tempfile'),
                       "video_detector should import tempfile module")

    def test_temp_file_cleanup_in_finally(self):
        """Verify the finally block cleans up temp files."""
        # Read the video_detector.py source to verify cleanup logic
        video_detector_path = PROJECT_ROOT / "video_detector.py"
        with open(video_detector_path, 'r') as f:
            content = f.read()

        # Verify tempfile is used
        self.assertIn('tempfile.NamedTemporaryFile', content,
                      "video_detector should use tempfile.NamedTemporaryFile")

        # Verify cleanup is in finally block
        self.assertIn('finally:', content,
                      "video_detector should have a finally block for cleanup")
        self.assertIn('os.remove(temp_path)', content,
                      "video_detector should remove temp_path in finally block")


class TestChartPlaceholderData(unittest.TestCase):
    """Test that ChartPlaceholder accepts and uses real data."""

    def test_chart_placeholder_accepts_data(self):
        """Test that ChartPlaceholder.__init__ signature accepts data parameter."""
        # Read the chart_placeholder.py source to verify signature
        chart_placeholder_path = GUI_ROOT / "widgets" / "chart_placeholder.py"
        with open(chart_placeholder_path, 'r') as f:
            content = f.read()

        # Verify data parameter exists in __init__
        self.assertIn('def __init__(self, master, chart_type="bar", data=None', content,
                      "ChartPlaceholder.__init__ should accept data parameter")

    def test_chart_placeholder_uses_real_data(self):
        """Test that ChartPlaceholder.draw_chart uses real data when provided."""
        # Read the chart_placeholder.py source to verify data usage
        chart_placeholder_path = GUI_ROOT / "widgets" / "chart_placeholder.py"
        with open(chart_placeholder_path, 'r') as f:
            content = f.read()

        # Verify donut chart uses real data
        self.assertIn('if self.data and all(k in self.data for k in ["safe", "suspicious", "threat"]):',
                      content,
                      "ChartPlaceholder should use real data for donut chart")

        # Verify bar chart uses real data
        self.assertIn('if self.data and "days" in self.data and "scans" in self.data:',
                      content,
                      "ChartPlaceholder should use real data for bar chart")

        # Verify radar chart uses real data
        self.assertIn('if self.data and "categories" in self.data and "values" in self.data:',
                      content,
                      "ChartPlaceholder should use real data for radar chart")

    def test_entropy_histogram_no_random_data(self):
        """Test that entropy histogram does not use np.random for production data."""
        chart_placeholder_path = GUI_ROOT / "widgets" / "chart_placeholder.py"
        with open(chart_placeholder_path, 'r') as f:
            content = f.read()

        # Verify np.random is NOT used in entropy_hist section
        # The entropy_hist should use real data or show empty state
        self.assertNotIn('np.random.seed', content,
                         "ChartPlaceholder should not use np.random.seed for entropy histogram")
        self.assertNotIn('np.random.normal', content,
                         "ChartPlaceholder should not use np.random.normal for entropy histogram")

        # Verify empty state message exists
        self.assertIn('No entropy data available', content,
                      "ChartPlaceholder should show empty state when no entropy data is available")


class TestScanStoreNewFunctions(unittest.TestCase):
    """Test new scan_store functions for daily counts and entropy values."""

    def setUp(self):
        """Create a temporary scan store for testing."""
        self.temp_dir = tempfile.mkdtemp()
        self.original_data_dir = scan_store._DATA_DIR
        self.original_store_path = scan_store._STORE_PATH
        self.original_cache = scan_store._cache

        # Override the data directory
        scan_store._DATA_DIR = Path(self.temp_dir)
        scan_store._STORE_PATH = scan_store._DATA_DIR / "test_scan_history.json"
        scan_store._cache = None
        # Create an empty JSON file to prevent dummy data seeding
        with open(scan_store._STORE_PATH, 'w') as f:
            json.dump([], f)

    def tearDown(self):
        """Clean up temporary data."""
        scan_store._DATA_DIR = self.original_data_dir
        scan_store._STORE_PATH = self.original_store_path
        scan_store._cache = self.original_cache

        import shutil
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)

    def test_get_daily_scan_counts(self):
        """Test that get_daily_scan_counts aggregates scans by date."""
        from datetime import datetime, timedelta

        # Add scans with different dates
        today = datetime.now()
        yesterday = today - timedelta(days=1)

        scan_store.add_scan({
            "file_name": "test1.txt",
            "file_path": "/tmp/test1.txt",
            "file_size": "100 B",
            "file_type": "Text",
            "sha256": "test1",
            "date": today.strftime("%Y-%m-%d %H:%M:%S"),
            "status": "Safe",
            "threat_level": "None",
            "confidence": "0.0%",
            "entropy": 0.0,
            "metadata_status": "Test",
            "lsb_analysis": "Test",
            "noise_analysis": "Test",
            "ai_prediction": "Test",
            "ml_prediction": "Test",
            "dl_prediction": "Test",
            "recommendation": "Test",
            "detector_used": "Test",
            "execution_time": "1.0s",
            "report_path": "",
            "_raw_analysis": {},
        })

        scan_store.add_scan({
            "file_name": "test2.txt",
            "file_path": "/tmp/test2.txt",
            "file_size": "100 B",
            "file_type": "Text",
            "sha256": "test2",
            "date": yesterday.strftime("%Y-%m-%d %H:%M:%S"),
            "status": "Threat",
            "threat_level": "High",
            "confidence": "90.0%",
            "entropy": 7.5,
            "metadata_status": "Test",
            "lsb_analysis": "Test",
            "noise_analysis": "Test",
            "ai_prediction": "Test",
            "ml_prediction": "Test",
            "dl_prediction": "Test",
            "recommendation": "Test",
            "detector_used": "Test",
            "execution_time": "1.0s",
            "report_path": "",
            "_raw_analysis": {},
        })

        # Get daily counts
        daily_counts = scan_store.get_daily_scan_counts(days=7)

        # Verify structure
        self.assertIsInstance(daily_counts, dict)
        self.assertEqual(len(daily_counts), 7)  # 7 days

        # Verify counts
        today_str = today.strftime("%Y-%m-%d")
        yesterday_str = yesterday.strftime("%Y-%m-%d")
        self.assertEqual(daily_counts.get(today_str, 0), 1)
        self.assertEqual(daily_counts.get(yesterday_str, 0), 1)

    def test_get_entropy_values(self):
        """Test that get_entropy_values extracts entropy by status."""
        # Add scans with different statuses and entropy values
        scan_store.add_scan({
            "file_name": "clean.txt",
            "file_path": "/tmp/clean.txt",
            "file_size": "100 B",
            "file_type": "Text",
            "sha256": "clean1",
            "date": "2026-01-01 12:00:00",
            "status": "Safe",
            "threat_level": "None",
            "confidence": "0.0%",
            "entropy": 4.5,
            "metadata_status": "Test",
            "lsb_analysis": "Test",
            "noise_analysis": "Test",
            "ai_prediction": "Test",
            "ml_prediction": "Test",
            "dl_prediction": "Test",
            "recommendation": "Test",
            "detector_used": "Test",
            "execution_time": "1.0s",
            "report_path": "",
            "_raw_analysis": {},
        })

        scan_store.add_scan({
            "file_name": "stego.txt",
            "file_path": "/tmp/stego.txt",
            "file_size": "100 B",
            "file_type": "Text",
            "sha256": "stego1",
            "date": "2026-01-01 12:00:00",
            "status": "Threat",
            "threat_level": "High",
            "confidence": "90.0%",
            "entropy": 7.8,
            "metadata_status": "Test",
            "lsb_analysis": "Test",
            "noise_analysis": "Test",
            "ai_prediction": "Test",
            "ml_prediction": "Test",
            "dl_prediction": "Test",
            "recommendation": "Test",
            "detector_used": "Test",
            "execution_time": "1.0s",
            "report_path": "",
            "_raw_analysis": {},
        })

        scan_store.add_scan({
            "file_name": "suspicious.txt",
            "file_path": "/tmp/suspicious.txt",
            "file_size": "100 B",
            "file_type": "Text",
            "sha256": "susp1",
            "date": "2026-01-01 12:00:00",
            "status": "Suspicious",
            "threat_level": "Low",
            "confidence": "55.0%",
            "entropy": 6.2,
            "metadata_status": "Test",
            "lsb_analysis": "Test",
            "noise_analysis": "Test",
            "ai_prediction": "Test",
            "ml_prediction": "Test",
            "dl_prediction": "Test",
            "recommendation": "Test",
            "detector_used": "Test",
            "execution_time": "1.0s",
            "report_path": "",
            "_raw_analysis": {},
        })

        # Get entropy values
        entropy_values = scan_store.get_entropy_values()

        # Verify structure
        self.assertIsInstance(entropy_values, dict)
        self.assertIn("clean", entropy_values)
        self.assertIn("stego", entropy_values)

        # Verify values
        self.assertEqual(len(entropy_values["clean"]), 1)
        self.assertEqual(entropy_values["clean"][0], 4.5)
        self.assertEqual(len(entropy_values["stego"]), 2)  # Threat + Suspicious
        self.assertIn(7.8, entropy_values["stego"])
        self.assertIn(6.2, entropy_values["stego"])


if __name__ == "__main__":
    unittest.main()
