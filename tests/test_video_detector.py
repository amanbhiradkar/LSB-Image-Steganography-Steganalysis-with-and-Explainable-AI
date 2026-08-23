import os
import tempfile
import unittest

import cv2
import numpy as np

from video_detector import analyze_video


class VideoDetectorTests(unittest.TestCase):
    def test_analyze_video_returns_structured_results(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            video_path = os.path.join(temp_dir, "sample_video.mp4")
            writer = cv2.VideoWriter(
                video_path,
                cv2.VideoWriter_fourcc(*"mp4v"),
                10.0,
                (32, 24),
            )
            self.assertTrue(writer.isOpened(), "Video writer should be created")

            for frame_index in range(8):
                frame = np.zeros((24, 32, 3), dtype=np.uint8)
                frame[:, :, 0] = (frame_index * 20) % 256
                frame[:, :, 1] = (frame_index * 30) % 256
                frame[:, :, 2] = (frame_index * 40) % 256
                writer.write(frame)

            writer.release()

            result = analyze_video(video_path)

            self.assertIn("metadata", result)
            self.assertIn("frame_analysis", result)
            self.assertIn("histogram_analysis", result)
            self.assertIn("lsb_analysis", result)
            self.assertIn("frame_count", result["metadata"])
            self.assertGreaterEqual(result["metadata"]["frame_count"], 1)
            self.assertIn("sampled_frame_count", result["frame_analysis"])
            self.assertIn("histogram_channels", result["histogram_analysis"])
            self.assertIn("lsb_non_zero_count", result["lsb_analysis"])


if __name__ == "__main__":
    unittest.main()
