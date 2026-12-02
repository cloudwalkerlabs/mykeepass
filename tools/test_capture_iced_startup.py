"""Check percentile boundaries and reject misleading sample/report inputs."""
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from capture_iced_startup import capture, summary


class StartupReportTests(unittest.TestCase):
    def test_nearest_rank_p95_and_even_median(self):
        self.assertEqual(summary(list(range(1, 21))), {
            "n": 20, "median_ms": 10.5, "p95_ms": 19,
        })
        self.assertEqual(summary([3]), {"n": 1, "median_ms": 3, "p95_ms": 3})

    def test_invalid_distributions_are_rejected(self):
        for values in ([], [-1], [float("nan")], [float("inf")]):
            with self.assertRaises(ValueError):
                summary(values)

    def test_requires_exactly_one_ready_marker(self):
        for stdout in ("", "M0_ICED_READY_MS=123", "M0_ICED_READY_FRAME_ACK_MS=1\n" * 2):
            with patch("capture_iced_startup.subprocess.run", return_value=SimpleNamespace(stdout=stdout)):
                with self.assertRaises(ValueError):
                    capture("unused-test-binary", 1, 1)

    def test_each_process_receives_distinct_temporary_data(self):
        with patch("capture_iced_startup.subprocess.run", return_value=SimpleNamespace(
            stdout="M0_ICED_READY_FRAME_ACK_MS=12.5\n"
        )) as run:
            rows = capture("unused-test-binary", 2, 1)
        self.assertEqual([row["ready_frame_ack_ms"] for row in rows], [12.5, 12.5])
        first, second = [call.args[0] for call in run.call_args_list]
        self.assertNotEqual(first[2], second[2])
        self.assertEqual(first[1], "--data-dir")
        self.assertEqual(first[3], "--startup-only")


if __name__ == "__main__":
    unittest.main()
