import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import docker_reader
import reporter
import summarize_report


class MonitoringRegressionTests(unittest.TestCase):
    def test_docker_metadata_omits_credentials(self):
        source = {"Id": "123", "Name": "/example", "Config": {
            "Env": ["SECRET=example"], "Cmd": ["secret"],
            "Image": "app", "Labels": {"com.docker.compose.project": "app", "secret": "value"},
        }, "HostConfig": {"Binds": ["/etc:/host"]}}
        result = docker_reader.inspect_metadata(source)
        self.assertNotIn("Env", result["Config"])
        self.assertNotIn("Cmd", result["Config"])
        self.assertNotIn("HostConfig", result)
        self.assertEqual(result["Config"]["Labels"], {"com.docker.compose.project": "app"})

    def test_docker_replay_frame_keeps_original_timestamp(self):
        message = b"2026-12-20T03:01:02.123456789Z hello\n"
        frame = b"\x01\x00\x00\x00" + len(message).to_bytes(4, "big") + message
        self.assertEqual(list(docker_reader.docker_frames(io.BytesIO(frame))), [(frame, message)])
        self.assertEqual(docker_reader.timestamp_ns(message) % 10**9, 123456789)

    def test_ai_queue_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "host-file"
            target.write_text("untouched")
            link = root / "request-test.json"
            link.symlink_to(target)
            with self.assertRaises(OSError):
                summarize_report.read_request(link)
            (root / "result-test.tmp").symlink_to(target)
            summarize_report.write_json(root / "result-test.json", {"summary": ["safe"]})
            self.assertEqual(target.read_text(), "untouched")

    def test_normal_service_and_failure_are_distinguished(self):
        base = {"ports": [], "services": [], "failed": [], "containers": {}, "hashes": {}}
        unit = "anacron.service"
        with patch.dict("os.environ", {"ROUTINE_SYSTEMD_SERVICES": unit}):
            self.assertEqual(reporter.check_inventory({**base, "services": [unit]}, base), [])
            self.assertTrue(reporter.check_inventory({**base, "failed": [unit]}, base))

    def test_log_cursor_survives_repeated_queries(self):
        state = {}
        now = 2_000_000_000_000
        log = {"data": {"result": [{"values": [[str(now - 1), "event"]]}]}}
        with patch.object(reporter.time, "time_ns", return_value=now), patch.object(reporter, "request", return_value=log):
            self.assertEqual(len(reporter.new_log_events(state, "test", reporter.JOURNAL, "event")), 1)
            self.assertEqual(reporter.new_log_events(state, "test", reporter.JOURNAL, "event"), [])
        self.assertEqual(state["test_cursor"], now)


if __name__ == "__main__":
    unittest.main()
