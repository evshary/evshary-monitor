import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import docker_reader
import collect_host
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

    def test_news_worker_normal_lifecycle_and_failure(self):
        base = {"ports": [], "services": [], "failed": [], "containers": {}, "hashes": {}, "news_events": []}
        name = "evshary-news-fetch-" + "a" * 32
        worker = {"news_worker": True, "state": "created", "ports": "", "health": "none", "exit_code": 0, "restarts": 0, "started": "0001-01-01T00:00:00Z"}
        created = {**base, "containers": {name: worker}}
        running = {**base, "containers": {name: {**worker, "state": "running", "started": "2026-12-21T03:00:00Z"}}}
        self.assertEqual(reporter.check_inventory(created, base), [])
        self.assertEqual(reporter.check_inventory(running, created), [])
        self.assertEqual(reporter.check_inventory(base, running), [])
        restarted = {**base, "containers": {name: {**running["containers"][name], "started": "2026-12-21T03:01:00Z", "restarts": 1}}}
        self.assertTrue(reporter.check_inventory(restarted, running))
        for change in ({"news_worker": False}, {"ports": "0.0.0.0:3000->3000/tcp"}, {"state": "exited", "exit_code": 1}):
            self.assertTrue(reporter.check_inventory({**base, "containers": {name: {**worker, **change}}}, base))
        event = {"key": "die", "name": name, "action": "die", "exit_code": "1"}
        failure = {**base, "news_events": [event]}
        self.assertTrue(reporter.check_inventory(failure, base))
        self.assertEqual(reporter.check_inventory(failure, failure), [])
        normal = {**base, "news_events": [{**event, "exit_code": "0"}]}
        self.assertEqual(reporter.check_inventory(normal, base), [])

    def test_news_worker_requires_compose_identity(self):
        labels = {"com.docker.compose.project": "evshary-services",
                  "com.docker.compose.service": "news-fetch", "com.docker.compose.oneoff": "True"}
        name = "evshary-news-fetch-" + "a" * 32
        self.assertTrue(collect_host.news_worker(name, labels))
        self.assertFalse(collect_host.news_worker(name, {}))
        self.assertFalse(collect_host.news_worker("evshary-services-news-1", labels))

    def test_news_events_record_short_lived_workers_and_deduplicate(self):
        now = 100_000 * 10**9
        name = "evshary-news-fetch-" + "a" * 32
        labels = {"name": name, "com.docker.compose.project": "evshary-services",
                  "com.docker.compose.service": "news-fetch", "com.docker.compose.oneoff": "True"}
        records = [json.dumps({"Actor": {"ID": "abc", "Attributes": {**labels, "exitCode": "0"}},
                               "Action": action, "timeNano": now - (3 - index) * 10**9})
                   for index, action in enumerate(("create", "die", "destroy"))]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "host.json"
            with patch.object(collect_host, "OUTPUT", output), patch.object(collect_host.time, "time_ns", return_value=now), patch.object(collect_host, "run", return_value="\n".join(records)):
                events = collect_host.news_events()
                self.assertEqual([event["action"] for event in events], ["create", "die", "destroy"])
                output.write_text(json.dumps({"news_events": events}))
                self.assertEqual(collect_host.news_events(), events)
        with patch.object(reporter, "count", return_value=0):
            summary = reporter.routine_summary({"failed": [], "news_events": events})
        self.assertIn("  新聞下載容器：建立 1 次，移除 1 次", summary)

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
