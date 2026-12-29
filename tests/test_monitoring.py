import io
from concurrent.futures import Future
import json
import sys
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import docker_reader
import collect_host
import collect_ai_usage
import track_deploy
import watchdog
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

    def test_dispatcher_lifecycle_and_wifi_disconnect_are_distinct(self):
        base = {"ports": [], "services": [], "failed": [], "containers": {}, "hashes": {}}
        name = "NetworkManager-dispatcher.service"
        with patch.dict("os.environ", {}, clear=True):
            self.assertEqual(reporter.check_inventory({**base, "services": [name]}, base), [])
            self.assertTrue(reporter.check_inventory({**base, "failed": [name]}, base))
        state = {}
        start = 2_000_000_000 * 10**9
        disconnect = (start, "CTRL-EVENT-DISCONNECTED")
        reconnect = (start + 10**9, "CTRL-EVENT-CONNECTED")
        with patch.object(reporter, "new_log_events", side_effect=[
                [(start - 1, "CTRL-EVENT-CONNECTED")], [disconnect], [], [reconnect], [disconnect, reconnect]]):
            self.assertEqual(reporter.wifi_alerts(state), [])
            self.assertIn("尚未", reporter.wifi_alerts(state)[0])
            self.assertEqual(reporter.wifi_alerts(state), [])
            self.assertIn("1.0 秒後已重新連線", reporter.wifi_alerts(state)[0])
            self.assertEqual(reporter.wifi_alerts(state), [])
            self.assertNotIn("wifi_disconnected", state)

    def test_wifi_recovery_reconciles_stale_state_without_new_notification(self):
        state = {"wifi_disconnected": 100, "wifi_notified": True,
                 "inventory": {"wifi": {"sampled": 200, "connected": True}}}
        with patch.object(reporter, "new_log_events", side_effect=[[], [(100, "CTRL-EVENT-DISCONNECTED")]]):
            self.assertEqual(reporter.run_check(state, [], "Wi-Fi", reporter.wifi_alerts), [])
            self.assertEqual(reporter.run_check(state, [], "Wi-Fi", reporter.wifi_alerts), [])
        self.assertNotIn("wifi_disconnected", state)
        self.assertFalse(state["wifi_notified"])

    def test_network_outage_groups_tunnel_errors_and_waits_for_fresh_probes(self):
        start = 2_000_000_000
        state = {"inventory": {"time": start - 1, "probes": dict.fromkeys(reporter.TUNNELS, "ok")}}
        down = (start * 10**9, "CTRL-EVENT-DISCONNECTED")
        up = ((start + 84) * 10**9, "CTRL-EVENT-CONNECTED")
        bursts = [reporter.Alert("Docker 錯誤突增", "docker_errors", name, analyze=True) for name in reporter.TUNNELS]
        with patch.object(reporter, "new_log_events", side_effect=[[down], [], [up], [down]]):
            self.assertFalse(reporter.network_alerts(state, reporter.wifi_alerts(state), start + 12))
            self.assertFalse(reporter.network_alerts(state, reporter.wifi_alerts(state) + bursts, start + 78))
            self.assertFalse(reporter.network_alerts(state, reporter.wifi_alerts(state), start + 110))
            state["inventory"]["time"] = start + 130
            alerts = reporter.network_alerts(state, reporter.wifi_alerts(state), start + 140)
        self.assertEqual(len(alerts), 1)
        self.assertIn("84.0 秒", alerts[0])
        self.assertIn("課輔 Tunnel｜正常", alerts[0])
        self.assertIn("services Tunnel｜正常", alerts[0])
        self.assertFalse(reporter.incident_triggers(alerts))
        self.assertEqual(reporter.network_alerts(state, bursts, start + 200), bursts)

    def test_persistent_network_outage_still_alerts_once(self):
        state = {"wifi_disconnected": 100 * 10**9}
        event = reporter.Alert("斷線", "wifi_down")
        self.assertEqual(reporter.network_alerts(state, [event], 101), [])
        self.assertIn("超過 2 分鐘", reporter.network_alerts(state, [], 220)[0])
        self.assertFalse(reporter.network_alerts(state, [], 250))

    def test_audit_sudoers_operations_require_matching_path_and_configuration_time(self):
        stamp = 2_000_000_000
        ids = [f"audit({stamp}.123:{i})" for i in (1, 2)]
        records = [(stamp * 10**9, f'type=SYSCALL msg={event}: success=yes comm="{op}" key="evshary_privilege"')
                   for event, op in zip(ids, ("chown", "chmod"))]
        paths = [[str(stamp * 10**9), f'type=PATH msg={event}: name="/etc/sudoers"'] for event in ids]
        state = {"inventory": {"sudo_configured_at": stamp}}
        with patch.object(reporter, "new_log_events", return_value=records), \
                patch.object(reporter, "request", return_value={"data": {"result": [{"values": paths}]}}):
            self.assertEqual(reporter.audit_alerts(state), ["sudo 套件更新期間調整 /etc/sudoers 的擁有者與權限（2 筆）"])
            state["inventory"]["sudo_configured_at"] = stamp - 60
            self.assertNotIn("套件更新", reporter.audit_alerts(state)[0])
            paths.pop()
            self.assertIn("privilege 1 筆", reporter.audit_alerts(state)[-1])

    def test_deployment_exit_requires_exact_old_id_and_healthy_replacement(self):
        name = "evshary-services-study-1"
        row = {"name": name, "service": "study", "state": "running", "health": "healthy"}
        event = {"key": "a", "id": "old", "name": name, "time": 102 * 10**9, "action": "die", "exit_code": "137"}
        run = {"id": "deploy", "project": "evshary-services", "start": 100, "end": 105, "status": "success",
               "before": {"old": row}, "after": {"new": row}}
        base = {"ports": [], "services": [], "failed": [], "containers": {}, "hashes": {}, "time": 99}
        current = {**base, "time": 106, "deployment_runs": [run], "container_fault_events": [event]}
        self.assertEqual(reporter.check_inventory(current, base), [])
        for change in ({"id": "other"}, {"time": 106 * 10**9}, {"exit_code": "1"}, {"action": "oom"}):
            self.assertTrue(reporter.check_inventory({**current, "container_fault_events": [{**event, **change}]}, base))
        for change in ({"status": "failed"}, {"after": {}}, {"after": {"new": {**row, "health": "unhealthy"}}}):
            self.assertTrue(reporter.check_inventory({**current, "deployment_runs": [{**run, **change}]}, base))
        active = {**current, "time": 103, "deployment_runs": [{**run, "status": "running"}]}
        self.assertEqual(reporter.check_inventory(active, base), [])
        self.assertEqual(reporter.check_inventory(current, active), [])
        failed = {**current, "deployment_runs": [{**run, "status": "failed"}]}
        self.assertTrue(any("異常退出" in a for a in reporter.check_inventory(failed, active)))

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

    def test_ai_usage_deduplication_and_unknown_counts(self):
        now = 40 * collect_ai_usage.DAY
        source = "evshary-news"
        measured = {"id": "cursor1", "time": now - 60, "feature": "summary", "provider": "codex_cli",
                    "model": "unknown", "failed": False, "partial": False, "calls": 1, "measured_calls": 1,
                    "tokens": {"input_tokens": 100, "cached_input_tokens": 40,
                               "output_tokens": 20, "reasoning_output_tokens": 5}}
        missing = {**measured, "id": "cursor2", "failed": True, "tokens": None, "measured_calls": 0}
        with patch.object(collect_ai_usage, "source_records", return_value=iter([measured, missing])), patch.dict(collect_ai_usage.SOURCES, {source: ("journal",)}, clear=True):
            state = collect_ai_usage.update({}, now)
        with patch.object(collect_ai_usage, "source_records", return_value=iter([measured, missing])), patch.dict(collect_ai_usage.SOURCES, {source: ("journal",)}, clear=True):
            state = collect_ai_usage.update(state, now + 60)
        report, metrics = collect_ai_usage.render(state, now + 60)
        result = report["services"][source]["periods"]["24h"]
        self.assertEqual(result["tokens"]["total_tokens"], 120)
        self.assertEqual(result["operations"], 2)
        self.assertEqual(result["measured"], 1)
        self.assertEqual(result["failed"], 1)
        self.assertIn('kind="total_tokens"} 120', metrics)
        self.assertIsNone(collect_ai_usage.summarize([missing])["tokens"]["total_tokens"])
        self.assertIsNone(collect_ai_usage.normalize_tokens({"input_tokens": 5, "cached_input_tokens": 6, "output_tokens": 1}))
        with patch.object(collect_ai_usage, "source_records", side_effect=RuntimeError), patch.dict(collect_ai_usage.SOURCES, {source: ("journal",)}, clear=True), patch("builtins.print"):
            state = collect_ai_usage.update(state, now + 120)
        self.assertFalse(state[source]["up"])
        self.assertEqual(len(state[source]["records"]), 2)

    def test_monitor_ai_logs_only_usage_counts(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events"
            path.write_text(json.dumps({"type": "item.completed", "item": {"text": "private response"}}) + "\n" +
                            json.dumps({"type": "turn.completed", "usage": {"input_tokens": 10, "cached_input_tokens": 3, "output_tokens": 4}}) + "\n")
            with patch("builtins.print") as mocked:
                summarize_report.log_usage(path, 0)
            message = mocked.call_args.args[0]
            self.assertNotIn("private response", message)
            usage = json.loads(message.removeprefix("monitor-token-usage "))
            self.assertEqual(usage["input_tokens"], 10)
            self.assertTrue(usage["complete"])

    def test_backup_restart_only_suppressed_with_exact_successful_window(self):
        name = "tutoring-web-1"
        start = 2_000_000_000
        stamp = lambda value: reporter.dt.datetime.fromtimestamp(value, reporter.dt.timezone.utc).isoformat()
        container = {"id": "a" * 64, "state": "running", "started": stamp(start - 500), "finished": stamp(start - 600),
                     "ports": "8000/tcp", "health": "healthy", "exit_code": 0, "oom": False, "restarts": 0}
        old = {"ports": [], "services": [], "failed": [], "containers": {name: container}, "hashes": {}, "time": start - 10}
        active = {"id": "backup", "start": start, "status": "running", "containers": {"web": container["id"]}}
        stopped = {**container, "state": "exited", "finished": stamp(start + 2), "ports": "", "health": "unhealthy"}
        during = {**old, "time": start + 4, "backup_runs": [active], "containers": {name: stopped}}
        self.assertEqual(reporter.check_inventory(during, old), [])
        restarted = {**container, "started": stamp(start + 10), "finished": stamp(start + 2)}
        success = {**active, "end": start + 12, "status": "success"}
        after = {**old, "time": start + 60, "backup_runs": [success], "containers": {name: restarted}}
        self.assertEqual(reporter.check_inventory(after, old), [])
        self.assertEqual(reporter.check_inventory(after, during), [])
        self.assertEqual(reporter.check_inventory(during, during), [])
        self.assertFalse(reporter.incident_triggers(reporter.check_inventory(during, old)))
        # The backup can finish while the collector is reading the rest of the inventory.
        mixed = {**during, "time": start + 13, "container_sampled_at": start + 4, "backup_runs": [success]}
        self.assertEqual(reporter.check_inventory(mixed, old), [])
        self.assertEqual(reporter.check_inventory(after, mixed), [])
        for row, expected in ((stopped, "課輔備份後容器未恢復"),
                              ({**restarted, "health": "unhealthy"}, "容器健康檢查失敗")):
            persistent = {**after, "containers": {name: row}}
            alerts = reporter.check_inventory(persistent, during)
            self.assertIn(f"{expected} {name}", alerts)
            if row["state"] == "running":
                self.assertEqual(alerts, [f"容器健康檢查失敗 {name}"])
            self.assertTrue(reporter.incident_triggers(alerts))
            self.assertEqual(reporter.check_inventory(persistent, persistent), [])
        for change in ({"id": "b" * 64}, {"exit_code": 1}, {"oom": True}, {"finished": stamp(start - 1)}):
            invalid = {**during, "containers": {name: {**stopped, **change}}}
            self.assertIn(f"容器健康檢查失敗 {name}", reporter.check_inventory(invalid, old))
        self.assertTrue(reporter.check_inventory({**after, "backup_runs": []}, old))
        for change in ({"id": "b" * 64}, {"started": stamp(start + 50)}, {"restarts": 1}, {"oom": True}, {"health": "unhealthy"}):
            self.assertTrue(reporter.check_inventory({**after, "containers": {name: {**restarted, **change}}}, old))
        failed = {**success, "status": "failed"}
        self.assertIn("課輔備份或服務恢復失敗", reporter.check_inventory({**after, "backup_runs": [failed]}, during))
        late = {**during, "time": start + reporter.BACKUP_MAX_SECONDS + 1}
        self.assertIn("課輔備份超過 15 分鐘尚未完成", reporter.check_inventory(late, during))
        self.assertNotIn("課輔備份超過 15 分鐘尚未完成", reporter.check_inventory(late, late))

    def test_backup_stream_requires_label_and_does_not_alert_on_success(self):
        name = "tutoring-backup-stream-" + "a" * 32
        self.assertTrue(collect_host.backup_stream(name, {"com.evshary.backup.stream": "tutoring"}))
        self.assertFalse(collect_host.backup_stream(name, {}))
        base = {"ports": [], "services": [], "failed": [], "containers": {}, "hashes": {}}
        worker = {"backup_stream": True, "state": "exited", "ports": "", "exit_code": 0, "health": "none"}
        snapshot = {**base, "containers": {name: worker}}
        self.assertEqual(reporter.check_inventory(snapshot, base), [])
        self.assertEqual(reporter.check_inventory(base, snapshot), [])
        self.assertTrue(reporter.check_inventory({**base, "containers": {name: {**worker, "exit_code": 1}}}, base))

    def test_incident_cooldown_budget_and_test_containers(self):
        state = {}
        now = reporter.dt.datetime.fromtimestamp(2_000_000_000, reporter.TZ)
        with patch.dict("os.environ", {"AI_INCIDENT_ENABLED": "true", "AI_INCIDENT_COOLDOWN_MINUTES": "30", "AI_INCIDENT_MAX_PER_DAY": "2"}):
            reporter.reserve_incident(state, ["Docker 錯誤突增（5 分鐘 52 筆）", "容器重新啟動 evshary-services-e2e-123-study-1"], now)
            self.assertEqual(len(state["incident_jobs"]), 1)
            job = next(iter(state["incident_jobs"].values()))
            self.assertEqual(len(job["alerts"]), 1)
            reporter.reserve_incident(state, ["Docker 錯誤突增（5 分鐘 100 筆）"], now + reporter.dt.timedelta(minutes=5))
            self.assertEqual(len(state["incident_jobs"]), 1)
            reporter.reserve_incident(state, ["CPU 溫度超過 90°C"], now + reporter.dt.timedelta(minutes=5))
            self.assertEqual(len(state["incident_jobs"]), 2)
            reporter.reserve_incident(state, ["Ubuntu OOM 記錄（5 分鐘 1 筆）"], now + reporter.dt.timedelta(minutes=40))
            self.assertEqual(len(state["incident_jobs"]), 2)

    def test_recovered_incident_without_evidence_releases_reserved_ai_slot(self):
        now = reporter.dt.datetime.fromtimestamp(2_000_000_000, reporter.TZ)
        name = "tutoring-web-1"
        event = reporter.Alert("容器健康檢查失敗 " + name, "health", name, analyze=True)
        current = {"time": now.timestamp(), "containers": {name: {"state": "running", "health": "healthy"}}}
        state = {}
        with tempfile.TemporaryDirectory() as directory, patch.object(reporter, "AI_REQUESTS", Path(directory)), \
                patch.object(reporter, "AI_RESULTS", Path(directory)), patch.object(reporter.time, "time", return_value=now.timestamp()), \
                patch.dict("os.environ", {"AI_INCIDENT_ENABLED": "true", "AI_INCIDENT_MAX_PER_DAY": "1"}):
            reporter.reserve_incident(state, [event], now)
            job_id, job = next(iter(state["incident_jobs"].items()))
            self.assertTrue(reporter.analysis_needed(job, {"events": [{"service": name, "category": "連線遭拒"}]}, current))
            self.assertTrue(reporter.analysis_needed(job, {}, {**current, "containers": {}}))
            future = Future()
            future.set_result({})
            reporter.advance_incidents(state, None, (job_id, future), current)
            self.assertFalse(state["incident_history"])
            self.assertFalse(state["incident_jobs"])
            self.assertFalse(list(Path(directory).glob("*.json")))
            reporter.reserve_incident(state, [event], now)
            self.assertTrue(state["incident_jobs"])

    def test_daily_ai_is_only_requested_for_noteworthy_events(self):
        now = reporter.dt.datetime.fromtimestamp(2_000_000_000, reporter.TZ)
        facts = {"systemd_failed": 0, "containers_unhealthy": 0, "crowdsec_alerts": 0, "auditd_active": True,
                 "coverage_hours": 24, "cpu_percent_avg": 4.2, "max_cpu_temperature": 60,
                 "ram_percent": 30, "disk_percent": 40, "http_5xx": 12, "http_5xx_test": 12, "ai_usage": {}}
        report = {"facts": facts, "fallback": ["規則摘要"], "lines": []}
        with tempfile.TemporaryDirectory() as directory, patch.object(reporter, "AI_REQUESTS", Path(directory)), \
                patch.object(reporter, "AI_RESULTS", Path(directory)), patch.object(reporter, "daily", return_value=report), \
                patch.dict("os.environ", {"AI_SUMMARY_ENABLED": "true"}):
            current = {"probes": {"tutoring-proxy-1": "ok"}}
            draft = reporter.prepare_report(current, now)
            self.assertFalse(draft["ai_requested"])
            self.assertIn("目前沒有待處理的異常", draft["brief"])
            self.assertEqual(len(list(reporter.telegram_chunks(draft["brief"]))), 1)
            self.assertIsNotNone(reporter.finish_report(draft))
            self.assertFalse(list(Path(directory).glob("*.json")))
            draft = reporter.prepare_report(current, now, ["根磁碟使用率超過 90%"])
            self.assertTrue(draft["ai_requested"])
            self.assertIn("根磁碟使用率超過 90%", draft["brief"])
            self.assertIsNone(reporter.finish_report(draft))
            self.assertEqual(len(list(Path(directory).glob("*.json"))), 1)

    def test_incident_evidence_never_exports_raw_logs(self):
        created = 2_000_000_000
        row = {"stream": {"service": "tutoring-fixed-tunnel"}, "values": [[str(int(created*1e9)), json.dumps({"message": "QUIC timeout: no recent network activity password=SECRET raw private message"})]]}
        def query(url, params=None, **kwargs):
            if "query_range" in url:
                return {"data": {"result": [row]}}
            if "loki" in url:
                return {"data": {"result": [{"metric": {"service": "tutoring-fixed-tunnel"}, "value": [created, "20"]}]}}
            return {"data": {"result": [{"value": [created, "20"]}]}}
        with patch.object(reporter, "request", side_effect=query), patch.object(reporter.time, "time", return_value=created+60):
            facts = reporter.incident_evidence({"created": created, "alerts": ["Docker 錯誤突增"]}, {})
        encoded = json.dumps(facts, ensure_ascii=False)
        self.assertIn("Cloudflare Tunnel QUIC 連線逾時", encoded)
        self.assertNotIn("SECRET", encoded)
        self.assertNotIn("private message", encoded)
        self.assertEqual(facts["metrics"]["cpu_percent"]["incident"], 20)

    def test_incident_usage_logged_by_feature_and_displayed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "usage.jsonl"
            path.write_text(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 20, "cached_input_tokens": 5, "output_tokens": 10}}) + "\n")
            with patch("builtins.print"):
                usage = summarize_report.log_usage(path, 0, "incident-analysis")
            self.assertEqual(usage["stage"], "incident-analysis")
            self.assertTrue(usage["complete"])
            lines = reporter.incident_result_lines({"alerts": ["Docker 錯誤突增"]}, {"usage": usage})
            self.assertIn("30 Tokens", "\n".join(lines))
            self.assertIn("未知", "\n".join(reporter.incident_result_lines({"alerts": []}, {})))
        now = 2_000_000_000
        record = {"id": "incident", "time": now, "feature": "incident-analysis", "provider": "codex_cli", "model": "unknown",
                  "failed": False, "partial": False, "calls": 1, "measured_calls": 1,
                  "tokens": {"input_tokens": 20, "cached_input_tokens": 5, "output_tokens": 10, "reasoning_output_tokens": None}}
        report, metrics = collect_ai_usage.render({"evshary-monitor": {"up": True, "records": [record]}}, now)
        period = report["services"]["evshary-monitor"]["periods"]["24h"]
        self.assertEqual(period["features"]["incident-analysis"]["tokens"]["total_tokens"], 30)
        self.assertEqual(period["features"]["daily-summary"]["operations"], 0)
        self.assertIn('feature="incident-analysis",provider="codex_cli",model="unknown",kind="total_tokens"} 30', metrics)

    def test_incident_result_is_delivered_once_and_has_tokens(self):
        now = 2_000_000_000
        job_id = "incident-test"
        job = {"id": job_id, "created": now, "alerts": ["Docker 錯誤突增"], "requested": True}
        state = {"incident_jobs": {job_id: job}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / f"result-{job_id}.json").write_text(json.dumps({"analysis": {"cause": "網路中斷", "impact": "Tunnel", "status": "已恢復", "confidence": "高", "evidence": [], "next_steps": []}, "usage": {"input_tokens": 12, "output_tokens": 3, "complete": True}}))
            with patch.object(reporter, "AI_REQUESTS", path), patch.object(reporter, "AI_RESULTS", path), patch.object(reporter.time, "time", return_value=now+10), patch.object(reporter, "publish") as publish:
                self.assertIsNone(reporter.advance_incidents(state, None, None, {}))
                self.assertIsNone(reporter.advance_incidents(state, None, None, {}))
                self.assertEqual(publish.call_count, 1)
                self.assertEqual(publish.call_args.args[0], "analysis")
                self.assertIn("15 Tokens", "\n".join(publish.call_args.args[2]))
                self.assertEqual(state["incident_jobs"], {})

    def test_deployment_suppresses_only_confirmed_container_transitions(self):
        start = 2_000_000_000
        stamp = lambda value: reporter.dt.datetime.fromtimestamp(value, reporter.dt.timezone.utc).isoformat()
        name = "evshary-services-news-1"
        old_id, new_id = "a" * 64, "b" * 64
        old = {"id": old_id, "project": "evshary-services", "service": "news", "state": "running", "health": "healthy",
               "ports": "", "started": stamp(start-500), "created": stamp(start-600), "restarts": 0, "exit_code": 0}
        new = {**old, "id": new_id, "created": stamp(start+1), "started": stamp(start+2)}
        base = {"ports": [], "services": [], "failed": [], "hashes": {}, "time": start-10, "containers": {name: old}}
        record = {"id": "deploy", "project": "evshary-services", "services": ["news"], "start": start,
                  "end": start+5, "status": "success", "before": {old_id: old}, "after": {new_id: new}}
        after = {**base, "time": start+10, "containers": {name: new}, "deployment_runs": [record]}
        self.assertEqual(reporter.check_inventory(after, base), [])
        self.assertTrue(reporter.check_inventory({**after, "deployment_runs": []}, base))
        self.assertTrue(reporter.check_inventory({**after, "containers": {name: {**new, "started": stamp(start+20)}}}, base))
        self.assertTrue(reporter.check_inventory({**after, "containers": {name: {**new, "health": "unhealthy"}}}, base))
        self.assertTrue(reporter.check_inventory({**after, "deployment_runs": [{**record, "status": "failed"}]}, base))
        active = {**record, "status": "running"}; active.pop("end"); active.pop("after")
        self.assertEqual(reporter.check_inventory({**after, "deployment_runs": [active]}, base), [])

    def test_unexplained_restart_alert_does_not_spend_ai_tokens(self):
        ordinary = "容器重新啟動 tutoring-web-1"
        self.assertFalse(reporter.incident_triggers([ordinary]))
        state = {}
        self.assertEqual(reporter.repeated_restart_alerts(state, [ordinary], 1000), [])
        repeated = reporter.repeated_restart_alerts(state, [ordinary], 1100)
        self.assertEqual(repeated, ["容器反覆重啟 tutoring-web-1"])
        self.assertTrue(reporter.incident_triggers(repeated))
        self.assertTrue(reporter.incident_triggers(["容器異常退出 tutoring-web-1 (exit=1)"]))
        self.assertTrue(reporter.incident_triggers(["容器 OOM tutoring-web-1"]))

    def test_deploy_wrapper_records_result_and_health(self):
        before = {"old": {"service": "news", "state": "running", "health": "healthy", "started": "old", "exit_code": 0, "oom": False, "restarts": 0}}
        after = {"new": {**before["old"], "started": "new"}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            with patch.object(track_deploy, "DIRECTORY", path), patch.object(track_deploy, "snapshot", side_effect=[before, after]), patch.object(track_deploy.subprocess, "call", return_value=0):
                self.assertEqual(track_deploy.deploy("evshary-services", ["news"], ["synthetic"]), 0)
            record = json.loads(next(path.glob("*.json")).read_text())
            self.assertEqual(record["status"], "success")
            self.assertEqual(record["before"], before)
            self.assertEqual(record["after"], after)
            with patch.object(track_deploy, "DIRECTORY", path), patch.object(track_deploy, "snapshot", side_effect=[before, after]), patch.object(track_deploy.subprocess, "call", return_value=1):
                self.assertEqual(track_deploy.deploy("evshary-services", ["news"], ["synthetic"]), 1)
            self.assertEqual({json.loads(p.read_text())["status"] for p in path.glob("*.json")}, {"success", "failed"})

    def test_deploy_requires_running_services_even_when_command_succeeded(self):
        web = {"service": "web", "id": "web", "project": "tutoring", "state": "running",
               "health": "healthy", "started": "old", "exit_code": 0, "oom": False, "restarts": 0}
        before = {"web": web}
        for after in ({}, {"web": {**web, "state": "exited"}}):
            with self.subTest(after=after), tempfile.TemporaryDirectory() as directory:
                path = Path(directory)
                with patch.object(track_deploy, "DIRECTORY", path), \
                        patch.object(track_deploy, "snapshot", side_effect=[before, after]), \
                        patch.object(track_deploy.subprocess, "call", return_value=0):
                    self.assertEqual(track_deploy.deploy("tutoring", [], ["synthetic"]), 1)
                run = json.loads(next(path.glob("*.json")).read_text())
                self.assertEqual(run["status"], "failed")
                self.assertEqual(run["failures"], ["web"])
                current = {"time": run["end"], "deployment_runs": [{**run, "status": "success"}]}
                self.assertFalse(reporter.deployment_transition(web, after.get("web"), current, {}))
        migrate = {**web, "service": "migrate", "state": "exited", "health": "none"}
        self.assertEqual(track_deploy.deployment_failures(before, {**before, "m": migrate}, {"web"}, {"migrate"}), [])

    def test_knowledge_probe_checks_login_redirect_separately_from_homepage(self):
        gateway = "evshary-services-gateway-1"
        containers = {gateway: {"state": "running", "id": "gateway"}}
        with patch.object(collect_host, "run", return_value="192.0.2.1"), \
                patch.object(collect_host, "probe", side_effect=["ok", "HTTP 404"]) as probe:
            checks = collect_host.service_probes(containers, [])
            self.assertEqual(checks[gateway], "ok")
            self.assertEqual(checks["knowledge-entry"], "HTTP 404")
            probe.assert_called_with(gateway, "192.0.2.1", "/knowledge")

    def test_mywiki_sync_reports_errors_but_allows_short_transfers(self):
        state = {}
        def sample(now, status):
            return reporter.service_alerts({"time": now, "mywiki_sync": {"Ideas": status}}, state)
        self.assertFalse(sample(10, "paused"))
        self.assertFalse(sample(20, "paused"))
        self.assertIn("已暫停", sample(30, "paused")[0])
        self.assertFalse(sample(40, "paused"))
        self.assertFalse(sample(50, "ok"))
        self.assertFalse(sample(60, "pending"))
        self.assertFalse(sample(959, "syncing"))
        self.assertIn("15 分鐘", sample(960, "syncing")[0])
        self.assertFalse(sample(970, "syncing"))
        self.assertFalse(sample(980, "ok"))
        self.assertFalse(sample(990, "unavailable"))
        self.assertFalse(sample(1000, "unavailable"))
        self.assertIn("無法連線", sample(1010, "unavailable")[0])

    def test_mega_socket_status_is_bounded_and_read_only(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(collect_host.Path, "home", return_value=Path(directory)), \
                patch.object(collect_host.socket, "socket") as socket:
            root = Path(directory) / "MEGA/MyWiki"
            for name in ("Ideas", "Works", ".trash", "Clippings", "raw", "wiki"):
                (root / name).mkdir(parents=True)
            client = socket.return_value.__enter__.return_value
            stream = client.makefile.return_value.__enter__.return_value
            stream.readline.side_effect = [b"0\n", b"1\n", b"2\n", b"3\n", b"4\n", b"9\n", b"10\n"]
            self.assertEqual(list(collect_host.mywiki_sync().values()),
                             ["ok", "pending", "syncing", "ignored", "paused", "untracked", "error"])
            client.sendall.assert_any_call(b"P:" + bytes(root) + b"\x1c1")
            client.connect.side_effect = ConnectionRefusedError()
            self.assertEqual(collect_host.mywiki_sync(), {"MyWiki": "unavailable"})

    def test_video_probes_check_active_services_and_detect_missing_media(self):
        baserow = "tzuchi-video-catalog-baserow-1"
        containers = {baserow: {"state": "running"}}
        with patch.object(collect_host, "video_endpoint", side_effect=["ok", "ok", "/episode.mp4 HTTP 404", "ok", "ok"]) as probe:
            checks = collect_host.video_probes(containers, ["user:tzuchi-preview.service", "user:video-mkdocs.service"])
            self.assertEqual(checks[baserow], "ok")
            self.assertEqual(checks["tzuchi-preview.service"], "/episode.mp4 HTTP 404")
            self.assertEqual(checks["video-mkdocs.service"], "ok")
            probe.assert_any_call(8092, "/search/search_index.json", "application/json")
        with patch.object(collect_host, "video_endpoint") as probe:
            self.assertEqual(collect_host.video_probes({}, []), {baserow: "未運行"})
            probe.assert_not_called()

    def test_video_manual_stop_clears_failures_but_systemd_failure_alerts(self):
        name = "video-mkdocs.service"
        base = {"ports": [], "services": ["user:" + name], "failed": [], "containers": {}, "hashes": {}}
        stopped = {**base, "services": []}
        self.assertEqual(reporter.check_inventory(stopped, base), [])
        self.assertTrue(reporter.check_inventory({**stopped, "failed": ["user:" + name]}, base))
        state = {}
        for now in (1, 2):
            self.assertFalse(reporter.service_alerts({"time": now, "probes": {name: "HTTP 404"}}, state))
        reporter.service_alerts({"time": 3, "probes": {}}, state)
        self.assertEqual(state["probe_failures"], {})
        for now in (4, 5, 6, 7):
            alerts = reporter.service_alerts({"time": now, "probes": {name: "HTTP 404"}}, state)
            self.assertEqual(len(alerts), int(now == 6))
            if alerts:
                self.assertIn("影片文件站", reporter.alert_brief(alerts, {"probes": {name: "HTTP 404"}}, reporter.dt.datetime.now()))

    def test_probe_deduplication_maintenance_and_backup_freshness(self):
        state = {}
        now = 2_000_000_000
        current = {"time": now, "probes": {"tutoring-proxy-1": "HTTP 503", "tutoring-fixed-tunnel": "HTTP 503"},
                   "backup_runs": [{"start": now, "status": "running"}],
                   "backup_successes": {"課輔": now - 27 * 3600, "evshary-services": now}}
        self.assertEqual([a.kind for a in reporter.service_alerts(current, state)], ["backup_freshness"])
        self.assertEqual(reporter.service_alerts(current, state), [])
        self.assertEqual(reporter.service_alerts({**current, "time": now + 60}, state), [])
        alerts = reporter.service_alerts({**current, "time": now + 120}, state)
        self.assertEqual([a.service for a in alerts], ["tutoring-fixed-tunnel"])
        self.assertEqual(reporter.service_alerts({**current, "time": now + 180}, state), [])
        reporter.service_alerts({**current, "time": now + 240, "probes": {"tutoring-fixed-tunnel": "ok"}}, state)
        self.assertEqual(state["probe_failures"], {})

    def test_log_checks_commit_independently(self):
        state, alerts = {}, []
        def events(working, name, *args):
            working[name] = 1
            return [(1, "Accepted publickey for test from 192.0.2.1 port 22 ssh2")] if name == "ssh_success" else []
        def count(selector, *args):
            if selector == reporter.DOCKER:
                raise TimeoutError()
            return 0
        with patch.object(reporter, "new_log_events", side_effect=events), \
                patch.object(reporter, "count", side_effect=count), patch.object(reporter, "trusted_ssh", return_value=False):
            for name, operation in reporter.log_checks():
                alerts.extend(reporter.run_check(state, alerts, name, operation) or [])
        self.assertTrue(any("SSH 登入成功" in alert for alert in alerts))
        self.assertEqual(state["ssh_success"], 1)
        self.assertEqual(len(state["health_errors"]), 2)

    def test_dictionary_queue_and_worker_failures_are_deduplicated(self):
        now = 2_000_000_000
        state = {}
        queue = {"queued": 4, "overdue": 2, "stalled": 1, "failed": 3}
        current = {"time": now, "dictionary_queue": queue}
        self.assertEqual(len(reporter.service_alerts(current, state)), 2)
        self.assertEqual(reporter.service_alerts({**current, "time": now + 60}, state), [])
        healthy = {key: 0 for key in queue}
        reporter.service_alerts({"time": now + 120, "dictionary_queue": healthy}, state)
        self.assertEqual(len(reporter.service_alerts({**current, "time": now + 180}, state)), 2)
        event = "evshary-study-dictionary.service: Failed with result 'exit-code'"
        with patch.object(reporter, "new_log_events", return_value=[(now * 10**9, event), ((now + 5) * 10**9, event)]):
            alerts = reporter.routine_failures(state)
            self.assertEqual(len(alerts), 1)
            self.assertFalse(reporter.incident_triggers(alerts))

    def test_test_activity_is_local_and_does_not_hide_security_or_oom(self):
        service = "evshary-services-e2e-123-study-1"
        test_event = reporter.Alert("測試容器移除", "removed", service)
        oom = reporter.Alert("記憶體不足", "container_oom", service, analyze=True)
        port = "新增 TCP 監聽：0.0.0.0:9000"
        immediate, routine = reporter.separate_test_events([test_event, oom, port])
        self.assertEqual(routine, [test_event])
        self.assertEqual(immediate, [oom, port])
        with tempfile.TemporaryDirectory() as directory, patch.object(reporter, "OUT", Path(directory)), \
                patch("builtins.print"):
            state = {}
            reporter.publish("activity", "測試", routine, state)
            self.assertFalse(state.get("pending"))
            self.assertEqual(reporter.test_activity(), 1)

    def test_telegram_brief_keeps_full_local_report_and_shows_latest_backup(self):
        now = reporter.dt.datetime.fromtimestamp(2_000_000_000, reporter.TZ)
        name = "tutoring-backup-1"
        restart = reporter.Alert(f"容器重新啟動 {name}", "restart", name)
        current = {"containers": {name: {"state": "running"}}, "probes": {"tutoring-proxy-1": "ok"},
                   "backup_successes": {"課輔": now.timestamp() - 3600}}
        brief = reporter.alert_brief([restart], current, now)
        self.assertIn("課輔備份排程", brief)
        self.assertIn("上次成功備份", brief)
        with tempfile.TemporaryDirectory() as directory, patch.object(reporter, "OUT", Path(directory)), \
                patch.dict("os.environ", {"TELEGRAM_ALERTS_ENABLED": "true"}), patch("builtins.print"):
            state = {}
            reporter.publish("alert", "伺服器異常", [restart], state, brief=brief)
            filename = state["pending"][0]
            self.assertIn(name, (Path(directory) / filename).read_text())
            self.assertEqual(state["telegram_delivery"][filename]["text"], brief)

    def test_telegram_retry_skips_sent_chunks_and_does_not_block_other_alerts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = {"pending": ["alert-first.txt", "alert-second.txt"]}
            (root / "alert-first.txt").write_text("📌" * 2000)
            (root / "alert-second.txt").write_text("next")
            with patch.object(reporter, "OUT", root), patch.object(reporter, "STATE", root / "state.json"), \
                    patch.dict("os.environ", {"TELEGRAM_BOT_TOKEN": "synthetic", "TELEGRAM_CHAT_ID": "1"}), \
                    patch.object(reporter.time, "time", return_value=1000) as now, \
                    patch.object(reporter, "request", side_effect=[{"ok": True}, TimeoutError(), {"ok": True}, {"ok": True}]) as send:
                reporter.flush(state)
                state = reporter.state_load()
                self.assertEqual(state["pending"], ["alert-first.txt"])
                self.assertEqual(state["telegram_delivery"]["alert-first.txt"]["sent"], 1)
                self.assertEqual(send.call_args.kwargs["payload"]["text"], "next")
                reporter.flush(state)
                self.assertEqual(send.call_count, 3)
                now.return_value += 60
                reporter.flush(state)
                self.assertEqual(send.call_args.kwargs["payload"]["text"], "📌" * 50)
                self.assertEqual(state["pending"], [])

    def test_telegram_rate_limit_defers_all_messages_until_retry_time(self):
        state = {"pending": ["alert-a.txt", "alert-b.txt"], "telegram_delivery": {
            "alert-a.txt": {"text": "a"}, "alert-b.txt": {"text": "b"}}}
        limit = {"ok": False, "error_code": 429, "parameters": {"retry_after": 80}}
        with patch.object(reporter, "state_save"), patch.object(reporter.time, "time", return_value=1000) as now, \
                patch.dict("os.environ", {"TELEGRAM_BOT_TOKEN": "synthetic", "TELEGRAM_CHAT_ID": "1"}), \
                patch.object(reporter, "request", side_effect=[limit, {"ok": True}, {"ok": True}]) as send:
            reporter.flush(state)
            now.return_value += 79
            reporter.flush(state)
            self.assertEqual(send.call_count, 1)
            now.return_value += 1
            reporter.flush(state)
            self.assertEqual(state["pending"], [])

    def test_metric_failure_preserves_only_its_previous_alert_and_other_checks_continue(self):
        cpu = "CPU 使用率持續偏高"
        ram = "RAM 使用率超過 90%"
        error = f"指標 {cpu}"
        state = {"metric_active": [cpu], "health_errors": {"數值指標": "TimeoutError"}}
        cpu_result = TimeoutError()

        def query(expression, timeout):
            if "node_cpu_seconds_total" in expression:
                if isinstance(cpu_result, Exception):
                    raise cpu_result
                return cpu_result
            return [{}] if "node_memory_MemAvailable_bytes" in expression else []

        with patch.object(reporter, "prom", side_effect=query):
            alerts = reporter.metric_alerts(state)
            self.assertIn(ram, alerts)
            self.assertIn(f"監控採集異常：{error} (TimeoutError)", alerts)
            self.assertEqual(state["metric_active"], [cpu, ram])
            self.assertEqual(state["health_errors"], {error: "TimeoutError"})
            self.assertEqual(reporter.metric_alerts(state), [])
            cpu_result = [{}]
            self.assertEqual(reporter.metric_alerts(state), [])
            self.assertEqual(state["health_errors"], {})
            cpu_result = []
            self.assertEqual(reporter.metric_alerts(state), [])
            self.assertEqual(state["metric_active"], [ram])
            cpu_result = [{}]
            self.assertEqual(reporter.metric_alerts(state), [cpu])

    def test_metric_service_alerts_are_independent_of_bad_settings_and_other_services(self):
        source = "AI 用量採集失敗：evshary-study"
        spike = "AI Token 用量突增：evshary-news"
        state = {"metric_active": [source, spike]}
        rows = [{"metric": {"service": "evshary-study"}}, {"metric": {"service": "evshary-monitor"}}]

        def query(expression, timeout):
            return rows if expression == "monitor_ai_usage_source_up == 0" else []

        with patch.object(reporter, "prom", side_effect=query), \
                patch.dict("os.environ", {"POWER_ALERT_WATTS": "invalid", "AI_TOKEN_SPIKE_RATIO": "invalid"}):
            alerts = reporter.metric_alerts(state)
            self.assertIn("AI 用量採集失敗：evshary-monitor", alerts)
            self.assertEqual(len(state["health_errors"]), 2)
            self.assertIn(spike, state["metric_active"])
            self.assertEqual(reporter.metric_alerts(state), [])
            rows.pop(0)
            with patch.dict("os.environ", {"POWER_ALERT_WATTS": "", "AI_TOKEN_SPIKE_RATIO": "0"}):
                self.assertEqual(reporter.metric_alerts(state), [])
                self.assertEqual(state["metric_active"], ["AI 用量採集失敗：evshary-monitor"])
                self.assertEqual(state["health_errors"], {})

    def test_bursts_are_per_service_and_independent_of_display_text(self):
        def row(service, count):
            return {"metric": {"service": service}, "value": [1, str(count)]}
        state = {}
        with patch.object(reporter, "count", return_value=[row("evshary-services-e2e-news-1", 100),
                                                           row("tutoring-proxy-1", 6), row("evshary-services-gateway-1", 21)]):
            alerts = [a for spec in reporter.DOCKER_CHECKS for a in reporter.docker_bursts(state, *spec)]
            self.assertEqual(len(alerts), 3)
            self.assertFalse(any("e2e" in a for a in alerts))
            self.assertFalse(any(reporter.docker_bursts(state, *spec) for spec in reporter.DOCKER_CHECKS))
        renamed = reporter.Alert("改寫通知", "http_5xx", "tutoring-proxy-1", analyze=True)
        self.assertIn("http_5xx:tutoring-proxy-1", reporter.incident_triggers([renamed]))

    def test_maintenance_only_excludes_503_within_backup_window(self):
        now = 2_000_000_000
        state = {"inventory": {"backup_runs": [{"start": now - 120, "end": now - 60, "status": "success"}]}}
        values = [[str((now - age) * 10**9), ""] for age in (150, 110, 80, 30)]
        response = {"data": {"result": [{"values": values}]}}
        counts = [{"metric": {"service": "tutoring-proxy-1"}, "value": [now, "6"]}]
        with patch.object(reporter.time, "time", return_value=now), \
                patch.object(reporter, "request", return_value=response), \
                patch.object(reporter, "count", return_value=counts):
            self.assertEqual(reporter.docker_bursts(state, *reporter.DOCKER_CHECKS[1]), [])
            counts[0]["value"][1] = "7"
            self.assertEqual(len(reporter.docker_bursts(state, *reporter.DOCKER_CHECKS[1])), 1)

    def test_boot_grace_groups_expected_startup_but_preserves_security(self):
        state = {"boot_id": "previous", "inventory": {"containers": {
            "tutoring-web-1": {"state": "running", "restart_policy": "unless-stopped"},
            "baserow-1": {"state": "running", "restart_policy": "unless-stopped"},
            "evshary-services-e2e-study-1": {"state": "running", "restart_policy": "no"}},
            "ports": ["[fe80::1]%vethabcd:6444"], "monitor_containers": {}}}
        boot = {"id": "current", "started": 1000, "uptime": 60}
        session = reporter.begin_boot(state, boot)
        self.assertEqual(set(session["expected"]), {"tutoring-web-1", "baserow-1"})
        alerts = ["容器重新啟動 tutoring-web-1", "容器狀態或 Port 異動 baserow-1 (exited)",
                  "容器異常退出 evshary-services-e2e-study-1 (exit=137)", "監控採集異常：日誌 (URLError)",
                  "SSH 登入成功，來源未知", "重要設定異動 /etc/passwd", "新增 TCP 監聽：[fe80::2]%veth1234:6444, 0.0.0.0:9999"]
        self.assertEqual(reporter.defer_boot_alerts(session, alerts), ["SSH 登入成功，來源未知", "重要設定異動 /etc/passwd", "新增 TCP 監聽：0.0.0.0:9999"])
        current = {"containers": {"tutoring-web-1": {"state": "running", "health": "healthy"},
                                 "baserow-1": {"state": "exited"}}, "monitor_containers": {name: "running" for name in session["expected_monitor"]},
                   "auditd": True, "crowdsec": [], "failed": []}
        lines, faults = reporter.boot_health_report(session, state, current)
        self.assertTrue(any("1/2" in line for line in lines)); self.assertEqual(faults, ["開機後容器未恢復 baserow-1 (exited)"])
        self.assertTrue(reporter.incident_triggers(faults))
        self.assertIs(reporter.begin_boot(state, {**boot, "uptime": 200}), session)
        state.pop("boot_session")
        self.assertIsNone(reporter.begin_boot(state, {**boot, "uptime": 400}))
        self.assertIsNone(reporter.begin_boot({}, {**boot, "uptime": 600}))

    def test_boot_audit_rules_only_approved_startup_config_events(self):
        state = {"boot_started": 1000}
        msg = 'type=CONFIG_CHANGE msg=audit(1004.000:42): auid=4294967295 ses=4294967295 op=add_rule key="evshary_identity" res=1'
        as_log = lambda value: json.dumps({"message": value})
        self.assertTrue(reporter.boot_rule_reload(1004*10**9, as_log(msg), state))
        self.assertFalse(reporter.boot_rule_reload(1200*10**9, as_log(msg), state))
        self.assertFalse(reporter.boot_rule_reload(1004*10**9, as_log(msg.replace("add_rule", "remove_rule")), state))
        self.assertFalse(reporter.boot_rule_reload(1004*10**9, as_log(msg.replace("4294967295", "1000")), state))

    def test_baserow_boot_retry_only_exact_bind_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); monitor_root = root / 'monitor'; monitor_root.mkdir()
            compose = root / 'evshary-video/catalog/compose.yml'; compose.parent.mkdir(parents=True); compose.write_text('synthetic')
            legacy = root / 'video/catalog/compose.yml'; legacy.parent.mkdir(parents=True); legacy.write_text('synthetic')
            failed = subprocess.CompletedProcess([], 0, stdout='exited|unless-stopped|failed to bind host port 100.101.102.2:8090/tcp: cannot assign requested address')
            success = subprocess.CompletedProcess([], 0)
            with patch.object(watchdog, 'ROOT', monitor_root), patch.object(watchdog.subprocess, 'run', side_effect=[failed, success]) as run, patch.object(watchdog.subprocess, 'check_output', return_value='[{"addr_info":[{"local":"100.101.102.2"}]}]'), patch('builtins.print'):
                watchdog.recover_boot_baserow()
                cmd = run.call_args_list[1].args[0]
                self.assertEqual(cmd[cmd.index('-f') + 1], str(compose))
                self.assertEqual(run.call_args_list[1].kwargs['cwd'], compose.parent)
                self.assertIn('--force-recreate', cmd); self.assertIn('--no-deps', cmd); self.assertEqual(cmd[-1], 'baserow')
            with patch.object(watchdog, 'ROOT', monitor_root), patch.object(watchdog.subprocess, 'run', return_value=subprocess.CompletedProcess([],0,stdout='exited|unless-stopped|')) as run:
                watchdog.recover_boot_baserow(); self.assertEqual(run.call_count,1)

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
