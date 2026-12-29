"""Daily reports and actionable alerts from Loki, Prometheus and host inventory."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import hashlib
import datetime as dt
import json
import ipaddress
import math
import os
from pathlib import Path
import re
import sys
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from boot_state import GRACE_SECONDS, read_boot

OUT = Path("/reports")
STATE = OUT / "state.json"
AI_REQUESTS = Path("/ai/requests")
AI_RESULTS = Path("/ai/results")
try:
    TZ = ZoneInfo(os.getenv("TZ", "Asia/Taipei"))
except ZoneInfoNotFoundError:
    TZ = dt.timezone(dt.timedelta(hours=8))


def request(url, params=None, payload=None, timeout=30):
    if params:
        url += "?" + urlencode(params)
    data = json.dumps(payload).encode() if payload is not None else None
    req = Request(url, data=data, headers={"Content-Type": "application/json"})
    with urlopen(req, timeout=timeout) as response:
        return json.load(response)


def query(base, path, expression, timeout=30):
    result = request(base + path, {"query": expression}, timeout=timeout)
    if result.get("status") != "success":
        raise RuntimeError("query failed")
    return result["data"]["result"]


def prom(expression, timeout=30):
    return query("http://prometheus:9090", "/api/v1/query", expression, timeout=timeout)


def loki(expression):
    return query("http://loki:3100", "/loki/api/v1/query", expression)


def number(result):
    values = [float(item["value"][1]) for item in result]
    return sum(values) if values and all(math.isfinite(v) for v in values) else None


def fmt(result, suffix="", precision=1):
    value = number(result)
    return f"{value:.{precision}f}{suffix}" if value is not None else "無資料"


def count(selector, pattern, interval, group=None):
    expression = f'count_over_time({selector} |~ {json.dumps(pattern)} [{interval}])'
    expression = f"sum by ({group}) ({expression})" if group else f"sum({expression})"
    result = loki(expression)
    return result if group else int(number(result) or 0)


def state_load():
    if STATE.exists():
        return json.loads(STATE.read_text())
    return {}


def state_save(state):
    temp = STATE.with_suffix(".tmp")
    temp.write_text(json.dumps(state, ensure_ascii=False))
    temp.replace(STATE)


def telegram_chunks(message):
    # Limit by UTF-16 units, including emoji and single lines longer than the limit.
    chunk = ""
    size = 0
    for line in message.splitlines(keepends=True):
        length = len(line.encode("utf-16-le")) // 2
        if chunk and size + length > 3900:
            if chunk.strip():
                yield chunk.rstrip()
            chunk, size = "", 0
        if length > 3900:
            for char in line:
                units = 2 if ord(char) > 65535 else 1
                if size + units > 3900:
                    if chunk.strip():
                        yield chunk.rstrip()
                    chunk, size = "", 0
                chunk += char
                size += units
        else:
            chunk += line
            size += length
    if chunk.strip():
        yield chunk.rstrip()


class TelegramRateLimit(Exception):
    def __init__(self, response):
        try:
            self.delay = max(1, int(response["parameters"]["retry_after"]))
        except (KeyError, ValueError, TypeError):
            self.delay = 60


def telegram(message, start=0, on_sent=None):
    token = os.getenv("TELEGRAM_BOT_TOKEN", "")
    chat = os.getenv("TELEGRAM_CHAT_ID", "")
    if not token or not chat:
        return False
    for index, chunk in enumerate(telegram_chunks(message)):
        if index < start:
            continue
        try:
            response = request(f"https://api.telegram.org/bot{token}/sendMessage",
                               payload={"chat_id": chat, "text": chunk}, timeout=10)
        except HTTPError as exc:
            if exc.code != 429:
                raise
            try:
                response = json.load(exc)
            except (ValueError, OSError):
                response = {}
            raise TelegramRateLimit(response) from None
        if response.get("error_code") == 429:
            raise TelegramRateLimit(response)
        if not response.get("ok"):
            raise RuntimeError("Telegram rejected the notification")
        if on_sent:
            on_sent(index + 1)
    return True


def telegram_alerts_enabled():
    return os.getenv("TELEGRAM_ALERTS_ENABLED", "true").strip().lower() in {"1", "true", "yes"}


def publish(kind, title, lines, state, brief=None):
    now = dt.datetime.now(TZ)
    body = title + "\n" + "\n".join(lines)
    stamp = now.strftime("%Y-%m-%d_%H%M%S_%f")
    path = OUT / f"{kind}-{stamp}.txt"
    path.write_text(body + "\n")
    print(json.dumps({"kind": kind, "text": body}, ensure_ascii=False), flush=True)
    if kind != "activity" and (kind not in {"alert", "analysis", "boot"} or telegram_alerts_enabled()):
        state.setdefault("pending", []).append(path.name)
        if brief is not None:
            state.setdefault("telegram_delivery", {})[path.name] = {"text": brief}


def flush(state):
    if not os.getenv("TELEGRAM_BOT_TOKEN") or not os.getenv("TELEGRAM_CHAT_ID"):
        state["pending"] = []
        state.pop("telegram_delivery", None)
        return
    now = time.time()
    if state.get("telegram_retry_at", 0) > now:
        return
    state.pop("telegram_retry_at", None)
    delivery = state.setdefault("telegram_delivery", {})
    pending = sorted(state.get("pending", []), key=lambda item: not item.startswith(("alert-", "analysis-", "boot-")))
    attempted = 0
    for filename in pending:
        item = delivery.setdefault(filename, {})
        if item.get("retry_at", 0) > now:
            continue
        if attempted >= 10:
            break
        attempted += 1
        if not filename.startswith(("alert-", "analysis-", "boot-")) or telegram_alerts_enabled():
            def sent(index):
                item["sent"] = index
                state_save(state)

            try:
                message = item["text"] if "text" in item else (OUT / filename).read_text()
                telegram(message, item.get("sent", 0), sent)
            except TelegramRateLimit as exc:
                state["telegram_retry_at"] = time.time() + exc.delay
                state_save(state)
                break
            except Exception as exc:
                item["attempts"] = item.get("attempts", 0) + 1
                item["retry_at"] = time.time() + min(3600, 60 * 2 ** min(6, item["attempts"] - 1))
                print(f"Telegram delivery failed ({type(exc).__name__}); will retry", flush=True)
                state_save(state)
                continue
        state["pending"].remove(filename)
        delivery.pop(filename, None)
        state_save(state)


def inventory():
    result = json.loads(Path("/inventory/host.json").read_text())
    if time.time() - result["time"] > 180:
        raise RuntimeError("host inventory stale")
    return result


VIDEO_SERVICES = {
    "tzuchi-video-catalog-baserow-1": "影片素材庫 Baserow",
    "tzuchi-preview.service": "影片預覽",
    "video-mkdocs.service": "影片文件站",
}


def routine_services():
    configured = {name.strip() for name in os.getenv(
        "ROUTINE_SYSTEMD_SERVICES",
        "user:snap.firmware-updater.firmware-notifier.service,anacron.service,systemd-hostnamed.service,packagekit.service,NetworkManager-dispatcher.service,user:evshary-services-backup.service",
    ).split(",") if name.strip()}
    return configured | {"user:" + name for name in VIDEO_SERVICES if name.endswith(".service")}


class Alert(str):
    """Keep notification text compatible with reports while routing by event identity."""

    def __new__(cls, text, kind, service="", *, analyze=False, boot_group=None):
        alert = super().__new__(cls, text)
        alert.kind = kind
        alert.service = service
        alert.analyze = analyze
        alert.boot_group = boot_group
        return alert

    def __getnewargs_ex__(self):
        return (str(self), self.kind, self.service), {"analyze": self.analyze, "boot_group": self.boot_group}


def routine_summary(current):
    lines = []
    for service in sorted(routine_services()):
        unit = re.escape(service.removeprefix("user:"))
        failures = count(JOURNAL, r"(Failed to start " + unit + "|" + unit + r": Failed with result)", "24h")
        state = "失敗" if service in current["failed"] else "正常"
        if service == "user:evshary-services-backup.service":
            completed = count(JOURNAL, r"Finished " + unit, "24h")
            lines.append(f"  evshary-services 備份：完成 {completed} 次，失敗紀錄 {failures} 筆，目前 {state}")
        else:
            starts = count(JOURNAL, r"Started " + unit, "24h")
            stops = count(JOURNAL, unit + r": Deactivated successfully", "24h")
            lines.append(f"  {service.removeprefix('user:')}：啟動 {starts} 次，正常停止 {stops} 次，失敗紀錄 {failures} 筆，目前 {state}")
    events = Counter(event["action"] for event in current.get("news_events", []))
    lines.append(f"  新聞下載容器：建立 {events['create']} 次，移除 {events['destroy']} 次")
    backup = Counter(run["status"] for run in current.get("backup_runs", [])
                     if run["start"] >= current.get("time", time.time()) - 86400)
    lines.append(f"  課輔備份：完成 {backup['success']} 次，失敗 {backup['failed']} 次，進行中 {backup['running']} 次")
    deployments = Counter((run["project"], run["status"]) for run in current.get("deployment_runs", []))
    for project in sorted({project for project, _ in deployments}):
        label = "測試部署" if is_test_service(project) else "部署"
        lines.append(f"  {label} {project}：完成 {deployments[project, 'success']} 次，失敗 {deployments[project, 'failed']} 次，進行中 {deployments[project, 'running']} 次")
    return lines


BACKUP_MAX_SECONDS = 900
BACKUP_SERVICES = {"tutoring-web-1": "web", "tutoring-worker-1": "worker", "tutoring-storage-1": "storage"}


def routine_transient_container(container):
    return ((container.get("news_worker") or container.get("backup_stream")) and not container["ports"]
            and container["state"] in {"created", "running", "exited"}
            and container.get("exit_code", 0) == 0 and container.get("restarts", 0) == 0
            and container.get("health") != "unhealthy" and not container.get("oom"))


def docker_time(value):
    try:
        return dt.datetime.fromisoformat(value).timestamp()
    except (TypeError, ValueError, OverflowError, OSError):
        return 0


def backup_stop(name, container, current):
    """A clean stop during an active backup can retain Docker's last health result."""
    service = BACKUP_SERVICES.get(name)
    if (not service or container["state"] != "exited" or not container.get("id")
            or container.get("oom") or container.get("exit_code") != 0):
        return False
    sampled = current.get("container_sampled_at", current.get("time", time.time()))
    finished = docker_time(container.get("finished"))
    return any(run.get("containers", {}).get(service) == container["id"]
               and run["status"] in {"running", "success"}
               and run["start"] <= finished <= sampled <= run["start"] + BACKUP_MAX_SECONDS
               and (run["status"] == "running" or sampled < run.get("end", 0))
               for run in current.get("backup_runs", []))


def backup_transition(name, old, container, current):
    service = BACKUP_SERVICES.get(name)
    if (not service or old is None or not old.get("id") or old["id"] != container.get("id")
            or container.get("oom") or container.get("exit_code") != 0
            or old.get("restarts") != container.get("restarts")):
        return False
    if container["state"] == "exited":
        return old["state"] == "running" and backup_stop(name, container, current)
    now = current.get("time", time.time())
    finished = docker_time(container.get("finished"))
    started = docker_time(container.get("started"))
    for run in current.get("backup_runs", []):
        if run.get("containers", {}).get(service) != container["id"] or run.get("status") not in {"running", "success"}:
            continue
        begin = run["start"]
        end = run.get("end", now)
        if not begin <= finished <= end <= begin + BACKUP_MAX_SECONDS:
            continue
        if (container["state"] == "running" and old["state"] in {"running", "exited"}
                and old.get("started") != container.get("started") and finished <= started <= end
                and (old["state"] != "running" or old["ports"] == container["ports"])):
            return True
    return False


def backup_alerts(current, previous):
    alerts = []
    old_runs = {run["id"]: run for run in previous.get("backup_runs", [])}
    now = current.get("time", time.time())
    old_time = previous.get("time", 0)
    for run in current.get("backup_runs", []):
        if run["start"] < now - 86400:
            continue
        old = old_runs.get(run["id"], {})
        if run["status"] == "failed" and old.get("status") != "failed":
            alerts.append("課輔備份或服務恢復失敗")
        if run["status"] == "running" and now - run["start"] > BACKUP_MAX_SECONDS:
            if old.get("status") != "running" or old_time - run["start"] <= BACKUP_MAX_SECONDS:
                alerts.append("課輔備份超過 15 分鐘尚未完成")
    return alerts


DEPLOYMENT_MAX_SECONDS = 1800


SYNC_STATUS = {
    "pending": "等待中", "syncing": "同步中", "paused": "已暫停", "error": "同步錯誤",
    "ignored": "已排除", "untracked": "未納入同步", "missing": "目錄不存在",
    "unavailable": "無法連線至 MEGA", "unknown": "狀態未知",
}


def mywiki_alerts(folders, state, now):
    sync = state.setdefault("mywiki_monitor", {})
    problems = [f"{name} {SYNC_STATUS.get(status, '狀態未知')}" for name, status in folders.items()
                if status not in {"ok", "pending", "syncing"}]
    if problems:
        sync["failures"] = sync.get("failures", 0) + 1
    else:
        sync.pop("failures", None)
    if any(status in {"pending", "syncing"} for status in folders.values()):
        sync.setdefault("busy_since", now)
    else:
        sync.pop("busy_since", None)
    alerts = []
    if sync.get("failures") == 3:
        alerts.append(Alert("MyWiki 同步異常｜" + " · ".join(problems), "mywiki_sync"))
    if now - sync.get("busy_since", now) >= 900 and not sync.get("busy_notified"):
        alerts.append(Alert("MyWiki 已連續 15 分鐘等待或進行同步，請確認 MEGA 狀態", "mywiki_sync"))
        sync["busy_notified"] = True
    if "busy_since" not in sync:
        sync.pop("busy_notified", None)
    return alerts


def service_alerts(current, state):
    now = current["time"]
    if state.get("probe_sample") == now:
        return []
    state["probe_sample"] = now
    alerts = []
    failures = state.setdefault("probe_failures", {})
    probes = current.get("probes", {})
    for name in failures.keys() - probes.keys():
        del failures[name]
    maintenance = any(run["status"] == "running" and run["start"] <= now <= run["start"] + BACKUP_MAX_SECONDS
                      for run in current.get("backup_runs", []))
    for name, result in probes.items():
        if result == "ok" or (maintenance and name == "tutoring-proxy-1" and result == "HTTP 503"):
            failures.pop(name, None)
            continue
        failures[name] = failures.get(name, 0) + 1
        if failures[name] == 3:
            alerts.append(Alert(f"服務探測連續 3 次失敗 {name}（{result}）", "probe", name, analyze=not name.endswith(".service"),
                                boot_group="監控與服務初始化"))
    if "mywiki_sync" in current:
        alerts.extend(mywiki_alerts(current["mywiki_sync"], state, now))
    overdue = {}
    for service, last in current.get("backup_successes", {}).items():
        if last is None:
            overdue[service] = "無法讀取上次成功備份時間"
        elif not last or now - last > 26 * 3600 or last > now:
            overdue[service] = "超過 26 小時未確認成功備份"
    for service, reason in overdue.items():
        if state.get("overdue_backups", {}).get(service) != reason:
            alerts.append(Alert(f"{service} {reason}", "backup_freshness", service))
    state["overdue_backups"] = overdue
    if "dictionary_queue" in current:
        queue = current["dictionary_queue"]
        issues = {}
        if queue is None:
            issues["unavailable"] = "無法讀取字典工作狀態"
        else:
            if queue["overdue"] or queue["stalled"]:
                issues["backlog"] = f"排隊超過 15 分鐘 {queue['overdue']} 筆，執行超過 6 分鐘 {queue['stalled']} 筆"
            if queue["failed"] >= 2:
                issues["failed"] = f"最近 15 分鐘有 {queue['failed']} 筆工作失敗"
        for kind, message in issues.items():
            if kind not in state.get("dictionary_issues", []):
                alerts.append(Alert(f"學習字典｜{message}", "dictionary_" + kind, "evshary-study"))
        state["dictionary_issues"] = list(issues)
    return alerts


def deployment_transition(old, container, current, previous):
    row = container or old
    if not row or not row.get("project") or row.get("oneoff"):
        return False
    if container and (container.get("oom") or container.get("exit_code", 0) not in {0, 130, 143}
                      or container.get("health") == "unhealthy"
                      or container.get("state") not in {"created", "running", "exited"}):
        return False
    for run in current.get("deployment_runs", []):
        begin = run["start"]
        end = run.get("end", current.get("time", time.time()))
        if (run["project"] != row["project"] or run["status"] not in {"running", "success"}
                or not begin <= end <= begin + DEPLOYMENT_MAX_SECONDS
                or end < (previous or {}).get("time", 0) or begin > current.get("time", time.time())
                or run.get("services") and row.get("service") not in run["services"]):
            continue
        before, after = run.get("before", {}), run.get("after", {})
        old_id = old.get("id") if old else None
        new_id = container.get("id") if container else None
        if not container:
            if old_id not in before or old_id in after:
                continue
            if run["status"] == "running":
                return True
            replaced = any(target["service"] == row["service"] and target["state"] == "running"
                           for target in after.values())
            orphan = run.get("remove_orphans") and row["service"] not in run.get("expected", [])
            if replaced or orphan:
                return True
            continue
        if old and old.get("id") == new_id and old.get("restarts", 0) != container.get("restarts", 0):
            continue
        if not old and new_id in before and run["status"] == "running":
            # Compose can temporarily rename an existing container during recreation.
            return True
        if run["status"] == "success":
            target = after.get(new_id)
            prior = before.get(new_id, {})
            changed = target is not None and (not prior or prior.get("started") != target.get("started") or prior.get("state") != target.get("state"))
            expected_state = "exited" if row["service"] in run.get("one_shots", []) else "running"
            if (changed and target["state"] == expected_state and target.get("started") == container.get("started")
                    and container.get("state") == expected_state):
                if old_id is None or old_id in before or old_id in after:
                    return True
            continue
        if (new_id in before and begin <= docker_time(container.get("finished")) <= end
                or begin <= docker_time(container.get("created")) <= end
                or begin <= docker_time(container.get("started")) <= end):
            if not old or old_id in before or begin <= docker_time(old.get("created")) <= end:
                return True
    return False


def deployment_alerts(current, previous):
    alerts = []
    old_runs = {run["id"]: run for run in (previous or {}).get("deployment_runs", [])}
    now = current.get("time", time.time())
    for run in current.get("deployment_runs", []):
        old = old_runs.get(run["id"], {})
        if run["status"] == "failed" and old.get("status") != "failed":
            services = ", ".join(run.get("failures", []))
            alerts.append(Alert(f"部署失敗 {run['project']}" + (f"（未就緒：{services}）" if services else ""),
                                "deployment_failed", run["project"], analyze=True))
        if run["status"] == "running" and now - run["start"] > DEPLOYMENT_MAX_SECONDS:
            if old.get("status") != "running" or (previous or {}).get("time", 0) - run["start"] <= DEPLOYMENT_MAX_SECONDS:
                alerts.append(f"部署超過 30 分鐘尚未完成 {run['project']}")
    return alerts


def deployment_exit(event, inventory):
    """A forced stop is expected only for an old container replaced by a healthy one."""
    if event["action"] != "die" or str(event.get("exit_code")) != "137" or not event.get("id"):
        return False
    if any(row["action"] == "oom" and row.get("id") == event["id"]
           for row in inventory.get("container_fault_events", [])):
        return False
    timestamp = event["time"] / 1e9
    for run in inventory.get("deployment_runs", []):
        start = run["start"]
        end = run.get("end", inventory.get("time", time.time()))
        if not start <= timestamp <= end <= start + DEPLOYMENT_MAX_SECONDS:
            continue
        old = run["before"].get(event["id"])
        if not old or old["name"] != event["name"] or old["state"] != "running":
            continue
        if run.get("services") and old["service"] not in run["services"]:
            continue
        if run["status"] == "running":
            return True
        if run["status"] != "success" or event["id"] in run["after"]:
            continue
        if any(row["name"] == old["name"] and row["service"] == old["service"]
               and row["state"] == "running" and row["health"] in {"healthy", "none"}
               and not row.get("oom") and row.get("exit_code", 0) == 0
               for row in run["after"].values()):
            return True
    return False


def repeated_restart_alerts(state, alerts, now):
    history = {name: [stamp for stamp in stamps if now - stamp < 600]
               for name, stamps in state.get("restart_history", {}).items()}
    history = {name: stamps for name, stamps in history.items() if stamps}
    repeated = []
    for alert in alerts:
        if isinstance(alert, Alert) and alert.kind == "restart":
            name = alert.service
        elif not isinstance(alert, Alert) and alert.startswith("容器重新啟動 "):
            name = alert.removeprefix("容器重新啟動 ")
        else:
            continue
        stamps = history.setdefault(name, [])
        stamps.append(now)
        if len(stamps) == 2:
            repeated.append(Alert(f"容器反覆重啟 {name}", "repeated_restart", name, analyze=True))
    state["restart_history"] = history
    return repeated


def check_inventory(current, previous):
    alerts = []
    if previous:
        # Exclude loopback-only temporary ports, while keeping changes to all non-loopback listeners.
        def exposed(data):
            return {p for p in data["ports"] if not p.startswith(("127.", "[::1]:"))}
        if added := exposed(current) - exposed(previous):
            alerts.append("新增 TCP 監聽：" + ", ".join(sorted(added)))
        if added := set(current["services"]) - set(previous["services"]) - routine_services():
            alerts.append("啟動 systemd 服務：" + ", ".join(sorted(added)))
        if removed := set(previous["services"]) - set(current["services"]) - routine_services():
            alerts.append("停止 systemd 服務：" + ", ".join(sorted(removed)))
        planned_exits = {event["key"]: event["id"] for event in current.get("container_fault_events", [])
                         if deployment_exit(event, current)}
        for name, container in current["containers"].items():
            old = previous["containers"].get(name)
            routine = routine_transient_container(container)
            routine_transition = old is not None and routine_transient_container(old) and routine
            backup = backup_transition(name, old, container, current)
            deployment = deployment_transition(old, container, current, previous)
            if (container.get("id") in planned_exits.values() and container["state"] == "exited"
                    and container.get("exit_code") == 137 and not container.get("oom")):
                continue
            if old is None and not routine and not deployment:
                alerts.append(Alert(f"新增容器 {name} ({container['state']})", "created", name))
            elif old and not routine_transition and not backup and not deployment and (old["state"] != container["state"] or old["ports"] != container["ports"]):
                alerts.append(Alert(f"容器狀態或 Port 異動 {name} ({container['state']})", "state", name, analyze=False))
            if old and old.get("started") and container.get("started") != old["started"] and container["state"] == "running":
                if not backup and not deployment and not (routine_transition and old["state"] == "created"):
                    alerts.append(Alert(f"容器重新啟動 {name}", "restart", name, analyze=False))
            if old and container.get("id") == old.get("id") and container.get("restarts", 0) - old.get("restarts", 0) >= 2:
                alerts.append(Alert(f"容器反覆重啟 {name}", "repeated_restart", name, analyze=True))
            if container.get("oom") and (not old or not old.get("oom")):
                alerts.append(Alert(f"容器 OOM {name}", "container_oom", name, analyze=True))
            if (container.get("state") == "exited" and container.get("exit_code", 0) not in {0, 130, 143}
                    and (not old or old.get("state") != "exited" or old.get("exit_code") != container.get("exit_code"))):
                alerts.append(Alert(f"容器異常退出 {name} (exit={container['exit_code']})", "exit", name, analyze=True))
            # Recheck across snapshots even if the health value did not change.
            deferred = old and backup_stop(name, old, previous)
            still_stopped = (deferred and old["id"] == container.get("id")
                             and old.get("restarts") == container.get("restarts")
                             and backup_stop(name, container, current))
            if deferred and container["state"] == "exited" and not still_stopped:
                alerts.append(Alert(f"課輔備份後容器未恢復 {name}", "backup_restore", name, analyze=True))
            planned_stop = container["state"] == "exited" and (backup or still_stopped)
            if (container.get("health") == "unhealthy" and not planned_stop
                    and (not old or old.get("health") != "unhealthy" or deferred)):
                alerts.append(Alert(f"容器健康檢查失敗 {name}", "health", name, analyze=True))
        for name in previous["containers"].keys() - current["containers"].keys():
            if not routine_transient_container(previous["containers"][name]) and not deployment_transition(previous["containers"][name], None, current, previous) and not re.match(r"^[a-f0-9]+_evshary-monitor-", name):
                alerts.append(Alert(f"容器移除 {name}", "removed", name))
        seen = {event["key"] for event in previous.get("news_events", [])}
        for event in current.get("news_events", []):
            if event["key"] not in seen and (event["action"] in {"oom", "restart"}
                    or event["action"] == "die" and event["exit_code"] != "0"):
                alerts.append(f"新聞下載容器異常 {event['name']} ({event['action']}, exit={event['exit_code']})")
        # Re-evaluate deferred exits when the deployment finishes or times out.
        seen_faults = {event["key"] for event in previous.get("container_fault_events", [])
                       if not deployment_exit(event, previous)}
        for event in current.get("container_fault_events", []):
            if event["key"] not in seen_faults and event["key"] not in planned_exits:
                if event["action"] == "oom":
                    alerts.append(Alert(f"容器 OOM {event['name']}", "container_oom", event['name'], analyze=True))
                elif event["action"] == "die":
                    alerts.append(Alert(f"容器異常退出 {event['name']} (exit={event['exit_code']})", "exit", event['name'], analyze=True))
        for name in current["hashes"].keys() | previous["hashes"].keys():
            if current.get("inventory_schema", 1) != previous.get("inventory_schema", 1) and name not in previous["hashes"]:
                continue
            if current["hashes"].get(name) != previous["hashes"].get(name):
                alerts.append(f"重要設定異動 {name}")
        for name in set(current["failed"]) - set(previous["failed"]):
            alerts.append(f"systemd 服務失敗 {name}")
    alerts.extend(backup_alerts(current, previous or {}))
    alerts.extend(deployment_alerts(current, previous or {}))
    return list(dict.fromkeys(alerts))


SSH = '{source="journal",service=~"ssh.service|sshd.service|sshd"}'
JOURNAL = '{source="journal"}'
DOCKER = '{source="docker",service!~"evshary-monitor-.*"}'
FAILED = r"Failed password|Invalid user|authentication failure"
ACCEPTED = r"Accepted (publickey|password|keyboard-interactive)"
ERROR = r"(?i)\b(error|fatal|panic|exception)\b"
SSH_SUCCESS = r"Accepted (?P<ssh_method>publickey|password|keyboard-interactive[^ ]*) for (?P<ssh_user>[^ ]+) from (?P<ssh_ip>[^ ]+)"


def trusted_ssh(method, user, address):
    if method != "publickey":
        return False
    trusted_users = {part.strip() for part in os.getenv("TRUSTED_SSH_USERS", "").split(",") if part.strip()}
    if trusted_users and user not in trusted_users:
        return False
    try:
        ip = ipaddress.ip_address(address)
        return any(ip == ipaddress.ip_address(part.strip())
                   for part in os.getenv("TRUSTED_SSH_IPS", "").split(",") if part.strip())
    except ValueError:
        return False


def ssh_summary():
    expression = f'sum by (ssh_method, ssh_user, ssh_ip) (count_over_time({SSH} | regexp {json.dumps(SSH_SUCCESS)} | ssh_ip != "" [24h]))'
    trusted_count, other_count = 0, 0
    details = []
    for item in loki(expression):
        labels = item["metric"]
        count = int(float(item["value"][1]))
        trusted = trusted_ssh(labels["ssh_method"], labels["ssh_user"], labels["ssh_ip"])
        if trusted:
            trusted_count += count
        else:
            other_count += count
        details.append(f"  {labels['ssh_user']}@{labels['ssh_ip']} ({labels['ssh_method']}) {count} 次")
    return [f"SSH 成功登入 {trusted_count + other_count} 次（可信裝置 {trusted_count} 次，其他 {other_count} 次）", *sorted(details)]


def new_log_events(state, name, selector, pattern):
    end = time.time_ns()
    cursor = int(state.get(name + "_cursor", end - 180 * 10**9))
    cursor = min(cursor, end)
    # A short overlap catches delayed ingestion; stable event IDs avoid repeats.
    start = min(end, max(0, int(state.get(name + "_next_start", cursor - 120 * 10**9))))
    seen = {key: timestamp for key, timestamp in state.get(name + "_seen", {}).items()
            if timestamp >= min(start, end - 120 * 10**9)}
    data = request("http://loki:3100/loki/api/v1/query_range", {
        "query": selector + " |~ " + json.dumps(pattern),
        "start": start, "end": end, "limit": 5000, "direction": "forward",
    })
    events = sorted((int(timestamp), line) for stream in data["data"]["result"]
                    for timestamp, line in stream["values"])
    fresh = []
    for timestamp, line in events:
        key = f"{timestamp}:{hashlib.sha256(line.encode()).hexdigest()[:20]}"
        if key not in seen:
            seen[key] = timestamp
            fresh.append((timestamp, line))
    if len(events) >= 5000:
        # Continue on the next pass without consuming the same overlap page.
        state[name + "_next_start"] = events[-1][0] + 1
    else:
        state[name + "_cursor"] = end
        state.pop(name + "_next_start", None)
    state[name + "_seen"] = dict(sorted(seen.items(), key=lambda item: item[1])[-20000:])
    return fresh


BOOT_MONITOR_SERVICES = {"grafana", "prometheus", "node-exporter", "loki", "vector", "crowdsec", "reporter"}


def begin_boot(state, boot):
    if state.get("boot_id") == boot["id"]:
        state["boot_started"] = boot["started"]
        session = state.get("boot_session")
        if session:
            session["started"] = boot["started"]
        return session
    previous_id = state.get("boot_id") or state.get("inventory", {}).get("boot", {}).get("id")
    state["boot_id"] = boot["id"]
    state["boot_started"] = boot["started"]
    state["boot_audit_rules"] = 0
    if previous_id == boot["id"] or (not previous_id and boot["uptime"] >= GRACE_SECONDS):
        return None
    previous = state.get("inventory", {})
    old_session = state.get("boot_session") or {}
    expected = set(old_session.get("expected", []))
    known = set(previous.get("containers", {})) | set(old_session.get("known", []))
    for name, row in previous.get("containers", {}).items():
        if (row.get("state") == "running" and not is_test_service(name) and not row.get("oneoff")
                and not row.get("news_worker") and not row.get("backup_stream")
                and row.get("restart_policy", "unless-stopped") in {"always", "unless-stopped"}):
            expected.add(name)
    monitor = {"evshary-monitor-" + name + "-1" for name in BOOT_MONITOR_SERVICES}
    monitor.update(name for name, status in previous.get("monitor_containers", {}).items() if status == "running")
    session = {"id": boot["id"], "started": boot["started"], "expected": sorted(expected), "known": sorted(known),
               "ports": previous.get("ports", []), "expected_monitor": sorted(monitor), "deferred": {}}
    state["boot_session"] = session
    # Restart counts from the previous uptime cannot establish a new crash loop.
    state["restart_history"] = {}
    return session


def boot_rule_reload(timestamp, line, state):
    started = state.get("boot_started")
    if started is None or not started <= timestamp / 1e9 <= started + 120:
        return False
    message = str(log_message(line))
    return bool(re.search(r'\btype=CONFIG_CHANGE\b', message) and re.search(r'\bop=add_rule\b', message)
                and re.search(r'\bres=1\b', message) and re.search(r'\bauid=(?:4294967295|unset)\b', message))


def defer_boot_alerts(session, alerts):
    immediate = []
    for alert in alerts:
        kind = None
        if isinstance(alert, Alert):
            kind = alert.boot_group
            if (alert.kind in {"state", "restart", "repeated_restart", "exit", "health"}
                    and (alert.service in session["known"] or is_test_service(alert.service))):
                kind = "既有容器開機恢復"
        elif alert.startswith(("啟動 systemd 服務：", "停止 systemd 服務：", "systemd 服務失敗 ")):
            kind = "systemd 啟停與初始化"
        elif alert.startswith(("監控採集異常：", "監控採集目標離線", "主機指標採集失敗",
                               "RAPL 資料缺失", "根磁碟指標缺失", "AI 用量採集資料過期", "容器資源資料過期",
                               "5 分鐘未收到 Ubuntu 採集心跳", "CrowdSec 安全事件暫時無法讀取",
                               "Docker 錯誤突增")):
            kind = "監控與服務初始化"
        elif prefix := next((part for part in ("容器重新啟動 ", "容器狀態或 Port 異動 ", "容器健康檢查失敗 ",
                                              "容器異常退出 ", "容器反覆重啟 ") if alert.startswith(part)), None):
            # The previous inventory establishes which containers existed before the reboot.
            name = alert[len(prefix):].split()[0]
            if name in session["known"] or is_test_service(name):
                kind = "既有容器開機恢復"
        elif alert.startswith("新增 TCP 監聽："):
            previous_ports = {port.rsplit(":", 1)[-1] for port in session["ports"]}
            addresses = alert.split("：", 1)[1].split(", ")
            retained = [address for address in addresses if not (re.search(r"%(?:veth|br-)", address)
                        and address.rsplit(":", 1)[-1] in previous_ports)]
            if len(retained) != len(addresses):
                session["deferred"]["既有虛擬網路監聽"] = session["deferred"].get("既有虛擬網路監聽", 0) + len(addresses) - len(retained)
                if retained:
                    immediate.append("新增 TCP 監聽：" + ", ".join(retained))
                continue
        if kind:
            session["deferred"][kind] = session["deferred"].get(kind, 0) + 1
        else:
            immediate.append(alert)
    return immediate


def boot_health_report(session, state, current):
    started = dt.datetime.fromtimestamp(session["started"], TZ)
    lines = [f"開機時間：{started:%Y-%m-%d %H:%M:%S}"]
    faults = []
    expected = session["expected"]
    if current is None:
        faults.append("開機後監控資料不可用：主機 inventory")
        lines.append(f"開機前預期服務：{len(expected)} 個，尚無法驗證恢復。")
    else:
        containers = current.get("containers", {})
        for name in expected:
            row = containers.get(name)
            if not row or row["state"] != "running":
                faults.append(f"開機後容器未恢復 {name} ({row['state'] if row else 'missing'})")
            elif row.get("health") not in {"healthy", "none", None}:
                faults.append(f"開機後容器健康檢查失敗 {name} ({row['health']})")
        recovered = len(expected) - len(faults)
        lines.append(f"開機前預期容器：{recovered}/{len(expected)} 個已恢復。")
        monitor = set(session["expected_monitor"])
        observed = current.get("monitor_containers", {})
        if "evshary-monitor-grafana-access-1" in observed:
            monitor.add("evshary-monitor-grafana-access-1")
        unavailable = sorted(name for name in monitor if observed.get(name) != "running")
        lines.append(f"監控容器：{len(monitor)-len(unavailable)}/{len(monitor)} 個運行中。")
        faults.extend(f"開機後監控服務未恢復 {name}" for name in unavailable)
        for unit in current.get("failed", []):
            faults.append(f"systemd 服務失敗 {unit}")
        if not current.get("auditd"):
            faults.append("auditd 系統安全稽核未運行")
        if current.get("crowdsec") is None:
            faults.append("CrowdSec 安全事件暫時無法讀取")
    for check, detail in state.get("health_errors", {}).items():
        faults.append(f"開機後監控資料不可用：{check} ({detail})")
    for alert in state.get("metric_active", []):
        if alert not in faults:
            faults.append(alert)
    if current:
        for name, result in current.get("probes", {}).items():
            if state.get("probe_failures", {}).get(name, 0) >= 3:
                faults.append(Alert(f"開機後服務探測失敗 {name}（{result}）", "probe", name, analyze=True))
    for kind, pattern, label, threshold in DOCKER_CHECKS:
        if state.get(kind):
            try:
                faults.extend(docker_bursts({}, kind, pattern, label, threshold, "2m"))
            except (OSError, ValueError, KeyError, RuntimeError):
                faults.append(f"開機後監控資料不可用：{label}")
    if state.get("journal_missing"):
        faults.append("5 分鐘未收到 Ubuntu 採集心跳")
    if state.get("boot_audit_rules"):
        lines.append(f"auditd 開機載入既有規則：{state['boot_audit_rules']} 筆。")
    if session["deferred"]:
        lines.append("開機期間例行事件：" + "；".join(f"{name} {amount}" for name, amount in sorted(session["deferred"].items())))
    lines.append("仍待處理：" if faults else "開機健康檢查通過。")
    lines.extend("• " + fault for fault in faults)
    return lines, faults


def ssh_logins(state):
    alerts = []
    for _, line in new_log_events(state, "ssh_success", SSH, ACCEPTED):
        match = re.search(SSH_SUCCESS, line)
        if match:
            method, user, address = match.groups()
            if not trusted_ssh(method, user, address):
                alerts.append(f"SSH 登入成功，帳號 {user}，來源 {address}，驗證 {method}")
    return alerts


def ssh_failures(state):
    alerts = []
    failures = count(SSH, FAILED, "5m")
    if failures >= 10 and not state.get("ssh_burst"):
        alerts.append(f"SSH 5 分鐘內登入失敗 {failures} 次")
    state["ssh_burst"] = failures >= 10
    return alerts


def routine_failures(state):
    alerts = []
    pattern = r"(packagekit|NetworkManager-dispatcher|evshary-news-summarize|evshary-news-refresh|evshary-services-backup|evshary-study-dictionary)\.service: Failed with result"
    routine_failures = new_log_events(state, "routine_worker_failure", JOURNAL, pattern)
    for timestamp, line in routine_failures:
        match = re.search(pattern, line)
        if match:
            unit = match[1] + ".service"
            if unit == "evshary-study-dictionary.service":
                if timestamp - state.get("dictionary_failure_at", 0) > 900 * 10**9:
                    alerts.append(Alert("學習字典｜背景工作執行失敗", "dictionary_worker", "evshary-study"))
                state["dictionary_failure_at"] = timestamp
            else:
                alerts.append(f"systemd 服務失敗 {unit}")
    # Capture preflight and telemetry failures before a maintenance record can be written.
    return alerts


def backup_failures(state):
    alerts = []
    for timestamp, _ in new_log_events(state, "tutoring_backup_failure", '{source="docker",service="tutoring-backup-1"}',
                                       r"自動備份失敗|備份監控紀錄寫入失敗"):
        runs = state.get("inventory", {}).get("backup_runs", [])
        if not any(run.get("status") == "failed" and abs(timestamp / 10**9 - run.get("end", 0)) < 120 for run in runs):
            alerts.append("課輔自動備份或監控紀錄失敗")
    return alerts


def sudoers_operations(events, configured_at):
    """Correlate the audited syscall with its PATH record, without exposing command arguments."""
    operations = {}
    for timestamp, line in events:
        message = str(log_message(line))
        event = re.search(r'audit\(([0-9.]+):([0-9]+)\)', message)
        operation = re.search(r'\bcomm="(chown|chmod)"', message)
        if event and operation and 'key="evshary_privilege"' in message and "success=yes" in message:
            operations[event[0]] = (timestamp, operation[1], float(event[1]))
    if not operations:
        return set(), []
    times = [row[0] for row in operations.values()]
    try:
        rows = request("http://loki:3100/loki/api/v1/query_range", {
            "query": '{source="audit"} |= "type=PATH" |= "/etc/sudoers"',
            "start": min(times) - 10**10, "end": max(times) + 10**10, "limit": 200,
        }, timeout=5)["data"]["result"]
    except (OSError, ValueError, KeyError, RuntimeError):
        return set(), []
    matched = set()
    for row in rows:
        for _, line in row["values"]:
            message = str(log_message(line))
            event = re.search(r'audit\([0-9.]+:[0-9]+\)', message)
            if event and event[0] in operations and 'name="/etc/sudoers"' in message:
                matched.add(event[0])
    if not matched:
        return set(), []
    actions = {operations[key][1] for key in matched}
    labels = [label for op, label in (("chown", "擁有者"), ("chmod", "權限")) if op in actions]
    update = configured_at and all(abs(operations[key][2] - configured_at) <= 30 for key in matched)
    context = "sudo 套件更新期間" if update else "系統稽核"
    return matched, [f"{context}調整 /etc/sudoers 的{'與'.join(labels)}（{len(matched)} 筆）"]


def audit_alerts(state):
    alerts = []
    audit_events = new_log_events(state, "audit_event", '{source="audit"}',
                                  r'evshary_(identity|ssh|privilege|persistence)')
    audit_keys = Counter()
    audit_ids = set()
    explained, details = sudoers_operations(audit_events, state.get("inventory", {}).get("sudo_configured_at"))
    alerts.extend(details)
    for timestamp, line in audit_events:
        match = re.search(r'evshary_(identity|ssh|privilege|persistence)', line)
        event = re.search(r'audit\([0-9.]+:[0-9]+\)', line)
        if match:
            if event and event[0] in explained and match[1] == "privilege":
                continue
            key = (event[0] if event else timestamp, match[1])
            if key not in audit_ids:
                audit_ids.add(key)
                if boot_rule_reload(timestamp, line, state):
                    state["boot_audit_rules"] = state.get("boot_audit_rules", 0) + 1
                else:
                    audit_keys[match[1]] += 1
    if audit_keys:
        alerts.append("偵測到 auditd 安全設定異動（" + ", ".join(f"{key} {n} 筆" for key,n in audit_keys.items()) + "）")
    return alerts


HTTP_5XX = r'"http_status"\s*:\s*5[0-9]{2}\b'
DOCKER_CHECKS = (
    ("docker_errors", ERROR, "Docker 錯誤突增", 20),
    ("http_5xx", HTTP_5XX, "HTTP 5xx 突增", 5),
)


def docker_bursts(state, kind, pattern, label, threshold, interval="5m"):
    active = []
    alerts = []
    for row in count(DOCKER, pattern, interval, "service"):
        name = row["metric"].get("service", "unknown")
        events = int(float(row["value"][1]))
        if is_test_service(name) or events < threshold:
            continue
        if kind == "http_5xx" and name == "tutoring-proxy-1":
            events -= maintenance_responses(state, interval)
            if events < threshold:
                continue
        active.append(name)
        if name not in state.get(kind, []):
            alerts.append(Alert(f"{label} {name}（{interval[:-1]} 分鐘 {events} 筆）", kind, name,
                                analyze=True, boot_group="監控與服務初始化"))
    state[kind] = active
    return alerts


def maintenance_responses(state, interval):
    # Count only 503s inside a bounded, recorded backup window. Other 5xx still count.
    end = time.time()
    start = end - int(interval[:-1]) * 60
    windows = [(run["start"], min(run.get("end", end), run["start"] + BACKUP_MAX_SECONDS))
               for run in state.get("inventory", {}).get("backup_runs", [])
               if run["status"] in {"running", "success"} and run["start"] <= end
               and run.get("end", end) >= start and run["start"] + BACKUP_MAX_SECONDS >= start]
    if not windows:
        return 0
    pattern = json.dumps(r'"http_status"\s*:\s*503\b')
    data = request("http://loki:3100/loki/api/v1/query_range", {
        "query": '{source="docker",service="tutoring-proxy-1"} |~ ' + pattern,
        "start": int(start * 1e9), "end": int(end * 1e9), "limit": 5000,
    })
    return sum(any(begin <= int(stamp) / 1e9 <= finish for begin, finish in windows)
               for row in data["data"]["result"] for stamp, _ in row["values"])


def oom_alerts(state):
    events = count(JOURNAL, r'(?i)out of memory|oom-kill|killed process [0-9]+', "5m")
    previous = state.get("oom_active")
    state["oom_active"] = events > 0
    if events and not previous:
        return [Alert(f"Ubuntu OOM 記錄（5 分鐘 {events} 筆）", "oom", analyze=True)]
    return []


def wifi_alerts(state):
    selector = '{source="journal",service="wpa_supplicant.service"}'
    events = new_log_events(state, "wifi", selector, r"CTRL-EVENT-(DISCONNECTED|CONNECTED)\b")
    alerts = []
    for timestamp, line in events:
        if timestamp <= state.get("wifi_last_connected", 0):
            continue
        if "CTRL-EVENT-DISCONNECTED" in line:
            state.setdefault("wifi_disconnected", timestamp)
        else:
            start = state.get("wifi_disconnected")
            if start and timestamp < start:
                continue
            state["wifi_last_connected"] = timestamp
            if start:
                state.pop("wifi_disconnected")
                duration = (timestamp - start) / 1e9
                when = dt.datetime.fromtimestamp(start / 1e9, TZ).strftime("%H:%M:%S")
                alerts.append(Alert(f"Wi-Fi 於 {when} 斷線，{duration:.1f} 秒後已重新連線", "wifi_recovered"))
    # A fresh NetworkManager sample can repair a missed reconnect, including legacy state.
    wifi = state.get("inventory", {}).get("wifi") or {}
    start = state.get("wifi_disconnected")
    if start and wifi.get("connected") and wifi["sampled"] > start:
        state.pop("wifi_disconnected")
        state["wifi_last_connected"] = max(wifi["sampled"], state.get("wifi_last_connected", 0))
        if state.get("network_incident"):
            alerts.append(Alert("NetworkManager 已確認 Wi-Fi 恢復，實際中斷時間待確認", "wifi_recovered"))
    if "wifi_disconnected" in state and not state.get("wifi_notified"):
        alerts.append(Alert("Wi-Fi 已斷線，尚未收到重新連線紀錄", "wifi_down"))
    state["wifi_notified"] = "wifi_disconnected" in state
    return alerts


TUNNELS = ("tutoring-fixed-tunnel", "evshary-services-cloudflared-1")


def network_alerts(state, alerts, now):
    """Keep an outage across reporter cycles and send its recovery as one notification."""
    incident = state.get("network_incident")
    wifi = [a for a in alerts if isinstance(a, Alert) and a.kind in {"wifi_down", "wifi_recovered"}]
    if not incident and not wifi:
        return alerts
    if not incident:
        incident = {"started": state.get("wifi_disconnected", int(now * 1e9)), "tunnels": []}
        state["network_incident"] = incident
    immediate = []
    for alert in alerts:
        if isinstance(alert, Alert) and alert.kind == "wifi_down":
            incident["started"] = state["wifi_disconnected"]
            continue
        if isinstance(alert, Alert) and alert.kind == "wifi_recovered":
            incident["recovery"] = str(alert)
            incident["connected"] = state["wifi_last_connected"]
            continue
        if isinstance(alert, Alert) and alert.kind == "docker_errors" and alert.service in TUNNELS:
            if alert.service not in incident["tunnels"]:
                incident["tunnels"].append(alert.service)
            continue
        immediate.append(alert)
    if state.get("wifi_disconnected"):
        if now - incident["started"] / 1e9 >= 120 and not incident.get("notified"):
            immediate.append(Alert("Wi-Fi 已斷線超過 2 分鐘，尚未恢復", "wifi_down"))
            incident["notified"] = True
        return immediate
    inventory = state.get("inventory", {})
    probes = inventory.get("probes", {})
    connected = incident["connected"] / 1e9
    fresh = inventory.get("time", 0) >= connected and now - inventory["time"] <= 180
    if not fresh and now - connected < 120:
        return immediate
    lines = [incident["recovery"]]
    if incident["tunnels"]:
        lines.append("同時出現連線錯誤：" + "、".join(display_name(name) for name in incident["tunnels"]))
    for name in TUNNELS:
        result = probes.get(name) if fresh else None
        status = "正常" if result == "ok" else "待確認" if result is None else "異常"
        lines.append(f"{display_name(name)}｜{status}")
    immediate.append(Alert("；".join(lines), "network_recovery"))
    state.pop("network_incident")
    return immediate


def log_checks():
    yield "Wi-Fi 連線", wifi_alerts
    yield "SSH 登入", ssh_logins
    yield "SSH 登入失敗", ssh_failures
    yield "排程服務", routine_failures
    yield "課輔備份日誌", backup_failures
    yield "安全稽核", audit_alerts
    yield "Ubuntu OOM", oom_alerts
    for spec in DOCKER_CHECKS:
        yield spec[2], lambda state, spec=spec: docker_bursts(state, *spec)


def metric_checks():
    checks = {
        "CPU 使用率持續偏高": '100 * (1 - sum(rate(node_cpu_seconds_total{mode="idle"}[5m])) / sum(rate(node_cpu_seconds_total[5m]))) > 90',
        "RAM 使用率超過 90%": '100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes) > 90',
        "根磁碟使用率超過 90%": '100 * (1 - node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"}) > 90',
        "監控採集目標離線": 'up{job=~"node|loki|vector"} == 0',
        "主機指標採集失敗": 'node_scrape_collector_success{collector=~"cpu|meminfo|hwmon|rapl|textfile"} == 0',
        "RAPL 資料缺失": 'absent(node_rapl_psys_joules_total)',
        "根磁碟指標缺失": 'absent(node_filesystem_size_bytes{mountpoint="/"})',
        "Vector 日誌遺失": 'sum(increase(vector_component_discarded_events_total[5m])) > 0',
        "容器資源資料過期": 'time() - node_textfile_mtime_seconds{file=~".*containers.prom"} > 180',
        "AI 用量採集資料過期": 'absent(node_textfile_mtime_seconds{file=~".*ai_usage.prom"}) or time() - node_textfile_mtime_seconds{file=~".*ai_usage.prom"} > 900',
        "CPU 溫度超過 90°C": 'max(node_hwmon_temp_celsius{chip=~"platform_coretemp.*"}) > 90',
    }
    for label, expression in checks.items():
        yield label, expression, False
    yield "平台功耗持續偏高", power_expression, False
    yield "AI 用量採集失敗", "monitor_ai_usage_source_up == 0", True
    yield "AI Token 用量突增", token_spike_expression, True


def power_expression():
    limit = os.getenv("POWER_ALERT_WATTS", "")
    if limit:
        return f"sum(rate(node_rapl_psys_joules_total[5m])) > {float(limit)}"


def token_spike_expression():
    ratio = float(os.getenv("AI_TOKEN_SPIKE_RATIO", "3"))
    if ratio > 0:
        minimum = float(os.getenv("AI_TOKEN_SPIKE_MIN", "100000"))
        return (
            f'monitor_ai_tokens{{period="24h",kind="total_tokens"}} > {minimum} '
            f'and on(service) (monitor_ai_tokens{{period="24h",kind="total_tokens"}} > on(service) '
            f'({ratio} * monitor_ai_baseline_daily_tokens)) '
            'and on(service) (monitor_ai_baseline_ready == 1) and on(service) (monitor_ai_usage_source_up == 1)')


def metric_matches(label, expression, per_service):
    if callable(expression):
        expression = expression()
    if not expression:
        return []
    rows = prom(expression, timeout=5)
    if not per_service:
        return [label] if rows else []
    return sorted({f"{label}：{row['metric']['service']}" for row in rows})


def metric_alerts(state):
    alerts = []
    previous = state.get("metric_active", [])
    active = []
    # Keep the legacy list for boot reports and upgrades. Each rule owns only its entries.
    errors = state.setdefault("health_errors", {})
    errors.pop("數值指標", None)
    for label, expression, per_service in metric_checks():
        matches = run_check({"health_errors": errors}, alerts, f"指標 {label}",
                            lambda _: metric_matches(label, expression, per_service))
        if matches is None:
            active.extend(item for item in previous if item == label or item.startswith(label + "："))
            continue
        active.extend(matches)
        alerts.extend(item for item in matches if item not in previous)
    state["metric_active"] = active
    return alerts


def crowdsec_alerts(current, state):
    if current["crowdsec"] is None:
        return []
    seen = set(state.get("crowdsec_seen", []))
    ids = set()
    alerts = []
    for item in current["crowdsec"]:
        key = str(item.get("id") or item.get("uuid") or item)
        ids.add(key)
        if key not in seen:
            source = item.get("source") or {}
            alerts.append(f"CrowdSec: {item.get('scenario', 'unknown')} ({source.get('ip', 'unknown')})")
    state["crowdsec_seen"] = sorted(ids)
    return alerts


def service_group(name):
    for prefix, group in (
        ("tutoring-development-", "課輔 dev"),
        ("tutoring-", "課輔正式版"),
        ("evshary-services-e2e-", "evshary-services E2E"),
        ("evshary-services-", "evshary-services"),
        ("tzuchi-video-catalog-", "Baserow"),
    ):
        if name.startswith(prefix):
            return group
    return "其他服務"


def service_summary(current, log_counts, error_counts):
    groups = {}
    for name, container in current["containers"].items():
        group = service_group(name)
        stats = groups.setdefault(group, {"running": 0, "unhealthy": 0, "logs": 0, "errors": 0})
        stats["running"] += container["state"] == "running"
        stats["unhealthy"] += container.get("health") == "unhealthy"
    for results, field in [(log_counts, "logs"), (error_counts, "errors")]:
        for item in results:
            group = service_group(item["metric"].get("service", ""))
            stats = groups.setdefault(group, {"running": 0, "unhealthy": 0, "logs": 0, "errors": 0})
            stats[field] += int(float(item["value"][1]))
    return [
        f"  {'⚠️' if stats['unhealthy'] or stats['errors'] else '🟢' if stats['running'] else '⚪'} {group}｜運行 {stats['running']} 個"
        f" · 日誌 {stats['logs']:,} · 錯誤相關 {stats['errors']:,} · 不健康 {stats['unhealthy']}"
        for group, stats in groups.items()
    ]


def alert_summary():
    events = Counter()
    since = time.time() - 86400
    reports = [path for path in OUT.glob("alert-*.txt") if path.stat().st_mtime >= since]
    for path in reports:
        for line in path.read_text().splitlines()[1:]:
            if line.strip():
                events[line.strip()] += 1
    lines = [f"• 過去 24 小時本機告警 {len(reports)} 則（當時規則）"]
    for message, repeats in events.most_common(6):
        lines.append(f"  {message[:250]}" + (f"（{repeats} 次）" if repeats > 1 else ""))
    if len(events) > 6:
        lines.append(f"  其餘 {len(events) - 6} 類事件可查閱本機告警紀錄")
    return lines


def test_activity():
    since = time.time() - 86400
    return sum(len(path.read_text().splitlines()) - 1 for path in OUT.glob("activity-*.txt")
               if path.stat().st_mtime >= since)


def separate_test_events(alerts):
    # Keep security, resource exhaustion and port changes visible even during tests.
    routine, immediate = [], []
    for alert in alerts:
        if (isinstance(alert, Alert) and is_test_service(alert.service)
                and alert.kind in {"created", "removed", "restart", "exit", "health", "repeated_restart"}):
            routine.append(alert)
        else:
            immediate.append(alert)
    return immediate, routine


def display_name(name):
    names = {
        "tutoring-web-1": "課輔網站", "tutoring-proxy-1": "課輔入口",
        "tutoring-worker-1": "課輔背景工作", "tutoring-backup-1": "課輔備份排程",
        "tutoring-development-gateway-1": "課輔開發站入口", "tutoring-development-web-1": "課輔開發站",
        "tutoring-fixed-tunnel": "課輔 Tunnel", "evshary-services-cloudflared-1": "services Tunnel",
        "evshary-services-gateway-1": "services 登入入口", "evshary-services-news-1": "新聞",
        "knowledge-entry": "知識工作室登入入口", "evshary-services-knowledge-1": "知識工作室",
        "evshary-services-study-1": "學習服務", "evshary-services-auth-1": "services 登入驗證",
        "evshary-services-timer-1": "計時器", "evshary-services-portal-1": "services 首頁",
        **VIDEO_SERVICES,
    }
    return names.get(name, name)


def alert_brief(alerts, current, now):
    current = current or {}
    rows = current.get("containers", {})
    probes = current.get("probes", {})
    messages = []
    for alert in alerts:
        if isinstance(alert, Alert) and alert.kind == "network_recovery":
            messages.extend(alert.split("；"))
            continue
        if not isinstance(alert, Alert) or not alert.service:
            messages.append(str(alert))
            continue
        name = display_name(alert.service)
        if alert.kind == "restart":
            row = rows.get(alert.service, {})
            status = "已運行" if row.get("state") == "running" else "狀態待確認"
            if row.get("health") == "healthy":
                status = "健康檢查通過"
            elif row.get("health") == "unhealthy":
                status = "健康檢查失敗"
            messages.append(f"{name}已重啟，{status}")
        elif alert.kind == "probe":
            messages.append(f"{name}連續 3 次探測失敗，{probes.get(alert.service, '請檢查服務')}")
        elif alert.kind == "health":
            messages.append(f"{name}健康檢查失敗")
        elif alert.kind == "exit":
            code = re.search(r"exit=(\d+)", alert)
            messages.append(f"{name}異常退出" + (f"（代碼 {code[1]}）" if code else ""))
        elif alert.kind == "container_oom":
            messages.append(f"{name}因記憶體不足而停止")
        elif alert.kind == "repeated_restart":
            messages.append(f"{name}短時間內反覆重啟")
        else:
            messages.append(str(alert).replace(alert.service, name))
    only_restart = all(isinstance(a, Alert) and a.kind == "restart"
                       and rows.get(a.service, {}).get("state") == "running"
                       and rows[a.service].get("health") in {None, "healthy", "none"} for a in alerts)
    title = "🟡 服務重啟" if only_restart else "⚠️ 需要確認"
    if len(alerts) == 1 and isinstance(alerts[0], Alert) and alerts[0].kind == "network_recovery":
        title = "🔄 Wi-Fi 已重連"
    lines = [f"{title}｜{now:%m/%d %H:%M}", *("• " + line for line in messages[:8])]
    if len(messages) > 8:
        lines.append(f"另有 {len(messages)-8} 項，詳見本機告警紀錄。")
    if any(isinstance(a, Alert) and a.service == "tutoring-backup-1" for a in alerts):
        last = current.get("backup_successes", {}).get("課輔")
        if last:
            lines.append(f"上次成功備份 {dt.datetime.fromtimestamp(last, TZ):%m/%d %H:%M}")
        if probes.get("tutoring-proxy-1") == "ok":
            lines.append("課輔網站就緒檢查通過。")
        if only_restart and rows.get("tutoring-backup-1", {}).get("state") == "running":
            lines.append("下次備份後會再確認結果。")
    return "\n".join(lines)


def redact(text, max_length=230):
    """Bound excerpts and remove common credentials, queries, and personal identifiers."""
    text = " ".join(str(text).split())
    text = re.sub(r'(?i)\b(?:bearer|basic)\s+[A-Za-z0-9+/=._~-]+', '[credential]', text)
    text = re.sub(
        r'(?i)\b(authorization|set-cookie|cookie|password|passwd|api[_-]?key|access[_-]?token|refresh[_-]?token|token|secret|credential)\b["\']?\s*[:=]\s*(?:"[^"]*"|\'[^\']*\'|[^\s,;]+)',
        r'\1=[redacted]', text,
    )
    text = re.sub(r'(?i)(https?://[^\s/?]+(?:/[^\s?]*)?|/[^\s?]+)\?[^\s"\'<>]+', r'\1?[redacted]', text)
    text = re.sub(r'(?i)\bhttps?://[^\s/@]+:[^\s/@]+@', 'https://[redacted]@', text)
    text = re.sub(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b', '[email]', text)
    text = re.sub(r'(?<![A-Za-z0-9])[A-Za-z0-9_+/=-]{32,}(?![A-Za-z0-9])', '[redacted]', text)
    text = re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', '[IP]', text)
    text = re.sub(r"(?<=/)\d+(?=/|\s|[?\x22\x27]|$)", "[id]", text)
    return text[:max_length]


def log_message(line):
    try:
        message = json.loads(line).get("message", line)
    except (ValueError, AttributeError):
        message = line
    if isinstance(message, str):
        try:
            nested = json.loads(message)
            if isinstance(nested, dict):
                req = nested.get("request")
                if isinstance(req, dict) and nested.get("status"):
                    return f"{req.get('method', '')} {req.get('uri', '')} → HTTP {nested['status']}"
                return nested.get("message") or nested.get("msg") or message
        except ValueError:
            pass
    if isinstance(message, str) and message.startswith("time="):
        description = re.search(r'\bmsg="([^"]+)"', message)
        reason = re.search(r'\berror="([^"]+)"', message)
        if description:
            return description[1] + (" — " + reason[1] if reason else "")
    return message


def examples(source, service, pipeline, limit=15):
    selector = '{source=' + json.dumps(source) + ',service=' + json.dumps(service) + '}'
    now = time.time()
    data = request("http://loki:3100/loki/api/v1/query_range", {
        "query": selector + pipeline, "start": int((now-86400)*1e9),
        "end": int(now*1e9), "limit": limit, "direction": "backward",
    })
    messages = Counter()
    latest = {}
    for stream in data["data"]["result"]:
        for timestamp, line in stream["values"]:
            message = redact(log_message(line), 180)
            messages[message] += 1
            latest[message] = max(latest.get(message, 0), int(timestamp))
    return [(message, repeats, dt.datetime.fromtimestamp(latest[message]/1e9, TZ).strftime("%H:%M"))
            for message, repeats in messages.most_common(2)]


def is_test_service(name):
    return bool(re.search(r"(?:-run-|^healthcheck-smoke-|^synthetic-proxy-|^evshary-services-e2e-)", name))


def error_category(message):
    patterns = (
        (r"(?i)failed to query external DNS server|DNS.*timeout", "DNS 查詢失敗"),
        (r"(?i)restart canceled", "Docker 取消重新啟動"),
        (r"(?i)terminating connection due to administrator command", "資料庫管理操作中斷連線"),
        (r"(?i)duplicate key value violates unique constraint", "資料庫唯一鍵衝突"),
        (r"(?i)apparmor.*denied", "AppArmor 拒絕存取"),
        (r"(?i)out of memory|oom-kill", "記憶體不足"),
        (r"(?i)connection refused", "連線遭拒"),
        (r"(?i)timed? out|timeout", "連線或操作逾時"),
        (r"(?i)vaInitialize failed", "圖形加速初始化失敗"),
        (r"(?i)Touch jump detected", "觸控板輸入錯誤"),
    )
    for pattern, category in patterns:
        if re.search(pattern, message):
            return category
    if match := re.search(r'error_type=([A-Za-z]{1,40}(?:Error|Exception))\b', message):
        return match[1]
    if match := re.search(r'(?:HTTP/[0-9.]+["\s]+|HTTP\s+)(5[0-9]{2})\b', message):
        return "HTTP " + match[1]
    return "其他錯誤關鍵字（詳細內容見本機報告）"


def error_section(categories, current):
    lines = []
    facts = []
    total = 0
    for label, source, results, pipeline in categories:
        count_total = int(number(results) or 0)
        total += count_total
        test_count = sum(int(float(item["value"][1])) for item in results
                         if source == "docker" and is_test_service(item["metric"].get("service", "")))
        lines.append(f"• {label} {count_total:,} 筆" + (f"（其中測試 {test_count:,} 筆）" if test_count else ""))
        ranked = sorted(results, key=lambda row: (
            source == "docker" and row["metric"].get("service", "") in current["containers"],
            float(row["value"][1])), reverse=True)
        for item in ranked[:3]:
            service = item["metric"].get("service", "")
            count_service = int(float(item["value"][1]))
            test = source == "docker" and is_test_service(service)
            lines.append(f"  ↳ {service or '無服務標籤'}（{count_service:,} 筆" + (" · 測試）" if test else "）"))
            try:
                samples = examples(source, service, pipeline)
            except Exception:
                samples = []
            if not samples:
                lines.append("    未取得日誌範例，請至 Grafana Explore 查詢")
            for message, repeats, latest in samples:
                suffix = f"（抽樣中 {repeats} 次）" if repeats > 1 else ""
                lines.append(f"    · {latest} {message}{suffix}")
                facts.append({"source": source, "service": redact(service),
                              "count": count_service, "test": test, "category": error_category(message)})
        if len(results) > 3:
            lines.append(f"  另有 {len(results)-3} 個來源，可於 Grafana Explore 查看")
    if total:
        lines.append("※ 錯誤關鍵字統計和 HTTP 5xx 可能重疊；範例為近期抽樣。")
    return lines, facts


INCIDENT_PREFIXES = (
    "Docker 錯誤突增", "Ubuntu OOM 記錄", "容器反覆重啟 ", "容器異常退出 ", "容器 OOM ", "容器健康檢查失敗 ",
    "部署失敗 ", "部署超過 30 分鐘尚未完成 ",
    "開機後容器未恢復 ", "開機後容器健康檢查失敗 ", "開機後監控服務未恢復 ", "開機後監控資料不可用",
    "systemd 服務失敗 ", "CPU 溫度超過", "CPU 使用率持續偏高", "RAM 使用率超過",
    "根磁碟使用率超過", "監控採集目標離線", "5 分鐘未收到 Ubuntu 採集心跳",
    "課輔備份或服務恢復失敗", "課輔備份超過", "課輔自動備份或監控紀錄失敗",
    "課輔備份後容器未恢復 ",
)
INCIDENT_TTL = 360


def incident_enabled():
    return os.getenv("AI_INCIDENT_ENABLED", "true").strip().lower() in {"1", "true", "yes"}


def incident_triggers(alerts):
    result = {}
    for alert in alerts:
        if isinstance(alert, Alert):
            if alert.analyze and not is_test_service(alert.service):
                result[f"{alert.kind}:{alert.service}"] = redact(alert, 160)
            continue
        if prefix := next((part for part in INCIDENT_PREFIXES if alert.startswith(part)), None):
            if prefix.endswith(" ") and is_test_service(alert[len(prefix):]):
                continue
            key = alert if prefix.endswith(" ") else prefix
            result[redact(key, 140)] = redact(alert, 160)
    return result


def reserve_incident(state, alerts, now):
    if not incident_enabled():
        return
    created = now.timestamp()
    cooldown = max(60, int(os.getenv("AI_INCIDENT_COOLDOWN_MINUTES", "30")) * 60)
    daily_limit = max(0, int(os.getenv("AI_INCIDENT_MAX_PER_DAY", "6")))
    history = [row for row in state.get("incident_history", []) if created - row["time"] < max(86400, cooldown)]
    state["incident_history"] = history
    triggers = incident_triggers(alerts)
    recent = {key for row in history if created - row["time"] < cooldown for key in row["keys"]}
    triggers = {key: value for key, value in triggers.items() if key not in recent}
    jobs = state.setdefault("incident_jobs", {})
    if not triggers or len(jobs) >= 3 or sum(created - row["time"] < 86400 for row in history) >= daily_limit:
        return
    job_id = "incident-" + now.strftime("%Y%m%d-%H%M%S-%f")
    jobs[job_id] = {"id": job_id, "created": created, "alerts": list(triggers.values()), "requested": False}
    events = [alert for alert in alerts if isinstance(alert, Alert) and f"{alert.kind}:{alert.service}" in triggers]
    jobs[job_id]["services"] = sorted({alert.service for alert in events
                                       if alert.service and not alert.kind.startswith("deployment_")})
    if len(events) == len(triggers):
        jobs[job_id]["kinds"] = sorted({alert.kind for alert in events})
    history.append({"id": job_id, "time": created, "keys": list(triggers)})


def analysis_needed(job, facts, current):
    """Spend a slot only for an active fault or evidence that can explain a transient one."""
    kinds = set(job.get("kinds", []))
    if not kinds or not kinds <= {"exit", "health", "probe"}:
        return True
    if not current or time.time() - current.get("time", 0) > 180:
        return True
    targets = set(job["services"])
    for name in targets:
        row = current.get("containers", {}).get(name)
        if not row or row["state"] != "running" or row.get("health") not in {"healthy", "none", None}:
            return True
        if current.get("probes", {}).get(name, "ok") != "ok":
            return True
        if name == "tutoring-web-1" and current.get("probes", {}).get("tutoring-proxy-1", "ok") != "ok":
            return True
    if any(row["service"] in targets and row["action"] == "oom" for row in facts.get("docker_faults", [])):
        return True
    return any(row["service"] in targets and row["category"] != "其他錯誤或事件"
               for row in facts.get("events", []))


def incident_category(message):
    # Only fixed operational categories leave the monitoring container.
    patterns = (
        (r"(?i)CTRL-EVENT-DISCONNECTED|supplicant interface state:.*(?:-> disconnected)", "Wi-Fi 斷線"),
        (r"(?i)ssid-not-found|authentication.*timed out", "找不到 Wi-Fi 或驗證逾時"),
        (r"(?i)CTRL-EVENT-CONNECTED|Activation: successful", "Wi-Fi 已重新連線"),
        (r"(?i)Registered tunnel connection", "Cloudflare Tunnel 連線已註冊"),
        (r"(?i)(?:QUIC|datagram manager).*timeout|timeout: no recent network activity", "Cloudflare Tunnel QUIC 連線逾時"),
        (r"(?i)Failed to dial.*(?:QUIC|edge)", "Cloudflare Tunnel 無法連線至邊緣節點"),
        (r"(?i)out of memory|oom-kill|killed process", "記憶體不足或 OOM"),
        (r"(?i)ingestion rate limit exceeded", "Loki 日誌寫入速率限制"),
        (r"(?i)failed to start|Failed with result", "systemd 服務失敗"),
        (r"(?i)network is unreachable|no route to host", "網路無法連線"),
        (r"(?i)could not be resolved|host not found in upstream|DNS.*(?:timed? out|timeout|failed)", "DNS 查詢失敗"),
        (r"(?i)duplicate key value violates unique constraint", "資料庫唯一鍵衝突"),
        (r"(?i)connection refused", "連線遭拒"),
        (r"(?i)timed? out|timeout", "連線或操作逾時"),
    )
    return next((label for pattern, label in patterns if re.search(pattern, message)), "其他錯誤或事件")


def incident_service(value):
    return value if isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_.@-]{1,100}", value) else "unknown"


def incident_evidence(job, snapshot):
    begin = max(0, job["created"] - 600)
    end = min(time.time(), job["created"] + 180)
    facts = {"incident_time": dt.datetime.fromtimestamp(job["created"], TZ).isoformat(),
             "window_start": dt.datetime.fromtimestamp(begin, TZ).isoformat(),
             "window_end": dt.datetime.fromtimestamp(end, TZ).isoformat(),
             "alerts": job["alerts"], "error_counts": [], "events": [], "containers": [], "metrics": {},
             "container_snapshot_at": dt.datetime.fromtimestamp(snapshot["time"], TZ).isoformat() if snapshot and snapshot.get("time") else None,
             "unavailable": []}

    def sample(selector, pattern, limit=80):
        rows = request("http://loki:3100/loki/api/v1/query_range", {
            "query": selector + " |~ " + json.dumps(pattern), "start": int(begin * 1e9),
            "end": int(end * 1e9), "limit": limit, "direction": "backward",
        }, timeout=6)["data"]["result"]
        grouped = {}
        for row in rows:
            service = incident_service(row["stream"].get("service"))
            for timestamp, line in row["values"]:
                category = incident_category(str(log_message(line)))
                key = (service, category)
                t = int(timestamp)
                event = grouped.setdefault(key, {"service": service, "category": category, "sample_count": 0,
                                                 "first": t, "last": t})
                event["sample_count"] += 1
                event["first"] = min(event["first"], t)
                event["last"] = max(event["last"], t)
        for event in grouped.values():
            for field in ("first", "last"):
                event[field] = dt.datetime.fromtimestamp(event[field] / 1e9, TZ).strftime("%H:%M:%S")
        return sorted(grouped.values(), key=lambda item: item["sample_count"], reverse=True)[:20]

    try:
        duration = max(1, int(end - begin))
        query_string = f'sum by(service)(count_over_time({DOCKER} |~ {json.dumps(ERROR)} [{duration}s]))'
        rows = request("http://loki:3100/loki/api/v1/query", {"query": query_string, "time": int(end * 1e9)}, timeout=6)["data"]["result"]
        targets = set(job.get("services", []))
        rows = [row for row in rows if not is_test_service(row["metric"].get("service", ""))
                and (not targets or row["metric"].get("service") in targets)]
        for row in sorted(rows, key=lambda item: float(item["value"][1]), reverse=True)[:6]:
            service = incident_service(row["metric"].get("service"))
            facts["error_counts"].append({"service": service, "count": int(float(row["value"][1])), "test": is_test_service(service)})
            try:
                facts["events"].extend(sample('{source="docker",service=' + json.dumps(service) + '}', ERROR, 15))
            except Exception:
                facts["unavailable"].append("Docker 分類：" + service)
    except Exception:
        facts["unavailable"].append("Docker 錯誤統計")
    for service in job.get("services", []):
        selector = '{source="docker",service=' + json.dumps(service) + '}'
        try:
            facts["events"].extend(sample(selector, HTTP_5XX, 15))
        except Exception:
            facts["unavailable"].append("HTTP 5xx：" + service)
    checks = [
        (JOURNAL, r"(?i)CTRL-EVENT-DISCONNECTED|CTRL-EVENT-CONNECTED|ssid-not-found|authentication.*timed out|Activation: successful|supplicant interface state:.*-> disconnected|oom-kill|out of memory|Failed with result", "主機網路及服務事件"),
        (DOCKER, r"Registered tunnel connection", "Tunnel 恢復事件"),
    ]
    for selector, pattern, label in checks:
        try:
            facts["events"].extend(sample(selector, pattern))
        except Exception:
            facts["unavailable"].append(label)
    facts["docker_faults"] = [{"service": incident_service(event["name"]), "action": event["action"],
                               "exit_code": event.get("exit_code"),
                               "time": dt.datetime.fromtimestamp(event["time"] / 1e9, TZ).strftime("%H:%M:%S")}
                              for event in (snapshot or {}).get("container_fault_events", [])
                              if begin <= event["time"] / 1e9 <= end and not is_test_service(event["name"])
                              and (not job.get("services") or event["name"] in job["services"])][-30:]
    facts["deployments"] = [{"project": incident_service(run["project"]), "status": run["status"],
                              "start": dt.datetime.fromtimestamp(run["start"], TZ).strftime("%H:%M:%S"),
                              "end": dt.datetime.fromtimestamp(run["end"], TZ).strftime("%H:%M:%S") if run.get("end") else None,
                              "exit_code": run.get("exit_code")}
                             for run in (snapshot or {}).get("deployment_runs", [])
                             if run["start"] <= end and run.get("end", end) >= begin][-10:]
    active_services = {entry["service"] for entry in facts["error_counts"]} | set(job.get("services", []))
    for name, row in (snapshot or {}).get("containers", {}).items():
        if name in active_services or (not job.get("services") and (any(name in alert for alert in job["alerts"]) or row.get("health") == "unhealthy")):
            facts["containers"].append({"service": incident_service(name), "state": incident_service(row.get("state")),
                                        "health": incident_service(row.get("health")), "restarts": row.get("restarts"),
                                        "exit_code": row.get("exit_code"), "oom": bool(row.get("oom")), "test": is_test_service(name)})
    facts["containers"] = facts["containers"][:20]
    metrics = {
        "cpu_percent": '100*(1-avg(rate(node_cpu_seconds_total{mode="idle"}[1m])))',
        "ram_percent": '100*(1-node_memory_MemAvailable_bytes/node_memory_MemTotal_bytes)',
        "peak_cpu_temperature_5m": 'max(max_over_time(node_hwmon_temp_celsius{chip=~"platform_coretemp.*"}[5m]))',
    }
    for name, expression in metrics.items():
        try:
            values = {}
            for tag, timestamp in (("incident", job["created"]), ("followup", end)):
                data = request("http://prometheus:9090/api/v1/query", {"query": expression, "time": timestamp}, timeout=5)["data"]["result"]
                value = number(data)
                values[tag] = round(value, 1) if value is not None else None
            facts["metrics"][name] = values
        except Exception:
            facts["unavailable"].append(name)
    return facts


def incident_result_lines(job, result):
    lines = ["原始告警：" + "；".join(job["alerts"])]
    if isinstance(result.get("analysis"), dict):
        analysis = result["analysis"]
        for key, label in (("cause", "可能原因"), ("impact", "影響"), ("status", "目前狀態"), ("confidence", "信心")):
            lines.append(f"• {label}：{redact(analysis.get(key, '未知'), 240)}")
        for key, label in (("evidence", "依據"), ("next_steps", "後續檢查")):
            for item in analysis.get(key, [])[:3]:
                lines.append(f"• {label}：{redact(item, 200)}")
    else:
        lines.append("AI 未能完成分析，請參考原始告警及 Grafana 日誌。")
    usage = result.get("usage", {})
    input_tokens, output_tokens = usage.get("input_tokens"), usage.get("output_tokens")
    if type(input_tokens) is int and type(output_tokens) is int:
        partial = "（部分紀錄）" if usage.get("complete") is not True else ""
        lines.append(f"• 本次 AI 用量：{input_tokens + output_tokens:,} Tokens（Input {input_tokens:,} · Output {output_tokens:,}）{partial}")
    else:
        lines.append("• 本次 AI 用量：未知")
    return lines


def analysis_brief(job, result, lines):
    time_label = dt.datetime.fromtimestamp(job["created"], TZ).strftime("%m/%d %H:%M")
    services = "、".join(display_name(name) for name in job.get("services", []))
    title = f"🔎 {services or '事故分析'}｜{time_label}"
    analysis = result.get("analysis")
    if not isinstance(analysis, dict):
        return "\n".join([title, *lines[:2], lines[-1]])
    confidence = analysis.get("confidence", "未知")
    summary = [title, "狀態｜" + redact(analysis.get("status", "待確認"), 160),
               "影響｜" + redact(analysis.get("impact", "待確認"), 120)]
    if confidence in {"高", "中"}:
        summary.append(f"可能原因（信心{confidence}）｜" + redact(analysis.get("cause", "未知"), 140))
    else:
        summary.append("原因尚未確認，現有證據有限。")
    if isinstance(analysis.get("next_steps"), list) and analysis["next_steps"]:
        summary.append("下一步｜" + redact(analysis["next_steps"][0], 140))
    summary.append(lines[-1])
    return "\n".join(summary)


def advance_incidents(state, executor, pending_future, current):
    now = time.time()
    jobs = state.get("incident_jobs", {})
    for job_id, job in list(jobs.items()):
        request_path = AI_REQUESTS / f"request-{job_id}.json"
        result_path = AI_RESULTS / f"result-{job_id}.json"
        if result_path.exists() or now - job["created"] >= INCIDENT_TTL:
            try:
                result = json.loads(result_path.read_text()) if result_path.exists() else {}
            except (OSError, ValueError):
                result = {}
            lines = incident_result_lines(job, result)
            publish("analysis", f"🤖 AI 異常分析｜{dt.datetime.fromtimestamp(job['created'], TZ):%Y-%m-%d %H:%M}",
                    lines, state, brief=analysis_brief(job, result, lines))
            request_path.unlink(missing_ok=True)
            del jobs[job_id]
    if pending_future is not None and pending_future[1].done():
        job_id, future = pending_future
        pending_future = None
        if job_id in jobs:
            job = jobs[job_id]
            try:
                facts = future.result()
            except Exception:
                facts = {"alerts": job["alerts"], "unavailable": ["事件證據採集"]}
            if not analysis_needed(job, facts, current):
                state["incident_history"] = [row for row in state.get("incident_history", []) if row.get("id") != job_id]
                del jobs[job_id]
                print("AI analysis skipped: service healthy without supporting fault evidence", flush=True)
                return None
            path = AI_REQUESTS / f"request-{job_id}.json"
            result_path = AI_RESULTS / f"result-{job_id}.json"
            if not path.exists() and not result_path.exists():
                try:
                    write_json(path, {"kind": "incident-analysis", "facts": facts, "expires": job["created"] + INCIDENT_TTL})
                except OSError:
                    publish("analysis", "🤖 AI 異常分析（無法排程）", incident_result_lines(job, {}), state)
                    del jobs[job_id]
            job["requested"] = True
    if pending_future is None:
        for job_id, job in jobs.items():
            path = AI_REQUESTS / f"request-{job_id}.json"
            if path.exists():
                job["requested"] = True
            if not job["requested"] and now - job["created"] >= 120:
                pending_future = (job_id, executor.submit(incident_evidence, job, current))
                break
    return pending_future


def ai_usage_summary():
    path = Path("/inventory/ai_usage.json")
    try:
        report = json.loads(path.read_text())
        if time.time() - report["time"] > 900:
            raise ValueError("AI usage inventory stale")
    except (OSError, ValueError, KeyError):
        return ["AI 用量資料暫時無法取得"], {}
    lines, facts = [], {}
    for service, data in sorted(report["services"].items()):
        usage = data["periods"]["24h"]
        tokens = usage["tokens"]
        if not data["up"]:
            status = "資料來源異常，以下為已取得紀錄"
        elif not usage["operations"]:
            status = "無用量紀錄"
        elif usage["measured"] != usage["operations"] or usage["partial"]:
            status = "部分用量未知"
        else:
            status = "已記錄"
        def fmt_token(key):
            value = tokens.get(key)
            return f"{value:,}" if value is not None else "未知"
        unit = "OCR 嘗試" if service.startswith("tutoring-") else "AI 呼叫"
        lines.append(f"• {service}｜{unit} {usage['operations']} 次，失敗 {usage['failed']} 次（{status}）")
        lines.append(f"  Input {fmt_token('input_tokens')} · Cached {fmt_token('cached_input_tokens')} · Output {fmt_token('output_tokens')} · 合計 {fmt_token('total_tokens')}")
        if tokens.get("reasoning_output_tokens") is not None:
            lines.append(f"  已知 Reasoning Output {fmt_token('reasoning_output_tokens')}")
        if service == "evshary-monitor":
            for feature, title in (("daily-summary", "每日摘要"), ("incident-analysis", "異常分析")):
                detail = usage.get("features", {}).get(feature)
                if detail is not None:
                    total = detail["tokens"].get("total_tokens")
                    value = f"{total:,}" if total is not None else "未知"
                    lines.append(f"  {title}：{detail['operations']} 次 · {value} Tokens")
        facts[service] = {"up": data["up"], **usage}
    return lines, facts


def daily(current):
    running = sum(c["state"] == "running" for c in current["containers"].values())
    unhealthy = sum(c.get("health") == "unhealthy" and not is_test_service(name)
                    for name, c in current["containers"].items())
    failed = len(current["failed"])
    ssh = ssh_summary()
    ssh_failed = count(SSH, FAILED, "24h")
    crowdsec = len(current["crowdsec"]) if current["crowdsec"] is not None else None
    audit = count('{source="audit"}', 'evshary_(identity|ssh|privilege|persistence)', "24h")
    journal_errors = count(JOURNAL, ERROR, "24h", "service")
    docker_errors = count(DOCKER, ERROR, "24h", "service")
    http_pipeline = " |~ " + json.dumps(HTTP_5XX)
    http_errors = loki(f'sum by(service)(count_over_time({DOCKER}{http_pipeline} [24h]))')
    log_counts = loki(f"sum by(service)(count_over_time({DOCKER}[24h]))")
    error_lines, error_facts = error_section([
        ("Ubuntu 錯誤相關日誌", "journal", journal_errors, " |~ " + json.dumps(ERROR)),
        ("Docker 錯誤相關日誌", "docker", docker_errors, " |~ " + json.dumps(ERROR)),
        ("HTTP 5xx 回應", "docker", http_errors, http_pipeline),
    ], current)
    coverage = number(prom('count_over_time(up{job="node"}[24h])*15/3600'))
    cpu = number(prom('100*(1-sum(rate(node_cpu_seconds_total{mode="idle"}[24h]))/sum(rate(node_cpu_seconds_total[24h])))'))
    ram = number(prom('100*(1-node_memory_MemAvailable_bytes/node_memory_MemTotal_bytes)'))
    disk = number(prom('100*(1-node_filesystem_avail_bytes{mountpoint="/"}/node_filesystem_size_bytes{mountpoint="/"})'))
    temperature = number(prom('max(max_over_time(node_hwmon_temp_celsius{chip=~"platform_coretemp.*"}[24h]))'))
    energy = {}
    power = {}
    for domain in ["package", "psys"]:
        metric = f'node_rapl_{domain}_joules_total{{path!~".*mmio.*"}}'
        energy[domain] = number(prom(f'sum(increase({metric}[24h])) / 3600000'))
        power[domain] = number(prom(f"sum(rate({metric}[5m]))"))
    groups = service_summary(current, log_counts, docker_errors)
    recent_alerts = alert_summary()
    routines = routine_summary(current)
    ai_lines, ai_facts = ai_usage_summary()

    def value(n, suffix="", precision=1):
        return f"{n:.{precision}f}{suffix}" if n is not None else "無資料"

    lines = [
        "🛡️ 安全與系統",
        f"• CrowdSec {crowdsec if crowdsec is not None else '無資料'} 則 · auditd {'運行中' if current['auditd'] else '未啟用'}",
        "• " + ssh[0],
        *ssh[1:],
        f"• SSH 失敗相關 {ssh_failed} 筆 · 稽核事件 {audit} 筆",
        f"• 待更新套件 {current.get('pending_updates', '無資料')} 個（security {current.get('security_updates', '無資料')} 個）",
        "",
        "🧩 服務狀態",
        f"• systemd 運行 {len(current['services'])} 個 · 失敗 {failed} 個",
        f"• Docker 運行 {running}/{len(current['containers'])} · 不健康 {unhealthy} 個",
        *groups,
        "",
        "🔎 錯誤詳情",
        *error_lines,
        "",
        "⚡ 資源與功耗",
        f"• CPU 平均 {value(cpu, '%')} · 最高溫 {value(temperature, '°C')}",
        f"• RAM {value(ram, '%')} · 根磁碟 {value(disk, '%')}",
        f"• 平台 RAPL {value(energy['psys'], ' kWh', 4)} · 近 5 分鐘 {value(power['psys'], ' W')}",
        f"• CPU Package {value(energy['package'], ' kWh', 4)} · 近 5 分鐘 {value(power['package'], ' W')}",
    ]
    battery = prom('node_power_supply_capacity{power_supply=~"BAT.*"}')
    if battery:
        mains = number(prom('node_power_supply_online{power_supply="ACAD"}'))
        lines.append(f"• 電池 {fmt(battery, '%')} · 外接電源 {'已連接' if mains else '未連接' if mains is not None else '無資料'}")
    top = prom('avg_over_time(monitor_container_cpu_percent{name!~"evshary-monitor-.*"}[24h])')
    current_names = current["containers"]
    top = sorted([item for item in top if item["metric"].get("name") in current_names
                  and current_names[item["metric"]["name"]]["state"] == "running"],
                 key=lambda row: float(row["value"][1]), reverse=True)[:3]
    if top:
        lines.append("• 目前運行容器 CPU 用量最高")
        lines.extend(f"  {item['metric']['name']} {float(item['value'][1]):.1f}%（單核心）" for item in top)
    lines.extend(["", "🤖 AI Token 用量（過去 24 小時）", *ai_lines])
    test_events = test_activity()
    if test_events:
        routines.append(f"  E2E 測試容器活動 {test_events} 筆，詳見本機 activity 紀錄")
    lines.extend(["", "🔔 異常與定期活動", *recent_alerts, *routines, "",
                  f"🗓️ 主機監控涵蓋 {value(coverage, ' 小時')}／24 小時；RAPL 計量範圍可能重疊。"])
    totals = {
        "systemd_failed": failed, "containers_running": running, "containers_unhealthy": unhealthy,
        "crowdsec_alerts": crowdsec, "ssh_summary": ssh[0], "ssh_failed_records": ssh_failed,
        "auditd_active": current["auditd"], "audit_records": audit,
        "journal_error_matches": int(number(journal_errors) or 0),
        "docker_error_matches": int(number(docker_errors) or 0),
        "http_5xx": int(number(http_errors) or 0),
        "http_5xx_test": sum(int(float(item["value"][1])) for item in http_errors
                             if is_test_service(item["metric"].get("service", ""))),
        "cpu_percent_avg": cpu, "ram_percent": ram, "disk_percent": disk,
        "max_cpu_temperature": temperature, "platform_kwh": energy["psys"],
        "platform_recent_watts": power["psys"], "coverage_hours": coverage,
        "groups": groups, "error_samples": error_facts,
        "alert_summary": recent_alerts[0], "ai_usage": ai_facts,
    }
    fallback = [
        f"服務運行 {running} 個，systemd 失敗 {failed} 個、容器不健康 {unhealthy} 個。",
        f"CrowdSec 告警 {crowdsec if crowdsec is not None else '無資料'} 則；SSH 失敗相關 {ssh_failed} 筆、HTTP 5xx {totals['http_5xx']} 筆。",
        f"CPU 平均 {value(cpu, '%')}，平台近 5 分鐘平均功率 {value(power['psys'], ' W')}。詳情見下方。",
    ]
    return {"lines": lines, "facts": totals, "fallback": fallback, "test_events": test_events}


def ai_summary_enabled():
    return os.getenv("AI_SUMMARY_ENABLED", "true").lower() in {"true", "1", "yes"}


def write_json(path, data):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, ensure_ascii=False))
    temp.replace(path)


def daily_brief(draft, current):
    facts = draft["facts"]
    issues = list(draft.get("active_alerts", []))
    checks = current.get("probes", {})
    if not checks:
        issues.append("入口探測資料缺失")
    elif any(result != "ok" for result in checks.values()):
        issues.extend(f"{display_name(name)}探測未通過" for name, result in checks.items() if result != "ok")
    sync = current.get("mywiki_sync", {})
    sync_issues = [f"{name} {SYNC_STATUS.get(status, '狀態未知')}" for name, status in sync.items()
                   if status not in {"ok", "pending", "syncing"}]
    if sync_issues:
        issues.append("MyWiki｜" + " · ".join(sync_issues))
    if facts["systemd_failed"]:
        issues.append(f"{facts['systemd_failed']} 個系統服務失敗")
    if facts["containers_unhealthy"]:
        issues.append(f"{facts['containers_unhealthy']} 個容器未通過健康檢查")
    if facts["crowdsec_alerts"] is None or not facts["auditd_active"]:
        issues.append("安全監控資料不完整")
    elif facts["crowdsec_alerts"]:
        issues.append(f"安全告警 {facts['crowdsec_alerts']} 則")
    if facts["coverage_hours"] is None or facts["coverage_hours"] < 23:
        issues.append("過去一天的主機監控資料不完整")
    failures = facts["http_5xx"] - facts["http_5xx_test"]
    if failures:
        issues.append(f"非測試 HTTP 5xx 回應 {failures} 筆")
    if any(run["status"] == "failed" and run["start"] >= draft["created"] - 86400
           for run in current.get("backup_runs", [])):
        issues.append("課輔備份或服務恢復曾失敗")
    lines = [draft["title"], "⚠️ 待確認" if issues else "🟢 目前沒有待處理的異常"]
    lines.extend("• " + str(item) for item in dict.fromkeys(issues[:5]))
    if len(issues) > 5:
        lines.append("其餘項目見本機報告。")
    if checks:
        lines.append(f"入口與 Tunnel｜{sum(v == 'ok' for v in checks.values())}/{len(checks)} 項通過")
        video = [label for name, label in VIDEO_SERVICES.items() if name in checks]
        if video:
            lines.append("影片服務｜" + " · ".join(video))
    if "knowledge-entry" in checks:
        entry = "正常" if checks["knowledge-entry"] == "ok" else "待確認"
        status = "待確認" if sync_issues or not sync else "已同步" if all(s == "ok" for s in sync.values()) else "同步中"
        lines.append(f"知識工作室｜登入入口{entry} · MyWiki {status}")
    backups = []
    for service, stamp in current.get("backup_successes", {}).items():
        value = dt.datetime.fromtimestamp(stamp, TZ).strftime("%m/%d %H:%M") if stamp else "待確認"
        backups.append(f"{'services' if service == 'evshary-services' else service} {value}")
    if backups:
        lines.append("上次備份｜" + " · ".join(backups))
    activity = Counter("測試" if is_test_service(run["project"]) else "部署"
                       for run in current.get("deployment_runs", []) if run["status"] == "success")
    if activity or draft.get("test_events"):
        lines.append(f"例行活動｜部署 {activity['部署']} 次 · 測試部署 {activity['測試']} 次 · 測試容器事件 {draft.get('test_events', 0)} 筆")
    values = [f"{title} {facts[key]:.1f}{unit}" for title, key, unit in (
        ("CPU 平均", "cpu_percent_avg", "%"), ("最高溫", "max_cpu_temperature", "°C"),
        ("記憶體", "ram_percent", "%"), ("磁碟", "disk_percent", "%")) if facts[key] is not None]
    if values:
        lines.append(" · ".join(values))
    usage = facts["ai_usage"]
    if usage:
        totals = [(name, row["tokens"]["total_tokens"]) for name, row in usage.items() if row["operations"]]
        total = sum(value or 0 for _, value in totals)
        incomplete = any(not row["up"] or row["partial"] or row["measured"] < row["operations"] for row in usage.values())
        lines.append(f"AI 用量｜{total:,} tokens" + ("（部分資料缺失）" if incomplete else ""))
        if total:
            labels = {"evshary-monitor": "監控", "evshary-news": "新聞", "evshary-study": "學習",
                      "tutoring-production": "課輔", "tutoring-development": "課輔開發"}
            lines.append(" · ".join(f"{labels.get(name, name)} {value:,}" for name, value in totals if value))
    else:
        lines.append("AI 用量｜資料暫時無法取得")
    return "\n".join(lines)


def prepare_report(current, now, active_alerts=()):
    draft = daily(current)
    job_id = now.strftime("%Y%m%d-%H%M%S-%f")
    draft.update({"id": job_id, "date": str(now.date()), "created": time.time(),
                  "title": f"📋 伺服器每日報告｜{now:%Y-%m-%d %H:%M}"})
    facts = draft["facts"]
    noteworthy = (active_alerts or facts["systemd_failed"] or facts["containers_unhealthy"]
                  or facts["crowdsec_alerts"] or facts["http_5xx"] - facts["http_5xx_test"] >= 5
                  or any(run["status"] == "failed" and run["start"] >= now.timestamp() - 86400
                         for run in current.get("backup_runs", [])))
    draft["active_alerts"] = list(active_alerts)
    draft["brief"] = daily_brief(draft, current)
    draft["ai_requested"] = bool(ai_summary_enabled() and noteworthy)
    if draft["ai_requested"]:
        AI_REQUESTS.mkdir(exist_ok=True)
        facts = {**facts, "active_alerts": [redact(line, 120) for line in active_alerts[:8]]}
        # The daily summary needs totals, not the full input/output breakdown for every service.
        facts["ai_usage"] = {name: {"total_tokens": usage["tokens"]["total_tokens"], "failed": usage["failed"]}
                             for name, usage in facts["ai_usage"].items() if usage["operations"] or not usage["up"]}
        write_json(AI_REQUESTS / f"request-{job_id}.json",
                   {"facts": facts, "expires": time.time() + 180})
    return draft


def finish_report(draft):
    result_path = AI_RESULTS / f"result-{draft['id']}.json"
    if draft.get("ai_requested", ai_summary_enabled()) and not result_path.exists() and time.time() - draft["created"] < 180:
        return None
    summary = draft["fallback"]
    heading = "📌 摘要（規則）"
    if result_path.exists():
        try:
            candidate = json.loads(result_path.read_text()).get("summary", [])
            if candidate:
                summary = [redact(line, 160) for line in candidate[:4]]
                heading = "✨ AI 摘要"
        except (ValueError, OSError, TypeError):
            pass
    (AI_REQUESTS / f"request-{draft['id']}.json").unlink(missing_ok=True)
    return [heading, *("• " + line for line in summary), "", *draft["lines"]]


def run_check(state, alerts, name, operation):
    # Commit only successful checks. Keep the error map shared across checks.
    errors = state.setdefault("health_errors", {})
    working = deepcopy(state)
    try:
        result = operation(working)
    except Exception as exc:
        detail = type(exc).__name__
        if errors.get(name) != detail:
            alerts.append(Alert(f"監控採集異常：{name} ({detail})", "collection", name,
                                boot_group="監控與服務初始化"))
        errors[name] = detail
        return None
    working["health_errors"] = errors
    # A successful check may remove keys, e.g. a recovered Wi-Fi outage or a log page cursor.
    state.clear()
    state.update(working)
    errors.pop(name, None)
    return result


def main():
    OUT.mkdir(exist_ok=True)
    if "--test-notification" in sys.argv:
        try:
            sent = telegram("evshary-monitor Telegram 測試通知")
        except Exception as exc:
            raise SystemExit(f"Telegram delivery failed ({type(exc).__name__})") from None
        if not sent:
            raise SystemExit("Telegram credentials are missing")
        print("Telegram notification delivered")
        return
    if "--preview" in sys.argv:
        draft = prepare_report(inventory(), dt.datetime.now(TZ))
        while (lines := finish_report(draft)) is None:
            time.sleep(3)
        path = OUT / "preview-daily.txt"
        path.write_text(draft["title"] + "\n" + "\n".join(lines) + "\n")
        print(f"Report preview saved to {path}")
        return
    state = state_load()
    executor = ThreadPoolExecutor(max_workers=1)
    draft_future = None
    incident_executor = ThreadPoolExecutor(max_workers=1)
    incident_future = None
    while True:
        now = dt.datetime.now(TZ)
        boot = read_boot()
        begin_boot(state, boot)
        alerts = []
        errors = state.setdefault("health_errors", {})
        current = None

        def check(name, operation):
            return run_check(state, alerts, name, operation)

        def inventory_check(working):
            current = inventory()
            changes = check_inventory(current, working.get("inventory"))
            changes += service_alerts(current, working)
            changes += crowdsec_alerts(current, working)
            if current["crowdsec"] is None and not working.get("crowdsec_unavailable"):
                changes.append("CrowdSec 安全事件暫時無法讀取")
            working["crowdsec_unavailable"] = current["crowdsec"] is None
            if not current.get("auditd") and not working.get("auditd_unavailable"):
                changes.append("auditd 系統安全稽核未運行")
            working["auditd_unavailable"] = not current.get("auditd")
            working["inventory"] = current
            return current, changes

        if result := check("主機與 CrowdSec", inventory_check):
            current, changes = result
            alerts.extend(changes)
        for name, operation in log_checks():
            alerts.extend(check(name, operation) or [])
        alerts.extend(metric_alerts(state))

        def heartbeat(working):
            missing = count(JOURNAL, "evshary-monitor host collection heartbeat", "5m") == 0
            previous = working.get("journal_missing")
            working["journal_missing"] = missing
            return ["5 分鐘未收到 Ubuntu 採集心跳"] if missing and not previous else []

        alerts.extend(check("Ubuntu 日誌心跳", heartbeat) or [])
        session = state.get("boot_session")
        if session:
            alerts = defer_boot_alerts(session, alerts)
        else:
            alerts.extend(repeated_restart_alerts(state, alerts, now.timestamp()))
        alerts = network_alerts(state, alerts, now.timestamp())
        alerts, routine = separate_test_events(alerts)
        if routine:
            publish("activity", f"測試容器活動 {now:%Y-%m-%d %H:%M}", routine, state)
        if alerts:
            publish("alert", f"⚠️ 伺服器異常 {now:%Y-%m-%d %H:%M}", alerts, state,
                    brief=alert_brief(alerts, current, now))
        if session and boot["uptime"] >= GRACE_SECONDS:
            lines, faults = boot_health_report(session, state, current)
            publish("boot", f"🔄 主機開機健康報告｜{now:%Y-%m-%d %H:%M}", lines, state)
            state.pop("boot_session", None)
            reserve_incident(state, list(dict.fromkeys(alerts + faults)), now)
        elif not session:
            reserve_incident(state, alerts, now)
        if not state.get("boot_session"):
            incident_future = advance_incidents(state, incident_executor, incident_future, current or state.get("inventory"))
        if current is not None and draft_future is None and not state.get("daily_draft") and (
            "--report-now" in sys.argv or (
                now.hour >= int(os.getenv("REPORT_HOUR", "9")) and state.get("report_date") != str(now.date())
            )
        ):
            active = [*state.get("metric_active", []),
                      *(f"{service} {reason}" for service, reason in state.get("overdue_backups", {}).items()),
                      *(f"採集異常｜{name}" for name in state.get("health_errors", {}))]
            if state.get("dictionary_issues"):
                active.append("學習字典工作待確認")
            active.extend(f"服務探測失敗 {name}" for name, failures in state.get("probe_failures", {}).items() if failures >= 3)
            draft_future = executor.submit(prepare_report, current, now, active)
        if draft_future is not None and draft_future.done():
            try:
                state["daily_draft"] = draft_future.result()
                errors.pop("每日報告", None)
            except Exception as exc:
                detail = type(exc).__name__
                if errors.get("每日報告") != detail:
                    publish("alert", "每日報告產生異常", [detail], state)
                errors["每日報告"] = detail
            draft_future = None
        if draft := state.get("daily_draft"):
            if (lines := finish_report(draft)) is not None:
                brief = draft.get("brief")
                if brief and lines[0] == "✨ AI 摘要":
                    brief += "\nAI 重點｜" + lines[1].removeprefix("• ")
                publish("daily", draft["title"], lines, state, brief=brief)
                state["report_date"] = draft["date"]
                state.pop("daily_draft")
        state_save(state)
        write_json(OUT / "heartbeat.json", {"time": time.time()})
        flush(state)
        for path in OUT.glob("*.txt"):
            if path.name not in state.get("pending", []) and time.time() - path.stat().st_mtime > 30 * 86400:
                path.unlink()
        if "--report-now" in sys.argv and not state.get("daily_draft") and draft_future is None:
            executor.shutdown(wait=False)
            if errors.get("每日報告"):
                raise SystemExit("Daily report generation failed")
            return
        time.sleep(5 if "--report-now" in sys.argv else 60)


if __name__ == "__main__":
    main()
