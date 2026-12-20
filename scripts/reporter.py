"""Daily reports and actionable alerts from Loki, Prometheus and host inventory."""
from collections import Counter
import datetime as dt
import json
import ipaddress
import math
import os
from pathlib import Path
import re
import sys
import time
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

OUT = Path("/reports")
STATE = OUT / "state.json"
try:
    TZ = ZoneInfo(os.getenv("TZ", "Asia/Taipei"))
except ZoneInfoNotFoundError:
    TZ = dt.timezone(dt.timedelta(hours=8))


def request(url, params=None, payload=None):
    if params:
        url += "?" + urlencode(params)
    data = json.dumps(payload).encode() if payload is not None else None
    req = Request(url, data=data, headers={"Content-Type": "application/json"})
    with urlopen(req, timeout=30) as response:
        return json.load(response)


def query(base, path, expression):
    result = request(base + path, {"query": expression})
    if result.get("status") != "success":
        raise RuntimeError("query failed")
    return result["data"]["result"]


def prom(expression):
    return query("http://prometheus:9090", "/api/v1/query", expression)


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


def telegram(message):
    token = os.getenv("TELEGRAM_BOT_TOKEN", "")
    chat = os.getenv("TELEGRAM_CHAT_ID", "")
    if not token or not chat:
        return False
    # Token stays in the request URL; avoid logging URL-bearing exceptions.
    for start in range(0, len(message), 3500):
        response = request(f"https://api.telegram.org/bot{token}/sendMessage",
                           payload={"chat_id": chat, "text": message[start:start + 3500]})
        if not response.get("ok"):
            raise RuntimeError("Telegram rejected the notification")
    return True


def telegram_alerts_enabled():
    return os.getenv("TELEGRAM_ALERTS_ENABLED", "true").strip().lower() in {"1", "true", "yes"}


def publish(kind, title, lines, state):
    now = dt.datetime.now(TZ)
    body = title + "\n" + "\n".join(lines)
    stamp = now.strftime("%Y-%m-%d_%H%M%S_%f")
    path = OUT / f"{kind}-{stamp}.txt"
    path.write_text(body + "\n")
    print(json.dumps({"kind": kind, "text": body}, ensure_ascii=False), flush=True)
    if kind != "alert" or telegram_alerts_enabled():
        state.setdefault("pending", []).append(path.name)


def flush(state):
    if not os.getenv("TELEGRAM_BOT_TOKEN") or not os.getenv("TELEGRAM_CHAT_ID"):
        state["pending"] = []
        return
    for filename in list(state.get("pending", [])):
        if filename.startswith("alert-") and not telegram_alerts_enabled():
            state["pending"].remove(filename)
            state_save(state)
            continue
        try:
            telegram((OUT / filename).read_text())
        except Exception as exc:
            print(f"Telegram delivery failed ({type(exc).__name__}); will retry", flush=True)
            break
        state["pending"].remove(filename)
        state_save(state)


def inventory():
    result = json.loads(Path("/inventory/host.json").read_text())
    if time.time() - result["time"] > 180:
        raise RuntimeError("host inventory stale")
    return result


def routine_services():
    return {name.strip() for name in os.getenv(
        "ROUTINE_SYSTEMD_SERVICES",
        "user:snap.firmware-updater.firmware-notifier.service,anacron.service,systemd-hostnamed.service",
    ).split(",") if name.strip()}


def routine_summary(current):
    lines = []
    for service in sorted(routine_services()):
        unit = re.escape(service.removeprefix("user:"))
        starts = count(JOURNAL, r"Started " + unit, "24h")
        failures = count(JOURNAL, r"(Failed to start " + unit + "|" + unit + r": Failed with result)", "24h")
        state = "失敗" if service in current["failed"] else "正常"
        lines.append(f"  {service.removeprefix('user:')}：啟動 {starts} 次，失敗紀錄 {failures} 筆，目前 {state}")
    return lines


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
        for name, container in current["containers"].items():
            old = previous["containers"].get(name)
            if old is None:
                alerts.append(f"新增容器 {name} ({container['state']})")
            elif old["state"] != container["state"] or old["ports"] != container["ports"]:
                alerts.append(f"容器狀態或 Port 異動 {name} ({container['state']})")
            if old and old.get("started") and container.get("started") != old["started"] and container["state"] == "running":
                alerts.append(f"容器重新啟動 {name}")
            if container.get("health") == "unhealthy" and (not old or old.get("health") != "unhealthy"):
                alerts.append(f"容器健康檢查失敗 {name}")
        for name in previous["containers"].keys() - current["containers"].keys():
            if not re.match(r"^[a-f0-9]+_evshary-monitor-", name):
                alerts.append(f"容器移除 {name}")
        for name in current["hashes"].keys() | previous["hashes"].keys():
            if current["hashes"].get(name) != previous["hashes"].get(name):
                alerts.append(f"重要設定異動 {name}")
        for name in set(current["failed"]) - set(previous["failed"]):
            alerts.append(f"systemd 服務失敗 {name}")
    return alerts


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


def recent_log_alerts(state):
    alerts = []
    since = time.time() - 180
    start = int(since * 1e9)
    end = int(time.time() * 1e9)
    expression = SSH + " |~ " + json.dumps(ACCEPTED)
    data = request("http://loki:3100/loki/api/v1/query_range",
                   {"query": expression, "start": start, "end": end, "limit": 500})
    seen = state.setdefault("ssh_seen", {})
    seen = {key: value for key, value in seen.items() if value >= since - 60}
    for stream in data["data"]["result"]:
        for timestamp, line in stream["values"]:
            match = re.search(SSH_SUCCESS, line)
            if match and timestamp not in seen:
                method, user, address = match.groups()
                if not trusted_ssh(method, user, address):
                    alerts.append(f"SSH 登入成功，帳號 {user}，來源 {address}，驗證 {method}")
                seen[timestamp] = int(timestamp) / 1e9
    state["ssh_seen"] = seen
    failures = count(SSH, FAILED, "5m")
    if failures >= 10 and not state.get("ssh_burst"):
        alerts.append(f"SSH 5 分鐘內登入失敗 {failures} 次")
    state["ssh_burst"] = failures >= 10
    checks = {
        "偵測到 auditd 安全設定異動": ('{source="audit"}', r'evshary_(identity|ssh|privilege|persistence)', 1),
        "Ubuntu OOM 記錄": (JOURNAL, r'(?i)out of memory|oom-kill|killed process [0-9]+', 1),
        "Docker 錯誤突增": (DOCKER, ERROR, 20),
    }
    active = []
    for name, (selector, pattern, threshold) in checks.items():
        events = count(selector, pattern, "5m")
        if events >= threshold:
            active.append(name)
            if name not in state.get("log_active", []):
                alerts.append(f"{name}（5 分鐘 {events} 筆）")
    state["log_active"] = active
    return alerts


def metric_alerts(state):
    alerts = []
    checks = {
        "CPU 使用率持續偏高": '100 * (1 - sum(rate(node_cpu_seconds_total{mode="idle"}[5m])) / sum(rate(node_cpu_seconds_total[5m]))) > 90',
        "RAM 使用率超過 90%": '100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes) > 90',
        "根磁碟使用率超過 90%": '100 * (1 - node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"}) > 90',
        "監控採集目標離線": 'up{job=~"node|loki|vector"} == 0',
        "容器資源資料過期": 'time() - node_textfile_mtime_seconds{file=~".*containers.prom"} > 180',
        "CPU 溫度超過 90°C": 'max(node_hwmon_temp_celsius{chip=~"platform_coretemp.*"}) > 90',
    }
    power_limit = os.getenv("POWER_ALERT_WATTS", "")
    if power_limit:
        checks["平台功耗持續偏高"] = f"sum(rate(node_rapl_psys_joules_total[5m])) > {float(power_limit)}"
    active = []
    for label, expression in checks.items():
        result = prom(expression)
        if result:
            active.append(label)
            if label not in state.get("metric_active", []):
                alerts.append(label)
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
            if group in groups:
                groups[group][field] += int(float(item["value"][1]))
    return [
        f"  {group}：運行 {stats['running']} 個，日誌 {stats['logs']} 筆，"
        f"錯誤相關 {stats['errors']} 筆，健康檢查失敗 {stats['unhealthy']} 個"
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
    lines = [f"最近 24 小時本機告警 {len(reports)} 則"]
    for message, repeats in events.most_common(10):
        lines.append(f"  {message[:250]}" + (f"（{repeats} 次）" if repeats > 1 else ""))
    if len(events) > 10:
        lines.append(f"  其餘 {len(events) - 10} 類事件可查閱本機告警紀錄")
    return lines


def daily(current):
    lines = [
        "主機指標涵蓋時間約 " + fmt(prom('count_over_time(up{job="node"}[24h])*15/3600'), " 小時"),
        f"Ubuntu 服務運行 {len(current['services'])} 個；失敗 {len(current['failed'])} 個",
        f"Docker 運行 {sum(c['state'] == 'running' for c in current['containers'].values())}/{len(current['containers'])}",
        f"容器健康檢查失敗 {sum(c.get('health') == 'unhealthy' for c in current['containers'].values())} 個",
        f"APT 待更新套件 {current.get('pending_updates', '無資料')} 個（依本機快取）",
        f"其中 security repository 更新 {current.get('security_updates', '無資料')} 個",
        *ssh_summary(),
        f"SSH 失敗/無效帳號相關紀錄 {count(SSH, FAILED, '24h')} 筆",
        f"Ubuntu Error/Fatal 相關紀錄 {count(JOURNAL, ERROR, '24h')} 筆",
        f"Docker Error/Fatal 相關紀錄 {count(DOCKER, ERROR, '24h')} 筆",
        f"CrowdSec 告警 {len(current['crowdsec']) if current['crowdsec'] is not None else '無資料'} 筆",
        f"稽核安全設定異動紀錄 {count('{source="audit"}', 'evshary_(identity|ssh|privilege|persistence)', '24h')} 筆",
        f"auditd {'運行中' if current['auditd'] else '尚未啟用'}",
        "CPU 平均使用率 " + fmt(prom('100*(1-sum(rate(node_cpu_seconds_total{mode="idle"}[24h]))/sum(rate(node_cpu_seconds_total[24h])))'), "%"),
        "RAM 目前使用率 " + fmt(prom('100*(1-node_memory_MemAvailable_bytes/node_memory_MemTotal_bytes)'), "%"),
        "根磁碟使用率 " + fmt(prom('100*(1-node_filesystem_avail_bytes{mountpoint="/"}/node_filesystem_size_bytes{mountpoint="/"})'), "%"),
    ]
    for domain in ["package", "psys"]:
        # RAPL package and platform domains overlap; report separately.
        metric = f'node_rapl_{domain}_joules_total{{path!~".*mmio.*"}}'
        expr = f'sum(increase({metric}[24h])) / 3600000'
        energy = prom(expr)
        lines.append(f"RAPL {domain} 24h 能源 " + fmt(energy, " kWh", 4))
        lines.append(f"RAPL {domain} 目前平均功率 " + fmt(prom(f"sum(rate({metric}[5m]))"), " W"))
    http_errors = loki('sum(count_over_time(' + DOCKER + ' | json | http_status >= 500 | __error__="" [24h]))')
    lines.append(f"HTTP 5xx 回應 {int(number(http_errors) or 0)} 筆（已解析 access log）")
    battery = prom('node_power_supply_capacity{power_supply=~"BAT.*"}')
    if battery:
        lines.append("電池電量 " + fmt(battery, "%"))
        mains = prom('node_power_supply_online{power_supply="ACAD"}')
        if mains:
            lines.append("外接電源 " + ("已連接" if number(mains) else "未連接"))
    lines.append("CPU 最高溫度 " + fmt(prom('max(max_over_time(node_hwmon_temp_celsius{chip=~"platform_coretemp.*"}[24h]))'), " °C"))
    top = prom('topk(5, avg_over_time(monitor_container_cpu_percent{name!~"evshary-monitor-.*"}[24h]))')
    if top:
        lines.append("CPU 使用最高的容器：")
        lines += [f"  {item['metric'].get('name', '?')}: {float(item['value'][1]):.1f}% (核心)" for item in top]
    top_errors = count(DOCKER, ERROR, "24h", "service")
    log_counts = loki(f"sum by(service)(count_over_time({DOCKER}[24h]))")
    lines.extend(alert_summary())
    lines.append("定期 systemd 服務（最近 24 小時）：")
    lines.extend(routine_summary(current))
    lines.append("服務分組（最近 24 小時）：")
    lines.extend(service_summary(current, log_counts, top_errors))
    for item in sorted(top_errors, key=lambda x: float(x["value"][1]), reverse=True)[:5]:
        lines.append(f"  {item['metric'].get('service', '?')} 錯誤相關紀錄 {int(float(item['value'][1]))} 筆")
    lines.append("數值僅涵蓋已收集的監控時間；RAPL 區域可能重疊。")
    return lines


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
    state = state_load()
    while True:
        now = dt.datetime.now(TZ)
        try:
            current = inventory()
            alerts = check_inventory(current, state.get("inventory"))
            alerts += recent_log_alerts(state)
            alerts += metric_alerts(state)
            alerts += crowdsec_alerts(current, state)
            if current["crowdsec"] is None and not state.get("crowdsec_unavailable"):
                alerts.append("CrowdSec 安全事件暫時無法讀取")
            state["crowdsec_unavailable"] = current["crowdsec"] is None
            heartbeat_missing = count(JOURNAL, "evshary-monitor host collection heartbeat", "5m") == 0
            if heartbeat_missing and not state.get("journal_missing"):
                alerts.append("5 分鐘未收到 Ubuntu 採集心跳")
            state["journal_missing"] = heartbeat_missing
            if alerts:
                publish("alert", f"⚠️ 伺服器異常 {now:%Y-%m-%d %H:%M}", alerts, state)
            state["inventory"] = current
            if "--report-now" in sys.argv or (
                now.hour >= int(os.getenv("REPORT_HOUR", "9")) and state.get("report_date") != str(now.date())
            ):
                publish("daily", f"伺服器每日報告 {now:%Y-%m-%d %H:%M}", daily(current), state)
                state["report_date"] = str(now.date())
            state["health_error"] = ""
            state_save(state)
        except Exception as exc:
            detail = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
            if state.get("health_error") != detail:
                publish("alert", "監控採集異常", [detail], state)
                state["health_error"] = detail
                state_save(state)
        flush(state)
        for path in OUT.glob("*.txt"):
            if path.name not in state.get("pending", []) and time.time() - path.stat().st_mtime > 30 * 86400:
                path.unlink()
        if "--report-now" in sys.argv:
            return
        time.sleep(60)


if __name__ == "__main__":
    main()
