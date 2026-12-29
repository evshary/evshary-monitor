#!/usr/bin/env python3
"""Collect host inventory using the unprivileged user's existing access."""
from datetime import datetime
import hashlib
import http.client
import ipaddress
import json
import os
import re
from pathlib import Path
import socket
import subprocess
import time
from urllib.parse import urlsplit

from boot_state import read_boot

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "runtime/inventory/host.json"


def run(*args):
    return subprocess.check_output(args, text=True, timeout=20, stderr=subprocess.PIPE)


def collect_container_stats():
    lines = []
    for line in run("docker", "stats", "--no-stream", "--format", "{{json .}}").splitlines():
        item = json.loads(line)
        name = json.dumps(item["Name"])
        cpu = float(item["CPUPerc"].rstrip("%"))
        memory = float(item["MemPerc"].rstrip("%"))
        lines += [f'monitor_container_cpu_percent{{name={name}}} {cpu}',
                  f'monitor_container_memory_percent{{name={name}}} {memory}']
    target = OUTPUT.parent / "containers.prom"
    temp = target.with_suffix(".tmp")
    temp.write_text("\n".join(lines) + "\n")
    temp.replace(target)


def collect_host_metrics():
    device, fstype = run("findmnt", "-no", "SOURCE,FSTYPE", "-T", "/").strip().split()
    stat = os.statvfs("/")
    labels = f'device={json.dumps(device)},device_error="",fstype={json.dumps(fstype)},mountpoint="/"'
    metrics = {
        "size_bytes": stat.f_frsize * stat.f_blocks,
        "avail_bytes": stat.f_frsize * stat.f_bavail,
        "free_bytes": stat.f_frsize * stat.f_bfree,
        "files": stat.f_files,
        "files_free": stat.f_ffree,
        "readonly": int(bool(stat.f_flag & os.ST_RDONLY)),
    }
    lines = [f"node_filesystem_{name}{{{labels}}} {number}" for name, number in metrics.items()]
    network_fields = ("receive_bytes", "receive_packets", "receive_errs", "receive_drop",
                      "receive_fifo", "receive_frame", "receive_compressed", "receive_multicast",
                      "transmit_bytes", "transmit_packets", "transmit_errs", "transmit_drop",
                      "transmit_fifo", "transmit_colls", "transmit_carrier", "transmit_compressed")
    for line in Path("/proc/net/dev").read_text().splitlines()[2:]:
        interface, values = line.split(":", 1)
        for field, number in zip(network_fields, values.split()):
            lines.append(f"node_network_{field}_total{{device={json.dumps(interface.strip())}}} {number}")
    target = OUTPUT.parent / "host.prom"
    temp = target.with_suffix(".tmp")
    temp.write_text("\n".join(lines) + "\n")
    temp.replace(target)


def news_worker(name, labels):
    return (re.fullmatch(r"evshary-news-fetch-[a-f0-9]{32}", name) is not None
            and labels.get("com.docker.compose.project") == "evshary-services"
            and labels.get("com.docker.compose.service") == "news-fetch"
            and labels.get("com.docker.compose.oneoff", "").lower() == "true")


def backup_stream(name, labels):
    return (re.fullmatch(r"tutoring-backup-stream-[a-f0-9]{32}", name) is not None
            and labels.get("com.evshary.backup.stream") == "tutoring")


def backup_runs():
    path = ROOT.parent / "tutoring_website/.runtime/backup-monitor.json"
    try:
        records = json.loads(path.read_text())["runs"]
        return [record for record in records if record["start"] >= time.time() - 7 * 86400
                and isinstance(record.get("id"), str) and record.get("status") in {"running", "success", "failed"}
                and isinstance(record.get("containers"), dict)]
    except FileNotFoundError:
        return []
    except (OSError, ValueError, KeyError, TypeError):
        # An unreadable maintenance record cannot justify suppressing alerts.
        return []


def backup_successes(runs):
    # The tutoring snapshot can be complete even if restarting a service failed.
    tutoring = max((row.get("snapshot_at", row.get("end", 0)) for row in runs
                    if row.get("snapshot_at") or row["status"] == "success"), default=0)
    try:
        output = run("journalctl", "--user", "-u", "evshary-services-backup.service",
                     "--since", "7 days ago", "--grep", "^Finished ", "--no-pager",
                     "-n", "1", "-o", "json", "--output-fields=__REALTIME_TIMESTAMP")
        services = int(json.loads(output)["__REALTIME_TIMESTAMP"]) / 1e6 if output.strip() else 0
    except subprocess.CalledProcessError as exc:
        services = 0 if exc.returncode == 1 and not exc.output else None
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
        services = None
    return {"課輔": tutoring, "evshary-services": services}


PROBES = {
    "tutoring-proxy-1": ("tutoring.evshary.com", "/health/ready", 80),
    "tutoring-development-gateway-1": ("dev-tutoring.evshary.com", "/", 80),
    "evshary-services-gateway-1": ("services.evshary.com", "/", 80),
    "tutoring-fixed-tunnel": ("", "/ready", 20241),
    "evshary-services-cloudflared-1": ("", "/ready", 20241),
}


def probe(name, address, route=None):
    host, path, port = PROBES[name]
    path = route or path
    connection = http.client.HTTPConnection(address, port, timeout=2)
    try:
        headers = {"Host": host, "X-Forwarded-Proto": "https"} if host else {}
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        if name == "tutoring-development-gateway-1":
            location = urlsplit(response.getheader("Location", ""))
            if response.status == 302 and not location.netloc and location.path == "/dev/access/":
                return "ok"
        elif name == "evshary-services-gateway-1":
            location = urlsplit(response.getheader("Location", ""))
            if (response.status == 302 and location.scheme == "https"
                    and location.hostname == "accounts.google.com" and location.path == "/o/oauth2/auth"):
                return "ok"
        elif response.status == 200:
            return "ok"
        return f"HTTP {response.status}"
    except (OSError, http.client.HTTPException, ValueError) as exc:
        return type(exc).__name__
    finally:
        connection.close()


def video_endpoint(port, path, content_type=None):
    connection = http.client.HTTPConnection("100.101.102.2", port, timeout=2)
    try:
        # Baserow returns a two-byte health response. Check media and indexes by headers only.
        connection.request("HEAD" if content_type else "GET", path)
        response = connection.getresponse()
        if response.status != 200:
            return f"{path} HTTP {response.status}"
        if not content_type:
            return "ok" if response.read(3) == b"OK" else "Baserow 健康回應異常"
        if response.getheader("Content-Type", "").split(";")[0] != content_type:
            return f"{path} 內容類型異常"
        if int(response.getheader("Content-Length", "0")) <= 0:
            return f"{path} 檔案為空"
        return "ok"
    except (OSError, http.client.HTTPException, ValueError) as exc:
        return f"{path} {type(exc).__name__}"
    finally:
        connection.close()


def video_probes(containers, services):
    baserow = "tzuchi-video-catalog-baserow-1"
    results = {baserow: "未運行"}
    if containers.get(baserow, {}).get("state") == "running":
        results[baserow] = video_endpoint(8090, "/api/_health/")
    for unit, port, path, content_type in (
            ("tzuchi-preview.service", 8091, "/episode.mp4", "video/mp4"),
            ("video-mkdocs.service", 8092, "/search/search_index.json", "application/json")):
        if "user:" + unit not in services:
            continue
        result = video_endpoint(port, "/", "text/html")
        results[unit] = video_endpoint(port, path, content_type) if result == "ok" else result
    return results


def service_probes(containers, services):
    results = {}
    gateway = "evshary-services-gateway-1"
    gateway_address = None
    for name in PROBES:
        row = containers.get(name)
        if not row or row["state"] != "running":
            results[name] = "未運行"
            continue
        try:
            if name == "tutoring-fixed-tunnel":
                address = "127.0.0.1"
            else:
                addresses = run("docker", "inspect", "-f",
                                "{{range .NetworkSettings.Networks}}{{println .IPAddress}}{{end}}", row["id"])
                address = str(ipaddress.IPv4Address(addresses.split()[0]))
            if name == gateway:
                gateway_address = address
            results[name] = probe(name, address)
        except (IndexError, KeyError, ValueError, OSError, subprocess.SubprocessError):
            results[name] = "無法取得容器位址"
    results["knowledge-entry"] = (probe(gateway, gateway_address, "/knowledge")
                                  if gateway_address else results[gateway])
    results.update(video_probes(containers, services))
    return results


def mywiki_sync():
    """Read only MEGA Desktop's Nautilus path status, without opening any notes."""
    root = Path.home() / "MEGA/MyWiki"
    endpoint = Path.home() / ".local/share/data/Mega Limited/MEGAsync/mega.socket"
    states = {b"0": "ok", b"1": "pending", b"2": "syncing", b"3": "ignored",
              b"4": "paused", b"9": "untracked", b"10": "error"}
    folders = {}
    for path in (root, *(root / name for name in ("Ideas", "Works", ".trash", "Clippings", "raw", "wiki"))):
        if not path.is_dir():
            folders[path.name] = "missing"
            continue
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(1)
                client.connect(str(endpoint))
                client.sendall(b"P:" + os.fsencode(path) + b"\x1c1")
                with client.makefile("rb") as stream:
                    code = stream.readline(16).strip()
            folders[path.name] = states.get(code, "unknown")
        except OSError:
            return {"MyWiki": "unavailable"}
    return folders


def dictionary_queue():
    # Read only aggregate counts. The worker expires running jobs after six minutes.
    query = """const {DatabaseSync} = require('node:sqlite');
const db = new DatabaseSync(process.env.STUDY_DB ?? '/data/study.sqlite', {readOnly:true});
const now = Date.now();
console.log(JSON.stringify(db.prepare(`SELECT
    count(*) FILTER (WHERE status = 'queued') AS queued,
    count(*) FILTER (WHERE status = 'queued' AND updated < ?) AS overdue,
    count(*) FILTER (WHERE status = 'running' AND updated < ?) AS stalled,
    count(*) FILTER (WHERE status = 'error' AND updated >= ?) AS failed
    FROM dictionary_jobs`).get(now - 900000, now - 360000, now - 900000)));
db.close();"""
    try:
        result = json.loads(run("docker", "exec", "evshary-services-study-1", "node", "-e", query))
        return {name: int(result[name]) for name in ("queued", "overdue", "stalled", "failed")}
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        return None


def deployment_runs():
    records = []
    for path in (ROOT / "runtime/deployments").glob("*.json"):
        try:
            if path.stat().st_size > 256 * 1024:
                continue
            row = json.loads(path.read_text())
            if (row["start"] >= time.time() - 86400 and row["status"] in {"running", "success", "failed"}
                    and isinstance(row["before"], dict) and isinstance(row.get("after", {}), dict)):
                records.append(row)
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return records


def container_fault_events():
    now = time.time_ns()
    cutoff = now - 86400 * 10**9
    try:
        previous = json.loads(OUTPUT.read_text())
    except (OSError, ValueError):
        previous = {}
    events = {row["key"]: row for row in previous.get("container_fault_events", []) if row["time"] >= cutoff}
    since = max(cutoff // 10**9, min(now // 10**9 - 300, int(previous.get("time", now // 10**9)) - 120))
    output = run("docker", "events", "--since", str(since), "--until", str(now // 10**9),
                 "--filter", "type=container", "--filter", "event=die", "--filter", "event=oom", "--format", "{{json .}}")
    for line in output.splitlines():
        record = json.loads(line)
        actor = record["Actor"]
        attrs = actor["Attributes"]
        name = attrs.get("name", "")
        action = record["Action"]
        if (not name or name.startswith("evshary-monitor-") or news_worker(name, attrs) or backup_stream(name, attrs)
                or action == "die" and (not str(attrs.get("exitCode", "")).isdigit() or attrs.get("exitCode") in {"0", "130", "143"})):
            continue
        timestamp = record["timeNano"]
        key = f"{actor['ID']}:{action}:{timestamp}"
        events[key] = {"key": key, "id": actor["ID"], "name": name, "action": action, "time": timestamp,
                       "exit_code": attrs.get("exitCode")}
    return sorted(events.values(), key=lambda row: row["time"])


def news_events():
    now = time.time_ns()
    cutoff = now - 86400 * 10**9
    try:
        previous = json.loads(OUTPUT.read_text())
    except (OSError, ValueError):
        previous = {}
    events = {event["key"]: event for event in previous.get("news_events", []) if event["time"] >= cutoff}
    since = max(cutoff // 10**9, min(now // 10**9 - 300, int(previous.get("time", now // 10**9)) - 120))
    output = run("docker", "events", "--since", str(since),
                 "--until", str(now // 10**9), "--filter", "type=container",
                 "--filter", "label=com.docker.compose.project=evshary-services",
                 "--filter", "label=com.docker.compose.service=news-fetch",
                 "--format", "{{json .}}")
    for line in output.splitlines():
        record = json.loads(line)
        actor = record["Actor"]
        labels = actor["Attributes"]
        name = labels.get("name", "")
        action = record["Action"]
        if news_worker(name, labels) and action in {"create", "start", "die", "destroy", "oom", "restart"}:
            timestamp = record["timeNano"]
            key = f"{actor['ID']}:{action}:{timestamp}"
            events[key] = {"key": key, "time": timestamp, "name": name,
                           "action": action, "exit_code": labels.get("exitCode")}
    return sorted(events.values(), key=lambda event: event["time"])


def wifi_status():
    sampled = time.time_ns()
    try:
        rows = run("nmcli", "-t", "-f", "TYPE,STATE", "device", "status").splitlines()
    except (OSError, subprocess.SubprocessError):
        return None
    return {"sampled": sampled, "connected": "wifi:connected" in rows}


def sudo_configured_at():
    try:
        lines = run("tail", "-n", "200", "/var/log/dpkg.log").splitlines()
        for line in reversed(lines):
            if re.match(r"^\S+ \S+ configure sudo(?::\S+)? ", line):
                return datetime.fromisoformat(line[:19]).timestamp()
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return None


def collect():
    ports = sorted({line.split()[3] for line in run("ss", "-H", "-lnt").splitlines()})
    services = sorted(line.split()[0] for line in run(
        "systemctl", "list-units", "--type=service", "--state=running",
        "--plain", "--no-legend", "--no-pager").splitlines() if line.strip())
    failed = sorted(line.split()[0] for line in run(
        "systemctl", "list-units", "--type=service", "--state=failed",
        "--plain", "--no-legend", "--no-pager").splitlines() if line.strip())
    services += ["user:" + line.split()[0] for line in run(
        "systemctl", "--user", "list-units", "--type=service", "--state=running",
        "--plain", "--no-legend", "--no-pager").splitlines()
        if line.strip() and not line.startswith(("evshary-monitor-host.", "evshary-monitor-ai.", "evshary-monitor-watchdog.", "evshary-monitor-ai-usage."))]
    failed += ["user:" + line.split()[0] for line in run(
        "systemctl", "--user", "list-units", "--type=service", "--state=failed",
        "--plain", "--no-legend", "--no-pager").splitlines() if line.strip()]
    containers = {}
    monitor_containers = {}
    container_ids = {}
    container_sampled_at = time.time()
    for line in run("docker", "ps", "-a", "--no-trunc", "--format", "{{json .}}").splitlines():
        item = json.loads(line)
        monitor_project = "com.docker.compose.project=evshary-monitor" in item.get("Labels", "").split(",")
        if monitor_project:
            monitor_containers[item["Names"]] = item["State"]
        if not monitor_project and not item["Names"].startswith("evshary-monitor-"):
            container_ids[item["ID"]] = item["Names"]
            labels = dict(part.split("=", 1) for part in item.get("Labels", "").split(",") if "=" in part)
            containers[item["Names"]] = {"state": item["State"], "status": item["Status"],
                                         "ports": item["Ports"], "news_worker": news_worker(item["Names"], labels),
                                         "backup_stream": backup_stream(item["Names"], labels),
                                         "project": labels.get("com.docker.compose.project"),
                                         "service": labels.get("com.docker.compose.service"),
                                         "oneoff": labels.get("com.docker.compose.oneoff", "").lower() == "true"}
    if container_ids:
        inspect = subprocess.run(
            ["docker", "inspect", "--format",
             '{{.Id}} {{json .Name}} {{json .State.StartedAt}} {{.RestartCount}} {{with index .State "Health"}}{{.Status}}{{else}}none{{end}} {{.HostConfig.AutoRemove}} {{.State.ExitCode}} {{json .State.FinishedAt}} {{.State.OOMKilled}} {{.HostConfig.LogConfig.Type}} {{.HostConfig.NetworkMode}} {{json .Created}} {{json .HostConfig.RestartPolicy.Name}}',
             *container_ids],
            text=True, timeout=20, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if inspect.returncode and "No such" not in inspect.stderr:
            raise RuntimeError("Docker inspect unavailable")
        if inspect.returncode and "template parsing error" in inspect.stderr:
            raise RuntimeError("Docker inspect template failed")
        checked = {}
        for line in inspect.stdout.splitlines():
            container_id, name, started, restarts, health, auto_remove, exit_code, finished, oom, log_driver, network, created, restart_policy = line.split()
            container = containers.get(container_ids.get(container_id))
            if container is not None:
                container.update(id=container_id, created=json.loads(created), started=json.loads(started), finished=json.loads(finished),
                                 restart_policy=json.loads(restart_policy),
                                 restarts=int(restarts), health=health, exit_code=int(exit_code), oom=oom == "true")
                container["news_worker"] = container["news_worker"] and auto_remove == "true"
                container["backup_stream"] = (container["backup_stream"] and auto_remove == "true"
                                              and log_driver == "none" and network == "none")
                checked[json.loads(name).lstrip("/")] = container
        containers = checked
    hashes = {}
    for path in [Path("/etc/passwd"), Path("/etc/group"), Path("/etc/ssh/sshd_config"),
                 Path.home() / ".ssh/authorized_keys", Path("/etc/crontab"), Path("/etc/anacrontab"),
                 Path("/etc/hostname"), Path("/etc/machine-info")]:
        if path.is_file() and os.access(path, os.R_OK):
            hashes[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
    for directory in [Path("/etc/systemd/system"), Path("/etc/systemd/user"),
                      Path.home() / ".config/systemd/user", Path.home() / ".local/share/systemd/user",
                      Path("/etc/cron.d"), Path("/etc/cron.hourly"), Path("/etc/cron.daily"),
                      Path("/etc/cron.weekly"), Path("/etc/cron.monthly")]:
        if directory.is_dir():
            digest = hashlib.sha256()
            for path in sorted(directory.rglob("*")):
                if path.is_symlink():
                    digest.update(str(path.relative_to(directory)).encode() + os.readlink(path).encode())
                elif path.is_file() and os.access(path, os.R_OK):
                    digest.update(str(path.relative_to(directory)).encode() + hashlib.sha256(path.read_bytes()).digest())
            hashes[str(directory)] = digest.hexdigest()
    try:
        crontab = run("crontab", "-l")
    except subprocess.SubprocessError:
        crontab = ""
    hashes["user:crontab"] = hashlib.sha256(crontab.encode()).hexdigest()
    try:
        upgrades = run("apt", "list", "--upgradable").splitlines()
        pending_updates = sum("[upgradable from:" in line for line in upgrades)
        security_updates = sum("[upgradable from:" in line and re.search(r"/[^ ]*-security", line) is not None for line in upgrades)
    except subprocess.SubprocessError:
        pending_updates = security_updates = None
    probes = service_probes(containers, services)
    runs = backup_runs()
    result = {"inventory_schema": 2, "time": time.time(), "boot": read_boot(), "monitor_containers": monitor_containers, "pending_updates": pending_updates, "security_updates": security_updates, "ports": ports, "services": services,
              "failed": failed, "containers": containers, "hashes": hashes, "news_events": news_events(), "backup_runs": runs, "deployment_runs": deployment_runs(),
              "probes": probes, "mywiki_sync": mywiki_sync(), "backup_successes": backup_successes(runs), "dictionary_queue": dictionary_queue(),
              "wifi": wifi_status(), "sudo_configured_at": sudo_configured_at(),
              "container_sampled_at": container_sampled_at, "container_fault_events": container_fault_events(),
              "auditd": subprocess.run(["systemctl", "is-active", "--quiet", "auditd"]).returncode == 0}
    try:
        alerts = run("docker", "exec", "evshary-monitor-crowdsec-1", "cscli",
                     "alerts", "list", "--since", "24h", "--limit", "0", "-o", "json")
        result["crowdsec"] = json.loads(alerts) or []
    except (subprocess.SubprocessError, json.JSONDecodeError):
        result["crowdsec"] = None
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    temp = OUTPUT.with_suffix(".tmp")
    temp.write_text(json.dumps(result, ensure_ascii=False))
    temp.replace(OUTPUT)
    collect_container_stats()
    collect_host_metrics()
    subprocess.run(["logger", "-t", "evshary-monitor-host", "evshary-monitor host collection heartbeat"], check=True)


if __name__ == "__main__":
    collect()
