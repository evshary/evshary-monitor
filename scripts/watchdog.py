"""Notify independently when the local monitoring process or collector stops."""
import json
import os
from pathlib import Path
import subprocess
import time
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "runtime"
STATE = RUNTIME / "watchdog.json"


def config():
    result = {}
    for line in (ROOT / ".env").read_text().splitlines():
        if "=" not in line or line.lstrip().startswith("#"):
            continue
        key, value = line.split("=", 1)
        result[key.strip()] = value.strip().strip("'\"")
    return result


def fresh(path, age):
    try:
        return time.time() - path.stat().st_mtime < age
    except FileNotFoundError:
        return False


def check():
    problems = []
    required = ["reporter", "vector", "loki", "prometheus", "node-exporter", "crowdsec", "grafana"]
    if "tailscale" in config().get("COMPOSE_PROFILES", "").split(","):
        required.append("grafana-access")
    try:
        result = subprocess.run(
            ["docker", "inspect", "--format", "{{.Name}} {{.State.Running}}",
             *("evshary-monitor-" + name + "-1" for name in required)],
            capture_output=True, text=True, timeout=10)
        running = {line.split()[0].lstrip("/"): line.split()[1] for line in result.stdout.splitlines()}
        for name in required:
            if running.get("evshary-monitor-" + name + "-1") != "true":
                problems.append("監控容器未運作：" + name)
    except (OSError, subprocess.SubprocessError):
        problems.append("Docker 無法存取")
    try:
        if subprocess.run(["systemctl", "--user", "is-active", "--quiet",
                           "evshary-monitor-docker-reader.service"], timeout=5).returncode:
            problems.append("Docker Reader 主機服務未運作")
    except (OSError, subprocess.SubprocessError):
        problems.append("無法檢查 Docker Reader 主機服務")
    if not fresh(RUNTIME / "inventory/host.json", 240):
        problems.append("主機採集資料超過 4 分鐘未更新")
    if not fresh(RUNTIME / "reports/heartbeat.json", 240):
        problems.append("Reporter 心跳超過 4 分鐘未更新")
    # Missing first heartbeat during a fresh install is reported only after 4 minutes.
    return problems


def send(cfg, message):
    token, chat = cfg.get("TELEGRAM_BOT_TOKEN"), cfg.get("TELEGRAM_CHAT_ID")
    if not token or not chat or cfg.get("TELEGRAM_ALERTS_ENABLED", "true").lower() not in {"1", "true", "yes"}:
        return False
    req = Request(f"https://api.telegram.org/bot{token}/sendMessage",
                  data=json.dumps({"chat_id": chat, "text": message}).encode(),
                  headers={"Content-Type": "application/json"})
    with urlopen(req, timeout=10) as response:
        return bool(json.load(response).get("ok"))


def run():
    cfg = config()
    try:
        previous = json.loads(STATE.read_text())
    except (FileNotFoundError, ValueError):
        previous = {"active": [], "started": time.time()}
        STATE.write_text(json.dumps(previous))
    problems = check()
    if time.time() - previous.get("started", 0) < 240 and problems:
        return
    new = [problem for problem in problems if problem not in previous["active"]]
    active = previous["active"]
    if new:
        try:
            if send(cfg, "🚨 監控系統獨立告警\n" + "\n".join(new)):
                active = problems
        except Exception as exc:
            print(f"Watchdog delivery failed: {type(exc).__name__}")
    else:
        active = problems
    # An optional remote dead-man's-switch endpoint receives a heartbeat only when healthy.
    if not problems and (url := cfg.get("MONITOR_HEARTBEAT_URL")):
        try:
            with urlopen(url, timeout=5):
                pass
        except OSError as exc:
            print(f"Remote heartbeat failed: {type(exc).__name__}")
    temp = STATE.with_suffix(".tmp")
    temp.write_text(json.dumps({"active": active, "started": previous["started"]}, ensure_ascii=False))
    temp.replace(STATE)


if __name__ == "__main__":
    run()
