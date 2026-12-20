#!/usr/bin/env python3
"""Collect host inventory using the unprivileged user's existing access."""
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import time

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
        if line.strip() and not line.startswith(("evshary-monitor-host.", "evshary-monitor-ai."))]
    failed += ["user:" + line.split()[0] for line in run(
        "systemctl", "--user", "list-units", "--type=service", "--state=failed",
        "--plain", "--no-legend", "--no-pager").splitlines() if line.strip()]
    containers = {}
    for line in run("docker", "ps", "-a", "--format", "{{json .}}").splitlines():
        item = json.loads(line)
        monitor_project = "com.docker.compose.project=evshary-monitor" in item.get("Labels", "").split(",")
        if not monitor_project and not item["Names"].startswith("evshary-monitor-"):
            containers[item["Names"]] = {"state": item["State"], "status": item["Status"],
                                         "ports": item["Ports"]}
    if containers:
        inspect = run("docker", "inspect", "--format",
                      '{{json .Name}} {{json .State.StartedAt}} {{.RestartCount}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}',
                      *containers)
        for line in inspect.splitlines():
            name, started, restarts, health = line.split()
            container = containers.get(json.loads(name).lstrip("/"))
            if container is not None:
                container.update(started=json.loads(started), restarts=int(restarts), health=health)
    hashes = {}
    for path in [Path("/etc/passwd"), Path("/etc/group"), Path("/etc/ssh/sshd_config"),
                 Path.home() / ".ssh/authorized_keys", Path("/etc/crontab")]:
        if path.is_file() and os.access(path, os.R_OK):
            hashes[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
    try:
        upgrades = run("apt", "list", "--upgradable").splitlines()
        pending_updates = sum("[upgradable from:" in line for line in upgrades)
        security_updates = sum("[upgradable from:" in line and re.search(r"/[^ ]*-security", line) is not None for line in upgrades)
    except subprocess.SubprocessError:
        pending_updates = security_updates = None
    result = {"time": time.time(), "pending_updates": pending_updates, "security_updates": security_updates, "ports": ports, "services": services,
              "failed": failed, "containers": containers, "hashes": hashes,
              "auditd": subprocess.run(["systemctl", "is-active", "--quiet", "auditd"]).returncode == 0}
    try:
        alerts = run("docker", "exec", "evshary-monitor-crowdsec-1", "cscli",
                     "alerts", "list", "--since", "24h", "-o", "json")
        result["crowdsec"] = json.loads(alerts) or []
    except (subprocess.SubprocessError, json.JSONDecodeError):
        result["crowdsec"] = None
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    temp = OUTPUT.with_suffix(".tmp")
    temp.write_text(json.dumps(result, ensure_ascii=False))
    temp.replace(OUTPUT)
    collect_container_stats()
    subprocess.run(["logger", "-t", "evshary-monitor-host", "evshary-monitor host collection heartbeat"], check=True)


if __name__ == "__main__":
    collect()
