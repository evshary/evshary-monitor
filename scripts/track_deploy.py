#!/usr/bin/env python3
"""Run a deployment command and record its Compose container lifecycle."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import uuid

DIRECTORY = Path(__file__).resolve().parents[1] / "runtime/deployments"
MAX_DURATION = 1800


def snapshot(project, services=()):
    ids = subprocess.check_output(["docker", "ps", "-aq", "--no-trunc", "--filter",
                                   "label=com.docker.compose.project=" + project], text=True, timeout=15).splitlines()
    if not ids:
        return {}
    template = ('{{.Id}} {{json .Name}} {{json (index .Config.Labels "com.docker.compose.service")}} '
                '{{json (index .Config.Labels "com.docker.compose.oneoff")}} {{json .Created}} '
                '{{json .State.StartedAt}} {{.State.Status}} {{with index .State "Health"}}{{.Status}}{{else}}none{{end}} '
                '{{.State.ExitCode}} {{.State.OOMKilled}} {{.RestartCount}}')
    result = subprocess.run(["docker", "inspect", "--format", template, *ids], capture_output=True, text=True, timeout=20)
    if result.returncode and "No such" not in result.stderr:
        raise RuntimeError("Docker inventory unavailable")
    records = {}
    for line in result.stdout.splitlines():
        cid, name, service, oneoff, created, started, state, health, exit_code, oom, restarts = line.split()
        service = json.loads(service)
        if str(json.loads(oneoff)).lower() == "true" or (services and service not in services):
            continue
        records[cid] = {"name": json.loads(name).lstrip("/"), "service": service, "created": json.loads(created),
                        "started": json.loads(started), "state": state, "health": health,
                        "exit_code": int(exit_code), "oom": oom == "true", "restarts": int(restarts)}
    return records


def write_record(path, record):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        json.dump(record, file)
    try:
        temporary.chmod(0o600)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def changed_after(before, after):
    return {cid: row for cid, row in after.items() if cid not in before or before[cid]["started"] != row["started"]}


def healthy(row):
    return (not row["oom"] and row["exit_code"] == 0
            and (row["state"] == "running" and row["health"] in {"none", "healthy"} or row["state"] == "exited"))


def deploy(project, services, command):
    identifier = uuid.uuid4().hex
    path = DIRECTORY / (identifier + ".json")
    record = {"id": identifier, "project": project, "services": list(services), "start": time.time(), "status": "running"}
    try:
        DIRECTORY.mkdir(parents=True, exist_ok=True, mode=0o700)
        record["before"] = snapshot(project, services)
        write_record(path, record)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        print("Deployment monitoring unavailable; running command without classification", file=sys.stderr)
        return subprocess.call(command)
    code = 1
    try:
        code = subprocess.call(command)
        return code
    finally:
        status = "failed"
        try:
            after = snapshot(project, services)
            deadline = min(record["start"] + MAX_DURATION, time.time() + 90)
            while code == 0 and any(row["health"] == "starting" for row in changed_after(record["before"], after).values()) and time.time() < deadline:
                time.sleep(3)
                after = snapshot(project, services)
            record["after"] = after
            previously_running = {row["service"] for row in record["before"].values() if row["state"] == "running"}
            if code == 0 and all(healthy(row) and row["restarts"] <= record["before"].get(cid, {}).get("restarts", 0)
                                 and (row["state"] == "running" or row["service"] not in previously_running)
                                 for cid, row in changed_after(record["before"], after).items()):
                status = "success"
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            print("Deployment inventory verification failed", file=sys.stderr)
        record.update(status=status, end=time.time(), exit_code=code)
        try:
            write_record(path, record)
        except OSError:
            print("Deployment monitoring result could not be saved", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True)
    parser.add_argument("--service", action="append", default=[])
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", args.project) or any(not re.fullmatch(r"[a-zA-Z0-9_.-]+", s) for s in args.service):
        parser.error("Invalid Compose project or service")
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("Deployment command required")
    return deploy(args.project, args.service, command)


if __name__ == "__main__":
    raise SystemExit(main())
