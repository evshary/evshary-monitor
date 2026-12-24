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


def deployment_failures(before, after, expected, one_shots):
    running = {row["service"] for row in after.values() if row["state"] == "running"}
    present = {row["service"] for row in after.values()}
    failures = (set(expected) - running) | (set(one_shots) - present)
    for cid, row in after.items():
        service = row["service"]
        prior = before.get(cid, {})
        if service not in expected and service not in one_shots and row == prior:
            continue
        completed = service in one_shots and row["state"] == "exited"
        ready = service not in one_shots and row["state"] == "running" and row["health"] in {"none", "healthy"}
        if (not (completed or ready) or row["oom"] or row["exit_code"] != 0
                or row["restarts"] > prior.get("restarts", 0)):
            failures.add(service)
    return sorted(failures)


def deploy(project, services, command, one_shots=()):
    identifier = uuid.uuid4().hex
    path = DIRECTORY / (identifier + ".json")
    record = {"id": identifier, "project": project, "services": list(services), "start": time.time(), "status": "running"}
    try:
        DIRECTORY.mkdir(parents=True, exist_ok=True, mode=0o700)
        record["before"] = snapshot(project, services)
        expected = set(services)
        if not expected and "up" in command and "compose" in command:
            config = command[:command.index("up")] + ["config", "--services"]
            expected.update(subprocess.check_output(config, text=True, stderr=subprocess.PIPE, timeout=20).splitlines())
        if "--remove-orphans" not in command:
            expected.update(row["service"] for row in record["before"].values() if row["state"] == "running")
        expected.difference_update(one_shots)
        record["expected"] = sorted(expected)
        record["one_shots"] = list(one_shots)
        record["remove_orphans"] = "--remove-orphans" in command
        write_record(path, record)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        print("Deployment monitoring unavailable; running command without classification", file=sys.stderr)
        return subprocess.call(command)
    code = 1
    try:
        code = subprocess.call(command)
    finally:
        status = "failed"
        try:
            after = snapshot(project, services)
            deadline = min(record["start"] + MAX_DURATION, time.time() + 90)
            while code == 0 and time.time() < deadline and any(
                    row["health"] == "starting" or (row["service"] in one_shots and row["state"] == "running")
                    for row in after.values()):
                time.sleep(3)
                after = snapshot(project, services)
            record["after"] = after
            record["failures"] = deployment_failures(record["before"], after, expected, one_shots)
            if code == 0 and expected and not record["failures"]:
                status = "success"
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            print("Deployment inventory verification failed", file=sys.stderr)
        record.update(status=status, end=time.time(), exit_code=code)
        try:
            write_record(path, record)
        except OSError:
            print("Deployment monitoring result could not be saved", file=sys.stderr)
    if code == 0 and status != "success":
        failed = ", ".join(record.get("failures", []))
        print("Deployment verification failed" + (": " + failed if failed else ""), file=sys.stderr)
        return 1
    return code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True)
    parser.add_argument("--service", action="append", default=[])
    parser.add_argument("--one-shot", action="append", default=[])
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", args.project) or any(
            not re.fullmatch(r"[a-zA-Z0-9_.-]+", s) for s in args.service + args.one_shot):
        parser.error("Invalid Compose project or service")
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("Deployment command required")
    return deploy(args.project, args.service, command, args.one_shot)


if __name__ == "__main__":
    raise SystemExit(main())
