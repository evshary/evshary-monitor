#!/usr/bin/env python3
"""Collect bounded, operational AI usage from journals and OCR attempts."""
import collections
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / "runtime/ai-usage.json"
INVENTORY = ROOT / "runtime/inventory"
DAY = 86400
PERIODS = {"24h": DAY, "7d": 7 * DAY, "30d": 30 * DAY}
FIELDS = ("input_tokens", "cached_input_tokens", "output_tokens", "reasoning_output_tokens")
SOURCES = {
    "evshary-news": ("journal", "news-token-usage", ("evshary-news-summarize.service", "evshary-news-refresh.service")),
    "evshary-study": ("journal", "news-token-usage", ("evshary-study-dictionary.service",)),
    "evshary-monitor": ("journal", "monitor-token-usage", ("evshary-monitor-ai.service",)),
    "tutoring-production": ("ocr", "tutoring-web-1"),
    "tutoring-development": ("ocr", "tutoring-development-web-1"),
}


def count(value):
    return value if type(value) is int and 0 <= value <= 2**63 - 1 else None


def normalize_tokens(value):
    result = {field: count(value.get(field)) for field in FIELDS}
    if any(result[field] is None for field in FIELDS[:3]):
        return None
    if result["cached_input_tokens"] > result["input_tokens"]:
        return None
    if result["reasoning_output_tokens"] is not None and result["reasoning_output_tokens"] > result["output_tokens"]:
        result["reasoning_output_tokens"] = None
    return result


def label(value):
    return value if isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_.:-]{1,100}", value) else "unknown"


def run(*args, allowed=(0,)):
    result = subprocess.run(args, capture_output=True, text=True, timeout=25)
    if result.returncode not in allowed or (result.returncode != 0 and result.stderr.strip()):
        raise RuntimeError("Usage source unavailable")
    return result.stdout


def journal_records(prefix, units, since):
    args = ["journalctl", "--user", "--no-pager", "-o", "json", "--output-fields=MESSAGE,__CURSOR,__REALTIME_TIMESTAMP",
            "--since", f"@{int(since)}", "--grep", f"^{prefix} "]
    for unit in units:
        args += ["-u", unit]
    # journalctl returns 1 when there are no matching entries.
    for line in run(*args, allowed=(0, 1)).splitlines():
        entry = json.loads(line)
        message = entry.get("MESSAGE", "")
        if not isinstance(message, str) or not message.startswith(prefix + " "):
            continue
        event = json.loads(message[len(prefix) + 1:])
        tokens = normalize_tokens(event)
        failed = event.get("status") != 0
        yield {"id": entry["__CURSOR"], "time": int(entry["__REALTIME_TIMESTAMP"]) / 1_000_000,
               "feature": label(event.get("stage")), "provider": "codex_cli", "model": label(event.get("model")),
               "failed": failed, "partial": tokens is not None and (failed or event.get("complete") is False),
               "calls": 1, "measured_calls": int(tokens is not None), "tokens": tokens}


# Read-only query via the existing web container. The projection omits user and job data.
OCR_QUERY = '''from datetime import datetime, timezone
import json
from records.models import OCRAttempt
rows = OCRAttempt.objects.filter(finished_at__gte=datetime.fromtimestamp(SINCE, timezone.utc)).values(
    "id", "finished_at", "kind", "provider", "model", "outcome", "token_usage")
for row in rows.iterator():
    print(json.dumps({**row, "finished_at": row["finished_at"].timestamp()}))
'''


def ocr_records(container, since):
    output = run("docker", "exec", container, "python", "manage.py", "shell", "--no-imports", "-c",
                 OCR_QUERY.replace("SINCE", str(int(since))))
    for line in output.splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        usage = row.get("token_usage") or {}
        tokens = normalize_tokens(usage)
        yield {"id": str(row["id"]), "time": row["finished_at"], "feature": label(row["kind"]),
               "provider": label(row["provider"]), "model": label(row["model"]),
               "failed": row["outcome"] != "review_ready", "partial": tokens is not None and usage.get("complete") is not True,
               "calls": count(usage.get("calls")), "measured_calls": count(usage.get("reported_calls")), "tokens": tokens}


def source_records(source, since):
    kind, *args = source
    if kind == "journal":
        return journal_records(*args, since=since)
    return ocr_records(*args, since=since)


def atomic_write(path, value, mode=0o644):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        handle.write(value)
    try:
        temporary.chmod(mode)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def read_state():
    if not STATE.exists():
        return {}
    return json.loads(STATE.read_text())


def update(state, now):
    cutoff = now - 30 * DAY
    for service, source in SOURCES.items():
        previous = state.get(service, {})
        records = {row["id"]: row for row in previous.get("records", []) if row["time"] >= cutoff}
        since = max(cutoff, previous.get("last_success", cutoff) - 600)
        try:
            incoming = list(source_records(source, since))
            records.update((row["id"], row) for row in incoming if cutoff <= row["time"] <= now)
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as exc:
            state[service] = {**previous, "records": list(records.values()), "up": False}
            print(f"{service} usage collection failed: {type(exc).__name__}", flush=True)
        else:
            state[service] = {"records": list(records.values()), "last_success": now, "up": True}
    return state


def summarize(rows):
    known = [row["tokens"] for row in rows if row["tokens"] is not None]
    totals = {field: sum(value[field] for value in known if value[field] is not None)
              if any(value[field] is not None for value in known) else None for field in FIELDS}
    totals["total_tokens"] = totals["input_tokens"] + totals["output_tokens"] if known else None
    if not rows:
        totals = {field: 0 if field != "reasoning_output_tokens" else None for field in totals}
    return {"operations": len(rows), "measured": len(known), "partial": sum(row["partial"] for row in rows),
            "failed": sum(row["failed"] for row in rows),
            "calls_known": sum(row["calls"] for row in rows if row["calls"] is not None),
            "calls_unknown_operations": sum(row["calls"] is None for row in rows),
            "measured_calls": sum(row["measured_calls"] for row in rows if row["measured_calls"] is not None),
            "tokens": totals}


def render(state, now):
    report = {"time": now, "services": {}}
    lines = []

    def metric(name, labels, value):
        if value is not None:
            encoded = ",".join(f'{key}={json.dumps(val)}' for key, val in labels.items())
            lines.append(f"{name}{{{encoded}}} {value}")

    for service, data in state.items():
        if service not in SOURCES:
            continue
        base = {"service": service}
        metric("monitor_ai_usage_source_up", base, int(data["up"]))
        metric("monitor_ai_usage_last_success_seconds", base, data.get("last_success"))
        rows = data["records"]
        entry = {"up": data["up"], "last_success": data.get("last_success"), "periods": {}}
        report["services"][service] = entry
        for period, seconds in PERIODS.items():
            selected = [row for row in rows if now - seconds <= row["time"] <= now]
            result = summarize(selected)
            entry["periods"][period] = result
            labels = {**base, "period": period}
            for kind, value in result["tokens"].items():
                metric("monitor_ai_tokens", {**labels, "kind": kind}, value)
            for outcome in ("operations", "measured", "partial", "failed", "calls_known", "calls_unknown_operations", "measured_calls"):
                metric("monitor_ai_usage_operations", {**labels, "kind": outcome}, result[outcome])
            groups = collections.defaultdict(list)
            for row in selected:
                groups[row["feature"], row["provider"], row["model"]].append(row)
            by_feature = collections.defaultdict(list)
            for row in selected:
                by_feature[row["feature"]].append(row)
            if service == "evshary-monitor":
                for feature in ("daily-summary", "incident-analysis"):
                    if feature not in by_feature:
                        by_feature[feature] = []
                        groups[feature, "codex_cli", "unknown"] = []
            result["features"] = {feature: summarize(group) for feature, group in by_feature.items()}
            for (feature, provider, model), group in groups.items():
                detail = {**labels, "feature": feature, "provider": provider, "model": model}
                summary = summarize(group)
                for kind, value in summary["tokens"].items():
                    metric("monitor_ai_feature_tokens", {**detail, "kind": kind}, value)
                for kind in ("operations", "measured", "partial", "failed"):
                    metric("monitor_ai_feature_operations", {**detail, "kind": kind}, summary[kind])
        baseline = [row for row in rows if now - 8 * DAY <= row["time"] < now - DAY]
        measured_days = {int(row["time"] // DAY) for row in baseline if row["tokens"] is not None}
        # Wait for evidence of a full historical window and several active days before comparison.
        ready = (len(measured_days) >= 3 and any(row["time"] <= now - 8 * DAY for row in rows)
                 and all(row["tokens"] is not None and not row["partial"] for row in baseline))
        metric("monitor_ai_baseline_ready", base, int(ready))
        baseline_total = summarize(baseline)["tokens"]["total_tokens"]
        metric("monitor_ai_baseline_daily_tokens", base, baseline_total / 7 if ready and baseline_total is not None else None)
    return report, "\n".join(lines) + "\n"


def main():
    INVENTORY.mkdir(parents=True, exist_ok=True)
    now = time.time()
    state = update(read_state(), now)
    atomic_write(STATE, json.dumps(state), mode=0o600)
    report, metrics = render(state, now)
    atomic_write(INVENTORY / "ai_usage.json", json.dumps(report))
    atomic_write(INVENTORY / "ai_usage.prom", metrics)


if __name__ == "__main__":
    main()
