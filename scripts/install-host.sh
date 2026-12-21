#!/usr/bin/env bash
set -euo pipefail
project="$(cd "$(dirname "$0")/.." && pwd)"
units="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
mkdir -p "$units" "$project/runtime/inventory" "$project/runtime/reports" "$project/runtime/ai/requests" "$project/runtime/ai/results" "$project/runtime/docker-reader"
chmod 700 "$project/runtime" "$project/runtime/reports" "$project/runtime/ai" "$project/runtime/ai/requests" "$project/runtime/ai/results"
cat > "$units/evshary-monitor-host.service" <<UNIT
[Unit]
Description=Collect server monitoring inventory

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 "$project/scripts/collect_host.py"
UNIT
cat > "$units/evshary-monitor-host.timer" <<UNIT
[Unit]
Description=Collect server monitoring inventory every minute

[Timer]
OnBootSec=30s
OnUnitActiveSec=60s
Persistent=true

[Install]
WantedBy=timers.target
UNIT
cat > "$units/evshary-monitor-ai.service" <<UNIT
[Unit]
Description=Generate redacted server monitoring report summary

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 "$project/scripts/summarize_report.py"
TimeoutStartSec=120s
UNIT
cat > "$units/evshary-monitor-ai.path" <<UNIT
[Unit]
Description=Watch for pending monitoring report summaries

[Path]
PathExistsGlob=$project/runtime/ai/requests/request-*.json
Unit=evshary-monitor-ai.service

[Install]
WantedBy=default.target
UNIT
cat > "$units/evshary-monitor-docker-reader.service" <<UNIT
[Unit]
Description=Restricted Docker logs and metadata socket

[Service]
ExecStart=/usr/bin/python3 "$project/scripts/docker_reader.py"
Restart=on-failure
RestartSec=2s
TasksMax=128
MemoryMax=256M
NoNewPrivileges=true

[Install]
WantedBy=default.target
UNIT
cat > "$units/evshary-monitor-ai-usage.service" <<UNIT
[Unit]
Description=Collect per-service AI usage metrics

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 "$project/scripts/collect_ai_usage.py"
TimeoutStartSec=120s
NoNewPrivileges=true
UNIT
cat > "$units/evshary-monitor-ai-usage.timer" <<UNIT
[Unit]
Description=Collect per-service AI usage every five minutes

[Timer]
OnBootSec=90s
OnUnitInactiveSec=300s
Persistent=true

[Install]
WantedBy=timers.target
UNIT
cat > "$units/evshary-monitor-watchdog.service" <<UNIT
[Unit]
Description=Check monitoring availability independently

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 "$project/scripts/watchdog.py"
TimeoutStartSec=30s
UNIT
cat > "$units/evshary-monitor-watchdog.timer" <<UNIT
[Unit]
Description=Check monitoring availability every minute

[Timer]
OnBootSec=60s
OnUnitActiveSec=60s
Persistent=true

[Install]
WantedBy=timers.target
UNIT
systemctl --user daemon-reload
if [[ -f "$units/evshary-monitor-ai.timer" ]]; then
    systemctl --user disable --now evshary-monitor-ai.timer
    rm -f "$units/evshary-monitor-ai.timer"
    systemctl --user daemon-reload
fi
systemctl --user enable --now evshary-monitor-host.timer evshary-monitor-ai.path evshary-monitor-docker-reader.service evshary-monitor-watchdog.timer evshary-monitor-ai-usage.timer
systemctl --user start evshary-monitor-host.service evshary-monitor-ai-usage.service
