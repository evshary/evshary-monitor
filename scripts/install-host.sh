#!/usr/bin/env bash
set -euo pipefail
project="$(cd "$(dirname "$0")/.." && pwd)"
units="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
mkdir -p "$units" "$project/runtime/inventory" "$project/runtime/reports" "$project/runtime/ai"
chmod 700 "$project/runtime" "$project/runtime/reports" "$project/runtime/ai"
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
PathExistsGlob=$project/runtime/ai/request-*.json
Unit=evshary-monitor-ai.service

[Install]
WantedBy=default.target
UNIT
systemctl --user daemon-reload
if [[ -f "$units/evshary-monitor-ai.timer" ]]; then
    systemctl --user disable --now evshary-monitor-ai.timer
    rm -f "$units/evshary-monitor-ai.timer"
    systemctl --user daemon-reload
fi
systemctl --user enable --now evshary-monitor-host.timer evshary-monitor-ai.path
systemctl --user start evshary-monitor-host.service
