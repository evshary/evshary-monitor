#!/usr/bin/env bash
set -euo pipefail
project="$(cd "$(dirname "$0")/.." && pwd)"
units="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
mkdir -p "$units" "$project/runtime/inventory" "$project/runtime/reports"
chmod 700 "$project/runtime" "$project/runtime/reports"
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
systemctl --user daemon-reload
systemctl --user enable --now evshary-monitor-host.timer
systemctl --user start evshary-monitor-host.service
