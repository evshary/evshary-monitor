"""Linux boot identity shared by the collector, reporter and watchdog."""
from pathlib import Path
import time

GRACE_SECONDS = 300


def read_boot():
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    uptime = float(Path("/proc/uptime").read_text().split()[0])
    return {"id": boot_id, "uptime": uptime, "started": time.time() - uptime}
