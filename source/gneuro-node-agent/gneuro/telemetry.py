import os
import time


def _read(path, default=None):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read().strip()
    except OSError:
        return default


def _mem_percent():
    total = available = None
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("MemTotal:"):
                    total = int(line.split()[1])
                elif line.startswith("MemAvailable:"):
                    available = int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return None
    if not total or available is None:
        return None
    return round(100.0 * (total - available) / total, 1)


def _cpu_percent(sample_seconds=0.2):
    def snap():
        try:
            with open("/proc/stat", "r", encoding="utf-8") as handle:
                parts = handle.readline().split()
        except OSError:
            return None
        values = [int(x) for x in parts[1:8]]
        idle = values[3] + values[4]
        return sum(values), idle

    first = snap()
    if not first:
        return None
    time.sleep(sample_seconds)
    second = snap()
    if not second:
        return None
    total_delta = second[0] - first[0]
    idle_delta = second[1] - first[1]
    if total_delta <= 0:
        return None
    return round(100.0 * (total_delta - idle_delta) / total_delta, 1)


def _disk_percent(path):
    try:
        import shutil

        usage = shutil.disk_usage(path)
    except OSError:
        return None
    if not usage.total:
        return None
    return round(100.0 * usage.used / usage.total, 1)


def _battery():
    bases = (
        "/sys/class/power_supply/battery",
        "/sys/class/power_supply/BAT0",
    )
    for base in bases:
        capacity = _read(os.path.join(base, "capacity"))
        if capacity is None:
            continue
        status = _read(os.path.join(base, "status"), "") or ""
        temp = _read(os.path.join(base, "temp"))
        try:
            percent = float(capacity)
        except ValueError:
            continue
        out = {
            "battery_percent": percent,
            "charging": status.lower() in ("charging", "full"),
        }
        if temp is not None:
            try:
                out["battery_temp_c"] = round(float(temp) / 10.0, 1)
            except ValueError:
                pass
        return out
    return {}


def _uptime():
    raw = _read("/proc/uptime")
    if not raw:
        return None
    try:
        return int(float(raw.split()[0]))
    except (ValueError, IndexError):
        return None


def collect(root_path=None):
    """Собирает payload строго по контракту report_node_telemetry."""
    payload = {
        "reported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    cpu = _cpu_percent()
    if cpu is not None:
        payload["cpu_percent"] = cpu
    mem = _mem_percent()
    if mem is not None:
        payload["mem_percent"] = mem
    disk = _disk_percent(root_path or os.path.expanduser("~/gneuro"))
    if disk is not None:
        payload["disk_percent"] = disk
    uptime = _uptime()
    if uptime is not None:
        payload["uptime_seconds"] = uptime
    payload.update(_battery())
    return payload
