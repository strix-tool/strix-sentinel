"""Sentinel — Linux detector core.

Implements the five Sentinel collectors for Linux using native data sources, with
the SAME return shapes as the Windows backend so a shared UI can consume either:

  1. Startup audit   -> ~/.config/autostart + /etc/xdg/autostart (.desktop),
                        systemd enabled units, crontab / cron.d
  2. Process watch   -> /proc (pid table + /proc/<pid>/exe)
  3. Mic & camera    -> processes holding /dev/video* or /dev/snd/* open (/proc/*/fd)
  4. Login audit     -> journalctl / /var/log/auth.log / `last`
  5. Network guard   -> `ip addr`, `ip neigh`, ping sweep

Design: every subprocess//proc reader delegates parsing to a PURE function
(``parse_*``) that takes text and returns data, so the parsers are unit-tested with
fixtures without needing a live Linux host. No shell is ever used (argv lists only),
no dynamic code, no elevation.
"""
from __future__ import annotations

import os
import re
import glob
import time
import threading
import subprocess
from datetime import datetime

# --------------------------------------------------------------------------- #
# Config / paths (XDG)
# --------------------------------------------------------------------------- #
CONFIG_DIR = os.path.join(
    os.environ.get("XDG_CONFIG_HOME", os.path.expanduser("~/.config")),
    "SentinelMonitor")
PROC_LOG_F = os.path.join(CONFIG_DIR, "process_log.txt")

# Trusted absolute directories for system tools (fail-closed: we never resolve a
# tool purely via a possibly-hijacked $PATH lookup without a trusted-dir check first).
_TOOL_DIRS = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")


def _tool(name: str) -> str | None:
    for d in _TOOL_DIRS:
        p = os.path.join(d, name)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    # Fall back to PATH, but ONLY accept a binary that resolves into one of the
    # trusted, root-owned directories. A poisoned $PATH pointing at a
    # user-writable dir is rejected (fail-closed).
    import shutil
    p = shutil.which(name)
    if p:
        rp = os.path.realpath(p)
        if os.path.isfile(rp) and os.path.dirname(rp) in _TOOL_DIRS:
            return rp
    return None


def _run(argv, timeout=20) -> subprocess.CompletedProcess:
    """Run a fixed-argv tool (no shell), output captured."""
    return subprocess.run(argv, capture_output=True, text=True,
                          timeout=timeout, errors="replace")


# =========================================================================== #
# COLLECTOR 1 — Startup audit
# =========================================================================== #
def parse_desktop_entry(text: str) -> dict:
    """Parse a freedesktop .desktop file's [Desktop Entry] group (pure)."""
    out, in_group = {}, False
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            in_group = line == "[Desktop Entry]"
            continue
        if in_group and "=" in line and not line.startswith("#"):
            k, _, v = line.partition("=")
            out[k.strip()] = v.strip()
    return out


def parse_systemctl_unit_files(text: str) -> list[dict]:
    """Parse `systemctl list-unit-files --state=enabled --no-legend` (pure)."""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].endswith((".service", ".timer")):
            out.append({"unit": parts[0], "state": parts[1]})
    return out


def parse_crontab(text: str) -> list[str]:
    """Return active (non-comment, non-empty) crontab lines (pure)."""
    out = []
    for line in text.splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            out.append(s)
    return out


def read_autostart() -> list[dict]:
    dirs = [os.path.join(os.path.expanduser("~/.config"), "autostart"),
            "/etc/xdg/autostart"]
    out = []
    for d in dirs:
        label = "Autostart (user)" if d.startswith(os.path.expanduser("~")) \
            else "Autostart (system)"
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for f in names:
            if not f.endswith(".desktop"):
                continue
            try:
                with open(os.path.join(d, f), "r", encoding="utf-8",
                          errors="replace") as fh:
                    e = parse_desktop_entry(fh.read())
            except OSError:
                continue
            if e.get("Hidden", "").lower() == "true":
                continue
            out.append({"source": label,
                        "name": e.get("Name", f),
                        "command": e.get("Exec", "")})
    return out


def read_systemd_units() -> list[dict]:
    out = []
    sysctl = _tool("systemctl")
    if not sysctl:
        return out
    for scope in (["--user"], []):
        try:
            r = _run([sysctl, *scope, "list-unit-files", "--state=enabled",
                      "--no-legend", "--no-pager"], timeout=20)
        except Exception:
            continue
        tag = "systemd (user)" if scope else "systemd (system)"
        for u in parse_systemctl_unit_files(r.stdout):
            out.append({"source": tag, "name": u["unit"],
                        "command": f'state: {u["state"]}'})
    return out


def read_cron() -> list[dict]:
    out = []
    crontab = _tool("crontab")
    if crontab:
        try:
            r = _run([crontab, "-l"], timeout=15)
            if r.returncode == 0:
                for ln in parse_crontab(r.stdout):
                    out.append({"source": "cron (user)", "name": ln[:40],
                                "command": ln})
        except Exception:
            pass
    for path in ["/etc/crontab", *glob.glob("/etc/cron.d/*")]:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                for ln in parse_crontab(fh.read()):
                    out.append({"source": f"cron ({os.path.basename(path)})",
                                "name": ln[:40], "command": ln})
        except OSError:
            continue
    return out


def startup_snapshot(include_ms_tasks: bool = True) -> list[dict]:
    # include_ms_tasks kept for signature parity with the Windows backend.
    return read_autostart() + read_systemd_units() + read_cron()


def snapshot_keys(items: list[dict]) -> set[str]:
    return {f'{i["source"]}||{i["name"]}' for i in items}


# =========================================================================== #
# COLLECTOR 2 — New-process watcher (/proc)
# =========================================================================== #
def list_pids() -> list[int]:
    return [int(p) for p in os.listdir("/proc") if p.isdigit()]


def exe_path(pid: int) -> str:
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                raw = f.read().split(b"\0")[0]
            return raw.decode("utf-8", "replace") or "(kernel/thread)"
        except OSError:
            return "(access denied)"


class ProcessWatcher(threading.Thread):
    """Polls /proc; reports (time, pid, exe_path) for new arrivals.
    Same public interface as the Windows ProcessWatcher."""

    def __init__(self, on_new, interval=2.0):
        super().__init__(daemon=True)
        self.on_new = on_new
        self.interval = interval
        self._known: set[int] = set()
        self._first = True

    def run(self):
        while True:
            try:
                current = set(list_pids())
                if self._first:
                    self._known, self._first = current, False
                else:
                    for pid in sorted(current - self._known):
                        stamp, path = datetime.now(), exe_path(pid)
                        self.on_new(stamp, pid, path)
                        self._log(stamp, pid, path)
                    self._known = current
            except Exception:
                pass
            time.sleep(self.interval)

    @staticmethod
    def _log(stamp, pid, path):
        try:
            os.makedirs(CONFIG_DIR, exist_ok=True)
            # Cap the log at ~5 MiB so a long watch on a busy host cannot grow it
            # without bound (local availability).
            try:
                if os.path.getsize(PROC_LOG_F) > 5 * 1024 * 1024:
                    return
            except OSError:
                pass
            with open(PROC_LOG_F, "a", encoding="utf-8") as f:
                f.write(f"{stamp:%Y-%m-%d %H:%M:%S}  PID {pid:<6} {path}\n")
        except OSError:
            pass


# =========================================================================== #
# COLLECTOR 3 — Microphone / camera usage (open device handles)
# =========================================================================== #
def classify_device(path: str) -> str | None:
    """Map a device path to 'webcam' | 'microphone' | None (pure)."""
    if re.match(r"^/dev/video\d+$", path):
        return "webcam"
    if path.startswith("/dev/snd/pcmC") and path.endswith("c"):  # capture endpoint
        return "microphone"
    return None


def read_consent(device: str) -> list[dict]:
    """Which processes currently hold a microphone/webcam device open.
    device: 'microphone' | 'webcam'. Same output shape as the Windows backend."""
    want = "webcam" if device in ("webcam", "camera") else "microphone"
    out, seen = [], set()
    for fd_link in glob.glob("/proc/[0-9]*/fd/*"):
        try:
            target = os.readlink(fd_link)
        except OSError:
            continue
        if classify_device(target) != want:
            continue
        pid = fd_link.split("/")[2]
        if pid in seen:
            continue
        seen.add(pid)
        try:
            with open(f"/proc/{pid}/comm", "r") as f:
                name = f.read().strip()
        except OSError:
            name = f"pid {pid}"
        out.append({"app": name, "active": True, "last": None, "raw": pid})
    return out


# =========================================================================== #
# COLLECTOR 4 — Login audit
# =========================================================================== #
# journalctl / auth.log lines for interactive sessions, sshd and sudo.
_AUTH_OK = re.compile(
    r"(?P<mon>\w{3})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2}).*?"
    r"(?:Accepted \w+ for (?P<sshuser>\S+) from (?P<ip>\S+)"
    r"|session opened for user (?P<localuser>\S+))")
_AUTH_FAIL = re.compile(
    r"(?P<mon>\w{3})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2}).*?"
    r"(?:Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)"
    r"|authentication failure.*?user=(?P<user2>\S+))")


def parse_auth_log(text: str, max_events: int = 60) -> list[dict]:
    """Parse auth.log / journalctl text into login records (pure)."""
    out = []
    for line in text.splitlines():
        m = _AUTH_OK.search(line)
        if m:
            user = m.group("sshuser") or m.group("localuser") or "?"
            if user in ("root",) and "cron" in line:
                continue
            out.append({
                "time": f'{m.group("mon")} {m.group("day")} {m.group("time")}',
                "event": "LOGIN OK", "user": user,
                "type": "SSH" if m.group("sshuser") else "Local",
                "ip": m.group("ip") or "-", "failed": False})
        else:
            f = _AUTH_FAIL.search(line)
            if f:
                out.append({
                    "time": f'{f.group("mon")} {f.group("day")} {f.group("time")}',
                    "event": "LOGIN FAILED",
                    "user": f.group("user") or f.group("user2") or "?",
                    "type": "SSH" if f.group("ip") else "Local",
                    "ip": f.group("ip") or "-", "failed": True})
        if len(out) >= max_events:
            break
    return out


def read_login_events(max_events: int = 60):
    """Return (records, error). Tries journalctl, then /var/log/auth.log."""
    jc = _tool("journalctl")
    if jc:
        try:
            r = _run([jc, "-n", str(max_events * 4), "--no-pager",
                      "SYSLOG_FACILITY=10"], timeout=25)  # facility 10 = authpriv
            if r.returncode == 0 and r.stdout.strip():
                return parse_auth_log(r.stdout, max_events), None
        except Exception:
            pass
    from collections import deque
    for path in ("/var/log/auth.log", "/var/log/secure"):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                # Bounded tail read: keep only the last N lines in memory so a
                # huge (or attacker-inflated) auth.log cannot exhaust RAM.
                lines = deque(f, maxlen=max_events * 8)
            return parse_auth_log("".join(lines), max_events), None
        except OSError:
            continue
    return [], "Could not read the auth log (need read access; try running as root)."


# =========================================================================== #
# COLLECTOR 5 — Network guard
# =========================================================================== #
_PRIVATE = re.compile(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)")


def parse_ip_addr(text: str) -> list[tuple[str, int]]:
    """Parse `ip -o -4 addr show` -> [(prefix like '192.168.1', 254)] (pure)."""
    subnets = []
    for m in re.finditer(r"inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", text):
        ip, mask = m.group(1), int(m.group(2))
        if _PRIVATE.match(ip) and mask >= 24:
            prefix = ip.rsplit(".", 1)[0]
            if prefix not in [s[0] for s in subnets]:
                subnets.append((prefix, 254))
    return subnets


def parse_ip_neigh(text: str) -> list[tuple[str, str]]:
    """Parse `ip neigh` -> [(ip, mac)] excluding incomplete/multicast (pure)."""
    seen, out = set(), []
    for line in text.splitlines():
        m = re.match(r"(\d+\.\d+\.\d+\.\d+)\s+.*?lladdr\s+"
                     r"([0-9a-fA-F:]{17})", line)
        if not m:
            continue
        ip, mac = m.group(1), m.group(2).lower()
        if mac == "ff:ff:ff:ff:ff:ff" or mac.startswith("01:00:5e"):
            continue
        if mac not in seen:
            seen.add(mac)
            out.append((ip, mac))
    return out


def local_subnets() -> list[tuple[str, int]]:
    ip = _tool("ip")
    if not ip:
        return []
    try:
        r = _run([ip, "-o", "-4", "addr", "show"], timeout=10)
        return parse_ip_addr(r.stdout)
    except Exception:
        return []


def ping_sweep(prefix: str, progress=None):
    from concurrent.futures import ThreadPoolExecutor
    ping = _tool("ping")
    if not ping:
        return

    def one(i):
        try:
            _run([ping, "-c", "1", "-W", "1", f"{prefix}.{i}"], timeout=4)
        except Exception:
            pass
        if progress:
            progress()

    with ThreadPoolExecutor(max_workers=48) as ex:
        list(ex.map(one, range(1, 255)))


def read_arp() -> list[tuple[str, str]]:
    """Neighbor (ARP) table via `ip neigh` — same shape as the Windows read_arp."""
    ip = _tool("ip")
    if not ip:
        return []
    try:
        r = _run([ip, "neigh"], timeout=15)
        return parse_ip_neigh(r.stdout)
    except Exception:
        return []


def is_admin() -> bool:
    """On Linux 'admin' means running as root (uid 0)."""
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False
