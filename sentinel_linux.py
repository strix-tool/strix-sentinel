#!/usr/bin/env python3
"""Sentinel (Linux) — a local, offline security monitor CLI.

Five read-only checks, mirroring the Windows edition:

  sentinel startup     Audit autostart / systemd / cron; diff against a baseline.
  sentinel procwatch   Watch for newly started processes (live).
  sentinel devices     Show which processes hold the microphone / camera open.
  sentinel logins      Recent interactive logins and failed attempts.
  sentinel network     Scan the local subnet and flag unknown MAC addresses.
  sentinel all         Run every one-shot check once.

Read-only, no network egress of its own, no shell, no dynamic code. Some checks
(login audit) need read access to system logs — run with sudo for full coverage.
"""
from __future__ import annotations

import os
import re
import sys
import json
import time
import argparse
from datetime import datetime

import sentinel_linux_core as core

# --- input sanitizer -------------------------------------------------------- #
# Fields printed by the CLI (SSH usernames / IPs from auth.log, process exe
# paths, /proc/<pid>/comm names) are attacker-influenceable. Strip ANSI/OSC
# escape sequences and any remaining control (C0/C1) or non-printable bytes
# before printing so a crafted value cannot spoof or corrupt terminal output
# (log-injection / terminal-escape). The GUI Treeview renders literally and is
# unaffected, so only the CLI print paths route through this.
_ANSI_RE = re.compile(
    r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-_])")


def clean(s) -> str:
    """Return `s` with escape sequences and control/non-printable chars removed.
    Keeps ordinary printable characters and spaces."""
    if not isinstance(s, str):
        s = str(s)
    s = _ANSI_RE.sub("", s)
    return "".join(ch for ch in s if ch.isprintable())


# --- tiny ANSI helpers (disabled when not a TTY) ---------------------------- #
_TTY = sys.stdout.isatty()


def _c(code, s):
    return f"\033[{code}m{s}\033[0m" if _TTY else s


def bold(s):  return _c("1", s)
def red(s):   return _c("31", s)
def green(s): return _c("32", s)
def yellow(s):return _c("33", s)
def dim(s):   return _c("2", s)


def header(title):
    print("\n" + bold(f"── {title} " + "─" * max(0, 50 - len(title))))


# --------------------------------------------------------------------------- #
# 1. Startup audit (with baseline diff)
# --------------------------------------------------------------------------- #
BASELINE_F = os.path.join(core.CONFIG_DIR, "startup_baseline.json")


def cmd_startup(args):
    items = core.startup_snapshot()
    header(f"Startup audit ({len(items)} entries)")
    keys = core.snapshot_keys(items)

    baseline = None
    if os.path.exists(BASELINE_F):
        try:
            with open(BASELINE_F) as f:
                baseline = set(json.load(f))
        except Exception:
            baseline = None

    if args.approve:
        os.makedirs(core.CONFIG_DIR, exist_ok=True)
        tmp = BASELINE_F + ".tmp"
        with open(tmp, "w") as f:
            json.dump(sorted(keys), f, indent=2)
        os.replace(tmp, BASELINE_F)
        print(green(f"Baseline saved ({len(keys)} entries approved)."))
        return 0

    new = keys - baseline if baseline is not None else set()
    for i in items:
        k = f'{i["source"]}||{i["name"]}'
        flag = red("  NEW") if k in new else ""
        print(f'  {dim(i["source"]):<28} {i["name"]:<32} {dim(i["command"][:50])}{flag}')
    if baseline is None:
        print(dim("\nNo baseline yet — run `sentinel startup --approve` to set one."))
    elif new:
        print(red(f"\n{len(new)} NEW startup item(s) since your baseline."))
    else:
        print(green("\nNo changes since your approved baseline."))
    return 0


# --------------------------------------------------------------------------- #
# 2. Process watch (live)
# --------------------------------------------------------------------------- #
def cmd_procwatch(args):
    header("Process watch — press Ctrl+C to stop")

    def on_new(stamp, pid, path):
        print(f'  {stamp:%H:%M:%S}  {yellow("PID " + str(pid)):<12} {clean(path)}')

    w = core.ProcessWatcher(on_new, interval=args.interval)
    w.start()
    print(dim(f"Watching /proc every {args.interval}s… (baseline captured)"))
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopped.")
    return 0


# --------------------------------------------------------------------------- #
# 3. Mic / camera
# --------------------------------------------------------------------------- #
def cmd_devices(args):
    for kind, title in (("webcam", "Camera"), ("microphone", "Microphone")):
        users = core.read_consent(kind)
        header(f"{title} — {'IN USE' if users else 'idle'}")
        if not users:
            print(dim("  (no process currently holds this device open)"))
        for u in users:
            print(f'  {red("● ACTIVE")}  {clean(u["app"]):<24} pid {clean(u["raw"])}')
    return 0


# --------------------------------------------------------------------------- #
# 4. Login audit
# --------------------------------------------------------------------------- #
def cmd_logins(args):
    recs, err = core.read_login_events(args.max)
    header(f"Login audit (last {len(recs)})")
    if err:
        print(yellow("  " + err))
    for r in recs:
        tag = red(r["event"]) if r["failed"] else green(r["event"])
        print(f'  {dim(clean(r["time"])):<18} {tag:<14} {clean(r["user"]):<16} '
              f'{r["type"]:<8} {dim(clean(r["ip"]))}')
    return 0


# --------------------------------------------------------------------------- #
# 5. Network guard
# --------------------------------------------------------------------------- #
TRUSTED_F = os.path.join(core.CONFIG_DIR, "trusted_macs.json")


def cmd_network(args):
    subs = core.local_subnets()
    if not subs:
        print(yellow("No private IPv4 subnet found (is `ip` installed?)."))
        return 1
    trusted = {}
    if os.path.exists(TRUSTED_F):
        try:
            with open(TRUSTED_F) as f:
                trusted = json.load(f)
        except Exception:
            trusted = {}

    for prefix, _ in subs:
        header(f"Network guard — scanning {prefix}.0/24")
        done = {"n": 0}

        def progress():
            done["n"] += 1
            if _TTY and done["n"] % 16 == 0:
                print(f"\r  pinging… {done['n']}/254", end="", flush=True)

        core.ping_sweep(prefix, progress)
        if _TTY:
            print("\r" + " " * 30 + "\r", end="")
        hosts = core.read_arp()

        if args.approve:
            trusted = {mac: ip for ip, mac in hosts}
            os.makedirs(core.CONFIG_DIR, exist_ok=True)
            with open(TRUSTED_F, "w") as f:
                json.dump(trusted, f, indent=2)
            print(green(f"Approved {len(trusted)} device(s) as trusted."))
            continue

        for ip, mac in hosts:
            flag = "" if mac in trusted else red("  UNKNOWN")
            print(f"  {ip:<16} {dim(mac)}{flag}")
        unknown = [1 for _, mac in hosts if mac not in trusted]
        if trusted and unknown:
            print(red(f"\n{len(unknown)} unknown device(s). "
                      "Run `sentinel network --approve` to trust the current set."))
        elif not trusted:
            print(dim("\nNo trusted list yet — run `sentinel network --approve`."))
    return 0


def cmd_all(args):
    cmd_startup(argparse.Namespace(approve=False))
    cmd_devices(args)
    cmd_logins(argparse.Namespace(max=20))
    cmd_network(argparse.Namespace(approve=False))
    return 0


def main(argv=None):
    if sys.platform.startswith("win"):
        print("This is the Linux edition of Sentinel. On Windows run sentinel.py.")
        return 1

    p = argparse.ArgumentParser(prog="sentinel", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("startup", help="audit autostart/systemd/cron")
    s.add_argument("--approve", action="store_true", help="save current as baseline")
    s.set_defaults(func=cmd_startup)

    s = sub.add_parser("procwatch", help="watch for new processes (live)")
    s.add_argument("--interval", type=float, default=2.0)
    s.set_defaults(func=cmd_procwatch)

    sub.add_parser("devices", help="mic/camera usage").set_defaults(func=cmd_devices)

    s = sub.add_parser("logins", help="recent logins / failures")
    s.add_argument("--max", type=int, default=60)
    s.set_defaults(func=cmd_logins)

    s = sub.add_parser("network", help="scan subnet, flag unknown MACs")
    s.add_argument("--approve", action="store_true", help="trust the current set")
    s.set_defaults(func=cmd_network)

    sub.add_parser("all", help="run every one-shot check").set_defaults(func=cmd_all)

    args = p.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
