"""Unit tests for the pure parsers in sentinel_linux_core (no live host needed).

Run:  python tests/test_linux_parsers.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import sentinel_linux_core as c  # noqa: E402

fails = []


def check(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name + ("  " + extra if extra else ""))
    if not cond:
        fails.append(name)


# --- parse_desktop_entry -----------------------------------------------------
DESKTOP = """[Desktop Entry]
Type=Application
Name=Some Agent
Exec=/usr/bin/some-agent --tray
Hidden=false
[Other Group]
Name=ignored
"""
e = c.parse_desktop_entry(DESKTOP)
check("desktop: Name", e.get("Name") == "Some Agent")
check("desktop: Exec", e.get("Exec") == "/usr/bin/some-agent --tray")
check("desktop: ignores other groups", "ignored" not in e.values())

# --- parse_systemctl_unit_files ---------------------------------------------
UNITS = """ssh.service        enabled
cups.service       enabled
apt-daily.timer    enabled
not-a-unit         enabled
"""
u = c.parse_systemctl_unit_files(UNITS)
names = [x["unit"] for x in u]
check("systemctl: keeps services+timers", "ssh.service" in names and "apt-daily.timer" in names)
check("systemctl: drops non-units", "not-a-unit" not in names)

# --- parse_crontab -----------------------------------------------------------
CRON = """# a comment
SHELL=/bin/sh

0 5 * * * /usr/bin/backup.sh
"""
cr = c.parse_crontab(CRON)
check("crontab: keeps active lines", "0 5 * * * /usr/bin/backup.sh" in cr)
check("crontab: drops comments/blank", "# a comment" not in cr and "" not in cr)

# --- classify_device ---------------------------------------------------------
check("device: /dev/video0 -> webcam", c.classify_device("/dev/video0") == "webcam")
check("device: pcm capture -> microphone", c.classify_device("/dev/snd/pcmC0D0c") == "microphone")
check("device: pcm playback -> None", c.classify_device("/dev/snd/pcmC0D0p") is None)
check("device: unrelated -> None", c.classify_device("/dev/null") is None)

# --- parse_auth_log ----------------------------------------------------------
AUTH = """Jul  7 09:15:01 host sshd[123]: Accepted password for alice from 192.168.1.5 port 5000 ssh2
Jul  7 09:16:22 host sshd[124]: Failed password for bob from 10.0.0.9 port 22 ssh2
Jul  7 09:17:00 host sudo: pam_unix(sudo:session): session opened for user root by (uid=1000)
Jul  7 09:18:00 host CRON[999]: pam_unix(cron:session): session opened for user root
"""
rec = c.parse_auth_log(AUTH)
ok = [r for r in rec if not r["failed"]]
bad = [r for r in rec if r["failed"]]
check("auth: accepted ssh login parsed", any(r["user"] == "alice" and r["ip"] == "192.168.1.5" for r in ok))
check("auth: failed password parsed", any(r["user"] == "bob" and r["ip"] == "10.0.0.9" for r in bad))
check("auth: cron session skipped", not any("cron" in str(r).lower() for r in rec))

# --- parse_ip_addr -----------------------------------------------------------
IPADDR = """1: lo    inet 127.0.0.1/8 scope host lo
2: eth0  inet 192.168.1.23/24 scope global eth0
3: wg0   inet 10.8.0.2/24 scope global wg0
"""
subs = c.parse_ip_addr(IPADDR)
prefixes = [p for p, _ in subs]
check("ip addr: private /24 detected", "192.168.1" in prefixes and "10.8.0" in prefixes)
check("ip addr: loopback excluded", "127.0.0" not in prefixes)

# --- parse_ip_neigh ----------------------------------------------------------
NEIGH = """192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
192.168.1.5 dev eth0 lladdr 11:22:33:44:55:66 STALE
192.168.1.9 dev eth0  INCOMPLETE
224.0.0.1 dev eth0 lladdr 01:00:5e:00:00:01 PERMANENT
"""
ne = c.parse_ip_neigh(NEIGH)
macs = [m for _, m in ne]
check("ip neigh: real hosts parsed", "aa:bb:cc:dd:ee:ff" in macs and "11:22:33:44:55:66" in macs)
check("ip neigh: incomplete skipped", len(ne) == 2)
check("ip neigh: multicast skipped", "01:00:5e:00:00:01" not in macs)

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL LINUX-PARSER TESTS PASSED")
