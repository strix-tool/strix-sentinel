r"""
SENTINEL — Personal Security Monitor (zero-dependency edition)

Five detection tools in one window, built on nothing but the Python
standard library (tkinter + ctypes + built-in Windows tools):

  1. STARTUP AUDIT    Everything that auto-starts with Windows: registry
                      Run/RunOnce keys (HKCU+HKLM+Wow6432Node), Startup
                      folders, and scheduled tasks. A saved baseline lets
                      it flag anything NEW since your last approval.
  2. PROCESS WATCH    Logs every new process the moment it appears, with
                      timestamp, PID and full executable path. Also kept
                      in a daily log file you can review later.
  3. MIC & CAMERA     Reads Windows' own privacy consent store to show
                      which app used the microphone/webcam and when —
                      with a live red dot while a device is IN USE.
  4. LOGIN AUDIT      Interactive logons, unlocks and FAILED password
                      attempts from the Security event log (this tab
                      needs the app started as Administrator).
  5. NETWORK GUARD    Pings your local subnet, reads the ARP table, and
                      compares device MAC addresses against your trusted
                      list — new/unknown devices are flagged.

Privacy & security notes:
  • NEVER touches the internet. Network Guard talks to your local
    subnet only (ping + ARP) and only when YOU press Scan.
  • All data stays in %APPDATA%\SentinelMonitor (baseline, trusted
    devices, process log). Nothing is sent anywhere.
  • System DLLs and tools (ping, arp, schtasks, wevtutil, powershell)
    are invoked via ABSOLUTE System32 paths — no PATH/DLL hijacking.
  • Registry access is read-only. No persistence is installed.

Requires: Python 3.10+ only.   Run: pythonw sentinel.py
(For the Login Audit tab: right-click run_sentinel.bat → Run as administrator)
"""

import ctypes
import json
import os
import re
import subprocess
import sys
import threading
import time
import queue
import tkinter as tk
from tkinter import ttk, messagebox
from ctypes import wintypes
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import xml.etree.ElementTree as ET

from strix_i18n import Translator, LANGS, LANG_CODES, LANG_NAME, detect_os_lang

# Module-wide translator; set to the saved/detected language in main() before the
# UI is built. `_()` is the translation shortcut used throughout the GUI.
_TR = Translator()


def _(s, **kw):
    return _TR(s, **kw)


IS_WINDOWS = os.name == "nt"

# ============================================================================
# Theme — same "midnight instrument panel" family as PULSE
# ============================================================================
BG        = "#0c0e14"
PANEL     = "#12151f"
CARD      = "#181c29"
EDGE      = "#262a36"
TEXT_MAIN = "#e8eaf0"
TEXT_DIM  = "#6b7280"
ACCENT    = "#4fc3f7"
OK_GREEN  = "#69f0ae"
WARN_RED  = "#ff5252"
AMBER     = "#ffd54f"
VIOLET    = "#b388ff"

CONFIG_DIR   = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")),
                            "SentinelMonitor")
BASELINE_F   = os.path.join(CONFIG_DIR, "baseline_startup.json")
TRUSTED_F    = os.path.join(CONFIG_DIR, "trusted_devices.json")
PROC_LOG_F   = os.path.join(CONFIG_DIR, "process_log.txt")
SETTINGS_F   = os.path.join(CONFIG_DIR, "settings.json")

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

if IS_WINDOWS:
    # Resolve System32 from the OS API, NOT the %SystemRoot% env var (which a
    # non-admin can spoof via HKCU\Environment and which propagates into a
    # same-user elevated child). kernel32 is a KnownDLL, loaded safely by bare
    # name regardless of PATH; GetSystemDirectoryW then gives the real System32.
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _sysbuf = ctypes.create_unicode_buffer(260)
    _sysn = kernel32.GetSystemDirectoryW(_sysbuf, 260)
    _SYS32 = _sysbuf.value if _sysn else os.path.join(
        os.environ.get("SystemRoot", r"C:\Windows"), "System32")

    def _sysdll(name):
        return ctypes.WinDLL(os.path.join(_SYS32, name), use_last_error=True)

    user32   = _sysdll("user32.dll")
    iphlpapi = _sysdll("iphlpapi.dll")
    shell32  = _sysdll("shell32.dll")

    def _tool(name):
        # System32 tools are ALWAYS resolved by absolute path. We deliberately do
        # NOT fall back to a bare name (which would let the OS resolve it through
        # %PATH% and could run an attacker-planted binary). If the expected file
        # is missing the call fails closed with "file not found" instead.
        return os.path.join(_SYS32, name)

    PING, ARP      = _tool("PING.EXE"), _tool("ARP.EXE")
    SCHTASKS       = _tool("schtasks.exe")
    WEVTUTIL       = _tool("wevtutil.exe")

    import winreg


def _run(argv, timeout=20):
    """Run a fixed-argv system tool, hidden, output captured."""
    return subprocess.run(argv, capture_output=True, text=True,
                          timeout=timeout, creationflags=_NO_WINDOW,
                          errors="replace")


def _load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, type(default)) else default
    except Exception:
        return default


def _save_json(path, data):
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        os.replace(tmp, path)
    except Exception:
        pass


def load_lang() -> str:
    # A saved manual choice wins; otherwise fall back to the OS language.
    saved = _load_json(SETTINGS_F, {}).get("lang")
    if saved in LANG_CODES:
        return saved
    return detect_os_lang()


def save_lang(code: str) -> None:
    d = _load_json(SETTINGS_F, {})
    d["lang"] = code
    _save_json(SETTINGS_F, d)


def filetime_to_dt(ft: int) -> datetime | None:
    """Windows FILETIME (100ns since 1601) → local datetime."""
    if not ft:
        return None
    try:
        return datetime.fromtimestamp(ft / 10_000_000 - 11_644_473_600)
    except (OverflowError, OSError, ValueError):
        return None


# ============================================================================
# COLLECTOR 1 — Startup audit (registry + folders + scheduled tasks)
# ============================================================================
if IS_WINDOWS:
    _RUN_KEYS = [
        ("HKCU Run",     winreg.HKEY_CURRENT_USER,
         r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKCU RunOnce", winreg.HKEY_CURRENT_USER,
         r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("HKLM Run",     winreg.HKEY_LOCAL_MACHINE,
         r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKLM RunOnce", winreg.HKEY_LOCAL_MACHINE,
         r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("HKLM Run (32-bit)", winreg.HKEY_LOCAL_MACHINE,
         r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ]
else:
    _RUN_KEYS = []


def read_run_keys() -> list[dict]:
    out = []
    for label, hive, path in _RUN_KEYS:
        try:
            with winreg.OpenKey(hive, path, 0, winreg.KEY_READ) as k:
                i = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    out.append({"source": label, "name": name,
                                "command": str(val)})
                    i += 1
        except OSError:
            continue
    return out


def read_startup_folders() -> list[dict]:
    folders = [
        ("Startup folder (user)",
         os.path.join(os.environ.get("APPDATA", ""),
                      r"Microsoft\Windows\Start Menu\Programs\Startup")),
        ("Startup folder (all users)",
         os.path.join(os.environ.get("ProgramData", ""),
                      r"Microsoft\Windows\Start Menu\Programs\Startup")),
    ]
    out = []
    for label, folder in folders:
        try:
            for f in os.listdir(folder):
                if f.lower() == "desktop.ini":
                    continue
                out.append({"source": label, "name": f,
                            "command": os.path.join(folder, f)})
        except OSError:
            continue
    return out


def read_scheduled_tasks() -> list[dict]:
    """schtasks CSV output: "TaskName","Next Run Time","Status"."""
    out = []
    try:
        r = _run([SCHTASKS, "/query", "/fo", "csv", "/nh"], timeout=30)
        for line in r.stdout.splitlines():
            m = re.match(r'^"(.{0,1024}?)","(.{0,1024}?)","(.{0,1024}?)"\s{0,8}$', line)
            if not m:
                continue
            name, _, status = m.groups()
            if not name or name == "TaskName":
                continue
            out.append({"source": "Scheduled task", "name": name,
                        "command": f"status: {status}"})
    except Exception:
        pass
    return out


def startup_snapshot(include_ms_tasks: bool) -> list[dict]:
    items = read_run_keys() + read_startup_folders() + read_scheduled_tasks()
    if not include_ms_tasks:
        items = [i for i in items
                 if not (i["source"] == "Scheduled task"
                         and i["name"].startswith("\\Microsoft\\"))]
    return items


def snapshot_keys(items: list[dict]) -> set[str]:
    return {f'{i["source"]}||{i["name"]}' for i in items}


# ============================================================================
# COLLECTOR 2 — New-process watcher (kernel32 K32EnumProcesses)
# ============================================================================
class ProcessWatcher(threading.Thread):
    """Polls the PID table; reports (time, pid, exe_path) for new arrivals."""

    def __init__(self, on_new, interval=2.0):
        super().__init__(daemon=True)
        self.on_new = on_new
        self.interval = interval
        self._known: set[int] = set()
        self._first = True

    @staticmethod
    def _pids() -> list[int]:
        n = 4096
        arr = (wintypes.DWORD * n)()
        got = wintypes.DWORD()
        if not kernel32.K32EnumProcesses(arr, ctypes.sizeof(arr),
                                         ctypes.byref(got)):
            return []
        return list(arr[: got.value // ctypes.sizeof(wintypes.DWORD)])

    @staticmethod
    def _exe_path(pid: int) -> str:
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,
                                 False, pid)
        if not h:
            return "(access denied)"
        try:
            buf = ctypes.create_unicode_buffer(1024)
            size = wintypes.DWORD(len(buf))
            if kernel32.QueryFullProcessImageNameW(h, 0, buf,
                                                   ctypes.byref(size)):
                return buf.value
            return "(unknown)"
        finally:
            kernel32.CloseHandle(h)

    def run(self):
        while True:
            try:
                current = set(self._pids())
                if self._first:
                    self._known = current
                    self._first = False
                else:
                    for pid in sorted(current - self._known):
                        path = self._exe_path(pid)
                        stamp = datetime.now()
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
            # without bound (local availability) — mirrors the Linux collector.
            try:
                if os.path.getsize(PROC_LOG_F) > 5 * 1024 * 1024:
                    return
            except OSError:
                pass
            with open(PROC_LOG_F, "a", encoding="utf-8") as f:
                f.write(f"{stamp:%Y-%m-%d %H:%M:%S}  PID {pid:<6} {path}\n")
        except OSError:
            pass


# ============================================================================
# COLLECTOR 3 — Microphone / camera consent store
# ============================================================================
def read_consent(device: str) -> list[dict]:
    """device: 'microphone' | 'webcam'. Reads HKCU ConsentStore entries."""
    base = (r"Software\Microsoft\Windows\CurrentVersion"
            r"\CapabilityAccessManager\ConsentStore" + "\\" + device)
    out = []

    def walk(subpath, prefix=""):
        try:
            k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, subpath, 0,
                               winreg.KEY_READ)
        except OSError:
            return
        with k:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(k, i)
                except OSError:
                    break
                i += 1
                if sub == "NonPackaged" and not prefix:
                    walk(subpath + r"\NonPackaged", "NonPackaged\\")
                    continue
                try:
                    with winreg.OpenKey(k, sub) as app:
                        def q(name):
                            try:
                                return winreg.QueryValueEx(app, name)[0]
                            except OSError:
                                return 0
                        start = q("LastUsedTimeStart")
                        stop = q("LastUsedTimeStop")
                except OSError:
                    continue
                if not start:
                    continue
                nice = sub.replace("#", "\\")
                nice = os.path.basename(nice) if prefix else nice
                active = bool(start) and not stop
                last = filetime_to_dt(stop or start)
                out.append({"app": nice, "active": active,
                            "last": last, "raw": sub})

    walk(base)
    out.sort(key=lambda d: (not d["active"],
                            -(d["last"].timestamp() if d["last"] else 0)))
    return out


# ============================================================================
# COLLECTOR 4 — Login audit (Security event log via wevtutil)
# ============================================================================
_LOGON_TYPES = {"2": "Local", "7": "Unlock", "10": "Remote desktop",
                "11": "Cached local"}


def is_admin() -> bool:
    try:
        return bool(shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin() -> bool:
    """Restart Sentinel with a UAC elevation prompt so the Login-audit tab can
    read the Security event log. Returns True if the elevated process was
    launched (the caller should then close this instance)."""
    import sys
    try:
        if getattr(sys, "frozen", False):
            exe, params = sys.executable, ""
        else:
            exe, params = sys.executable, '"%s"' % os.path.abspath(__file__)
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
        return int(rc) > 32
    except Exception:
        return False


def read_login_events(max_events=200) -> tuple[list[dict], str | None]:
    q = "*[System[(EventID=4624 or EventID=4625)]]"
    try:
        r = _run([WEVTUTIL, "qe", "Security", f"/q:{q}",
                  f"/c:{max_events * 4}", "/rd:true", "/f:xml"], timeout=30)
    except Exception as e:
        return [], str(e)
    if r.returncode != 0:
        err = (r.stderr or "").strip().splitlines()
        return [], (err[0] if err else "Could not read the Security log.")
    return parse_login_xml(r.stdout, max_events), None


def parse_login_xml(xml_text: str, max_events: int) -> list[dict]:
    out = []
    for chunk in re.findall(r"<Event .*?</Event>", xml_text, re.S):
        # Defense-in-depth: a <Event> chunk from wevtutil never legitimately
        # carries a DTD (all of its data is XML-escaped), so reject any that
        # smuggles a DOCTYPE/ENTITY before it can reach the parser. stdlib
        # ElementTree already resolves no external entities; this is a
        # belt-and-suspenders guard that also silences bandit B314.
        if "<!" in chunk and re.search(r"<!(?:DOCTYPE|ENTITY)", chunk):
            continue
        try:
            ev = ET.fromstring(  # nosec B314 - DTD-stripped local wevtutil XML
                re.sub(r'\sxmlns="[^"]+"', "", chunk, count=1))
        except ET.ParseError:
            continue
        eid = ev.findtext("./System/EventID", "")
        t = ev.find("./System/TimeCreated")
        stamp = (t.get("SystemTime", "")[:19].replace("T", " ")
                 if t is not None else "")
        data = {d.get("Name"): (d.text or "")
                for d in ev.findall("./EventData/Data")}
        ltype = data.get("LogonType", "")
        if eid == "4624" and ltype not in _LOGON_TYPES:
            continue  # skip service/system noise, keep human logons
        user = data.get("TargetUserName", "?")
        if user.endswith("$"):
            continue  # machine accounts
        out.append({
            "time": stamp,
            "event": "LOGIN OK" if eid == "4624" else "LOGIN FAILED",
            "user": user,
            "type": _LOGON_TYPES.get(ltype, ltype or "-"),
            "ip": data.get("IpAddress", "-") or "-",
            "failed": eid == "4625",
        })
        if len(out) >= max_events:
            break
    return out


# ============================================================================
# COLLECTOR 5 — Network guard (local subnet ping sweep + ARP table)
# ============================================================================
class _MIB_IPADDRROW(ctypes.Structure):
    _fields_ = [("dwAddr", wintypes.DWORD), ("dwIndex", wintypes.DWORD),
                ("dwMask", wintypes.DWORD), ("dwBCastAddr", wintypes.DWORD),
                ("dwReasmSize", wintypes.DWORD),
                ("unused1", ctypes.c_ushort), ("wType", ctypes.c_ushort)]


def _ip_str(dword: int) -> str:
    return ".".join(str((dword >> (8 * i)) & 0xFF) for i in range(4))


def local_subnets() -> list[tuple[str, int]]:
    """→ [(network_prefix like '192.168.1', host_count)] for private /24s."""
    size = wintypes.ULONG(0)
    iphlpapi.GetIpAddrTable(None, ctypes.byref(size), False)
    buf = ctypes.create_string_buffer(size.value)
    if iphlpapi.GetIpAddrTable(buf, ctypes.byref(size), False) != 0:
        return []
    n = ctypes.cast(buf, ctypes.POINTER(wintypes.DWORD)).contents.value
    base = ctypes.addressof(buf) + ctypes.sizeof(wintypes.DWORD)
    subnets = []
    for i in range(n):
        row = _MIB_IPADDRROW.from_address(
            base + i * ctypes.sizeof(_MIB_IPADDRROW))
        ip = _ip_str(row.dwAddr)
        if ip.startswith(("10.", "192.168.")) or \
                re.match(r"^172\.(1[6-9]|2\d|3[01])\.", ip):
            prefix = ip.rsplit(".", 1)[0]
            if prefix not in [s[0] for s in subnets]:
                subnets.append((prefix, 254))
    return subnets


def ping_sweep(prefix: str, progress=None):
    """Ping every host in prefix.1-254 to populate the ARP table."""
    def one(i):
        # A single host timing out must not abort the whole sweep (and wedge the
        # UI on "Scanning…"); swallow per-host errors like the Linux twin does.
        try:
            _run([PING, "-n", "1", "-w", "250", f"{prefix}.{i}"], timeout=4)
        except Exception:
            pass
        if progress:
            progress()
    with ThreadPoolExecutor(max_workers=48) as ex:
        list(ex.map(one, range(1, 255)))


_ARP_RE = re.compile(
    r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+"
    r"([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})")


def read_arp() -> list[tuple[str, str]]:
    """Locale-independent parse of `arp -a` → [(ip, MAC)], no broadcast."""
    try:
        r = _run([ARP, "-a"], timeout=15)
    except Exception:
        return []
    seen, out = set(), []
    for ip, mac in _ARP_RE.findall(r.stdout):
        mac = mac.lower()
        if mac in ("ff-ff-ff-ff-ff-ff",) or mac.startswith("01-00-5e"):
            continue  # broadcast / multicast
        if mac not in seen:
            seen.add(mac)
            out.append((ip, mac))
    return out


# ============================================================================
# UI — dark themed tkinter with sidebar navigation
# ============================================================================
class SentinelApp:
    SECTIONS = ["Startup", "Processes", "Mic & Cam", "Logins", "Network"]

    def __init__(self, root: tk.Tk):
        self.root = root
        self.q: queue.Queue = queue.Queue()
        root.configure(bg=BG)
        root.geometry("980x600")
        root.minsize(860, 520)

        self._init_vars()
        self._style()
        self._layout()
        self._build_panels()

        # background workers
        self.watcher = ProcessWatcher(
            lambda t, pid, path: self.q.put(("proc", t, pid, path)))
        self.watcher.start()
        threading.Thread(target=self._consent_loop, daemon=True).start()

        self.select("Startup")
        self.scan_startup()
        self.root.after(200, self._drain_queue)

    def _init_vars(self):
        # Created once and held on self so their state survives a UI rebuild
        # (which happens when the language is switched at runtime).
        self.show_ms = tk.BooleanVar(value=False)

    # ---------------- language ----------------
    def _section_label(self, name):
        # Stable identifier -> translated sidebar/label text. Kept as explicit
        # _() literals so the string extractor picks them up.
        return {
            "Startup": _("Startup"),
            "Processes": _("Processes"),
            "Mic & Cam": _("Mic & Cam"),
            "Logins": _("Logins"),
            "Network": _("Network"),
        }.get(name, name)

    def _logon_type_label(self, canonical):
        # Canonical English logon type -> translated display text.
        return {
            "Local": _("Local"),
            "Unlock": _("Unlock"),
            "Remote desktop": _("Remote desktop"),
            "Cached local": _("Cached local"),
        }.get(canonical, canonical)

    def _set_language(self, code):
        if code not in LANG_CODES or code == _TR.lang:
            return
        _TR.set(code)
        save_lang(code)
        self._rebuild()

    def _rebuild(self):
        # State lives on self (last scan results, tk variables, selected tab);
        # only the widgets are torn down and rebuilt with the new-language text.
        section = getattr(self, "_current_section", "Startup")
        proc_rows = self._dump_tree(self.tv_proc)
        for child in list(self.root.winfo_children()):
            child.destroy()
        self._style()
        self._layout()
        self._build_panels()
        # Restore the visible state. select() runs before the re-shows so their
        # NEW/alert highlighting is not overwritten by the tab colouring.
        self._restore_tree(self.tv_proc, proc_rows)
        self.select(section)
        if getattr(self, "_last_startup", None) is not None:
            self._show_startup(self._last_startup)
        if getattr(self, "_last_logins", None) is not None:
            self._show_logins(*self._last_logins)
        if getattr(self, "_last_devices", None) is not None:
            self._show_network(self._last_devices)
        if getattr(self, "_last_consent", None) is not None:
            self._show_consent(*self._last_consent)

    @staticmethod
    def _dump_tree(tv):
        return [(tv.item(iid, "values"), tv.item(iid, "tags"))
                for iid in tv.get_children()]

    @staticmethod
    def _restore_tree(tv, rows):
        for values, tags in rows:
            tv.insert("", "end", values=values, tags=tags)

    # ---------------- style ----------------
    def _style(self):
        s = ttk.Style()
        s.theme_use("clam")
        s.configure("Treeview", background=CARD, fieldbackground=CARD,
                    foreground=TEXT_MAIN, bordercolor=EDGE, borderwidth=0,
                    rowheight=24, font=("Segoe UI", 9))
        s.configure("Treeview.Heading", background=PANEL,
                    foreground=TEXT_DIM, bordercolor=EDGE, relief="flat",
                    font=("Segoe UI", 8, "bold"))
        s.map("Treeview", background=[("selected", "#24304a")],
              foreground=[("selected", "#ffffff")])
        s.map("Treeview.Heading", background=[("active", PANEL)])
        s.configure("Vertical.TScrollbar", background=PANEL,
                    troughcolor=BG, bordercolor=BG, arrowcolor=TEXT_DIM)
        s.configure("TCombobox", fieldbackground=CARD, background=CARD,
                    foreground=TEXT_MAIN, arrowcolor=TEXT_DIM, bordercolor=EDGE,
                    font=("Segoe UI", 9))
        s.map("TCombobox", fieldbackground=[("readonly", CARD)],
              foreground=[("readonly", TEXT_MAIN)],
              selectbackground=[("readonly", CARD)],
              selectforeground=[("readonly", TEXT_MAIN)])
        self.root.option_add("*TCombobox*Listbox.background", CARD)
        self.root.option_add("*TCombobox*Listbox.foreground", TEXT_MAIN)
        self.root.option_add("*TCombobox*Listbox.selectBackground", ACCENT)
        self.root.option_add("*TCombobox*Listbox.selectForeground", BG)

    def _btn(self, parent, text, cmd, color=ACCENT):
        b = tk.Label(parent, text=text, bg=CARD, fg=color, padx=12, pady=5,
                     font=("Segoe UI", 9), cursor="hand2")
        b.bind("<Button-1>", lambda e: cmd())
        b.bind("<Enter>", lambda e: b.config(bg="#20263a"))
        b.bind("<Leave>", lambda e: b.config(bg=CARD))
        return b

    def _open_log_folder(self):
        # Open the config/log directory in Explorer WITHOUT a PATH/cwd-hijackable
        # bare `explorer` (this window may be running elevated). os.startfile uses
        # the shell association and needs no executable path at all.
        try:
            os.makedirs(CONFIG_DIR, exist_ok=True)
            os.startfile(CONFIG_DIR)  # noqa: S606 - Windows-only GUI path
        except OSError:
            pass

    # ---------------- layout ----------------
    def _layout(self):
        self.root.title("SENTINEL — " + _("security monitor"))
        header = tk.Frame(self.root, bg=BG)
        header.pack(fill="x", padx=16, pady=(12, 6))
        tk.Label(header, text="S E N T I N E L", bg=BG, fg=TEXT_MAIN,
                 font=("Segoe UI", 12, "bold")).pack(side="left")
        tk.Label(header, text="  " + _("security monitor"), bg=BG, fg=TEXT_DIM,
                 font=("Segoe UI", 8)).pack(side="left")
        self.cam_dot = tk.Label(header, text="● CAM", bg=BG, fg=TEXT_DIM,
                                font=("Segoe UI", 9, "bold"))
        self.cam_dot.pack(side="right", padx=(10, 0))
        self.mic_dot = tk.Label(header, text="● MIC", bg=BG, fg=TEXT_DIM,
                                font=("Segoe UI", 9, "bold"))
        self.mic_dot.pack(side="right")
        # Language selector (left of the mic/cam indicators).
        self.lang_cmb = ttk.Combobox(header, width=14, state="readonly",
                                     values=[LANG_NAME[c] for c in LANG_CODES])
        try:
            self.lang_cmb.current(LANG_CODES.index(_TR.lang))
        except Exception:
            self.lang_cmb.current(0)
        self.lang_cmb.pack(side="right", padx=(0, 16))
        self.lang_cmb.bind(
            "<<ComboboxSelected>>",
            lambda e: self._set_language(LANG_CODES[self.lang_cmb.current()]))

        body = tk.Frame(self.root, bg=BG)
        body.pack(fill="both", expand=True, padx=16, pady=(0, 4))

        self.sidebar = tk.Frame(body, bg=BG, width=150)
        self.sidebar.pack(side="left", fill="y", padx=(0, 12))
        self.sidebar.pack_propagate(False)
        self.nav = {}
        for name in self.SECTIONS:
            lbl = tk.Label(self.sidebar, text=self._section_label(name),
                           anchor="w", bg=BG, fg=TEXT_DIM, padx=14, pady=9,
                           cursor="hand2", font=("Segoe UI", 10))
            lbl.pack(fill="x", pady=2)
            lbl.bind("<Button-1>", lambda e, n=name: self.select(n))
            self.nav[name] = lbl

        self.main = tk.Frame(body, bg=PANEL)
        self.main.pack(side="left", fill="both", expand=True)

        self.status = tk.Label(self.root, text=_("Ready"), anchor="w", bg=BG,
                               fg=TEXT_DIM, font=("Consolas", 8),
                               padx=16, pady=6)
        self.status.pack(fill="x")

    def select(self, name):
        self._current_section = name
        for n, lbl in self.nav.items():
            active = n == name
            lbl.config(bg=CARD if active else BG,
                       fg=TEXT_MAIN if active else TEXT_DIM)
        for n, frame in self.panels.items():
            frame.pack_forget()
        self.panels[name].pack(fill="both", expand=True, padx=14, pady=12)

    def set_status(self, text, color=TEXT_DIM):
        self.status.config(text=text, fg=color)

    def _mark_alert(self, section, on=True):
        base = self._section_label(section)
        self.nav[section].config(
            text=f"{base}  ●" if on else base,
            fg=WARN_RED if on else self.nav[section].cget("fg"))

    # ---------------- panels ----------------
    def _panel_shell(self, title, subtitle):
        f = tk.Frame(self.main, bg=PANEL)
        tk.Label(f, text=title, bg=PANEL, fg=TEXT_MAIN, anchor="w",
                 font=("Segoe UI", 11, "bold")).pack(fill="x")
        tk.Label(f, text=subtitle, bg=PANEL, fg=TEXT_DIM, anchor="w",
                 font=("Segoe UI", 8), wraplength=720,
                 justify="left").pack(fill="x", pady=(0, 8))
        return f

    def _tree(self, parent, cols, widths, headings):
        # `cols` are stable internal identifiers; `headings` are the (already
        # translated) display texts shown in the header row.
        wrap = tk.Frame(parent, bg=EDGE, padx=1, pady=1)
        tv = ttk.Treeview(wrap, columns=cols, show="headings",
                          selectmode="browse")
        for c, w, h in zip(cols, widths, headings):
            tv.heading(c, text=h.upper())
            tv.column(c, width=w, anchor="w", stretch=(w == 0))
        sb = ttk.Scrollbar(wrap, orient="vertical", command=tv.yview)
        tv.configure(yscrollcommand=sb.set)
        tv.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        tv.tag_configure("new", foreground=WARN_RED)
        tv.tag_configure("ok", foreground=TEXT_MAIN)
        tv.tag_configure("good", foreground=OK_GREEN)
        tv.tag_configure("dim", foreground=TEXT_DIM)
        tv.tag_configure("warn", foreground=AMBER)
        return wrap, tv

    def _build_panels(self):
        self.panels = {}

        # ---- Startup ----
        p = self._panel_shell(
            _("Startup audit"),
            _("Everything that starts with Windows. Items not in your saved "
              "baseline are flagged NEW in red. Review them, then press "
              "'Accept current as baseline' to trust what you see."))
        bar = tk.Frame(p, bg=PANEL)
        bar.pack(fill="x", pady=(0, 8))
        self._btn(bar, _("Scan now"), self.scan_startup).pack(side="left")
        self._btn(bar, _("Accept current as baseline"),
                  self.accept_baseline, OK_GREEN).pack(side="left", padx=8)
        tk.Checkbutton(bar, text=_("include Microsoft scheduled tasks"),
                       variable=self.show_ms, command=self.scan_startup,
                       bg=PANEL, fg=TEXT_DIM, selectcolor=CARD,
                       activebackground=PANEL, activeforeground=TEXT_MAIN,
                       font=("Segoe UI", 8)).pack(side="left", padx=8)
        wrap, self.tv_start = self._tree(
            p, ("status", "source", "name", "command"), (60, 140, 220, 0),
            (_("Status"), _("Source"), _("Name"), _("Command")))
        wrap.pack(fill="both", expand=True)
        self.panels["Startup"] = p

        # ---- Processes ----
        p = self._panel_shell(
            _("New-process watch"),
            _("Every process that appears while SENTINEL is open, newest "
              "first. Also appended to the log file at:\n{path}",
              path=PROC_LOG_F))
        bar = tk.Frame(p, bg=PANEL)
        bar.pack(fill="x", pady=(0, 8))
        self._btn(bar, _("Clear list"),
                  lambda: self.tv_proc.delete(*self.tv_proc.get_children())
                  ).pack(side="left")
        self._btn(bar, _("Open log folder"),
                  self._open_log_folder).pack(side="left", padx=8)
        wrap, self.tv_proc = self._tree(
            p, ("time", "pid", "executable"), (130, 70, 0),
            (_("Time"), _("PID"), _("Executable")))
        wrap.pack(fill="both", expand=True)
        self.panels["Processes"] = p

        # ---- Mic & Cam ----
        p = self._panel_shell(
            _("Microphone & camera usage"),
            _("Read from Windows' own privacy consent store. IN USE means the "
              "app holds the device right now — also shown as a red dot in "
              "the top-right corner from any tab. Refreshes every 3 seconds."))
        wrap, self.tv_cam = self._tree(
            p, ("device", "app", "status", "last used"), (110, 260, 90, 0),
            (_("Device"), _("App"), _("Status"), _("Last used")))
        wrap.pack(fill="both", expand=True)
        self.panels["Mic & Cam"] = p

        # ---- Logins ----
        p = self._panel_shell(
            _("Login audit"),
            _("Interactive logins, unlocks and FAILED password attempts from "
              "the Windows Security event log. Reading this log requires the "
              "app to be started as Administrator."))
        bar = tk.Frame(p, bg=PANEL)
        bar.pack(fill="x", pady=(0, 8))
        self._btn(bar, _("Refresh"), self.scan_logins).pack(side="left")
        if not is_admin():
            self._btn(bar, _("Run as administrator"),
                      self.elevate_now).pack(side="left", padx=8)
        self.login_note = tk.Label(bar, text="", bg=PANEL, fg=AMBER,
                                   font=("Segoe UI", 8))
        self.login_note.pack(side="left", padx=10)
        wrap, self.tv_login = self._tree(
            p, ("time", "event", "user", "type", "source ip"),
            (140, 110, 160, 120, 0),
            (_("Time"), _("Event"), _("User"), _("Type"), _("Source IP")))
        wrap.pack(fill="both", expand=True)
        self.panels["Logins"] = p

        # ---- Network ----
        p = self._panel_shell(
            _("Network guard"),
            _("Pings your local subnet (LAN only — never the internet) and "
              "lists every responding device by MAC address. Unknown devices "
              "are flagged NEW. Press 'Trust all listed' once on your own "
              "network to build your trusted list."))
        bar = tk.Frame(p, bg=PANEL)
        bar.pack(fill="x", pady=(0, 8))
        self.scan_btn = self._btn(bar, _("Scan network"), self.scan_network)
        self.scan_btn.pack(side="left")
        self._btn(bar, _("Trust all listed"), self.trust_devices,
                  OK_GREEN).pack(side="left", padx=8)
        wrap, self.tv_net = self._tree(
            p, ("status", "ip address", "mac address"), (90, 160, 0),
            (_("Status"), _("IP address"), _("MAC address")))
        wrap.pack(fill="both", expand=True)
        self.panels["Network"] = p

    # ---------------- actions: startup ----------------
    def scan_startup(self):
        self.set_status(_("Scanning startup entries and scheduled tasks…"))
        threading.Thread(target=self._scan_startup_bg, daemon=True).start()

    def _scan_startup_bg(self):
        items = startup_snapshot(self.show_ms.get())
        self.q.put(("startup", items))

    def _show_startup(self, items):
        baseline = set(_load_json(BASELINE_F, []))
        self._last_startup = items
        tv = self.tv_start
        tv.delete(*tv.get_children())
        new_count = 0
        has_baseline = bool(baseline)
        for it in items:
            key = f'{it["source"]}||{it["name"]}'
            is_new = has_baseline and key not in baseline
            if is_new:
                new_count += 1
            tv.insert("", "end", values=(
                _("NEW") if is_new else _("ok"), it["source"], it["name"],
                it["command"]), tags=("new",) if is_new else ("dim",))
        if not has_baseline:
            self.set_status(_("{n} startup items found. No baseline saved yet "
                              "— review the list, then press 'Accept current "
                              "as baseline'.", n=len(items)), AMBER)
        elif new_count:
            self.set_status(_("⚠ {n} NEW startup item(s) since your baseline "
                              "— review them.", n=new_count), WARN_RED)
            self._mark_alert("Startup", True)
        else:
            self.set_status(_("{n} startup items — all match your baseline.",
                              n=len(items)), OK_GREEN)
            self._mark_alert("Startup", False)

    def accept_baseline(self):
        items = getattr(self, "_last_startup", None)
        if items is None:
            return
        _save_json(BASELINE_F, sorted(snapshot_keys(items)))
        self._show_startup(items)
        self.set_status(_("Baseline saved — future scans will flag anything "
                          "new."), OK_GREEN)

    # ---------------- actions: logins ----------------
    def elevate_now(self):
        """Relaunch elevated (UAC) and close this instance."""
        if relaunch_as_admin():
            self.root.destroy()

    def scan_logins(self):
        if not is_admin():
            if messagebox.askyesno(
                    _("Administrator required"),
                    _("Reading the Windows Security log needs administrator "
                      "rights.\n\nRestart Strix Sentinel as administrator "
                      "now?")):
                if relaunch_as_admin():
                    self.root.destroy()
                    return
            self.login_note.config(
                text=_("Not running as Administrator — the Security log cannot "
                       "be read. Use the 'Run as administrator' button "
                       "above."))
            return
        self.login_note.config(text="")
        self.set_status(_("Reading the Security event log…"))
        threading.Thread(target=lambda: self.q.put(
            ("logins", *read_login_events())), daemon=True).start()

    def _show_logins(self, events, err):
        self._last_logins = (events, err)
        tv = self.tv_login
        tv.delete(*tv.get_children())
        if err:
            self.login_note.config(text=err)
            self.set_status(_("Could not read the Security log."), WARN_RED)
            return
        fails = 0
        for e in events:
            if e["failed"]:
                fails += 1
            tv.insert("", "end", values=(
                e["time"],
                _("LOGIN FAILED") if e["failed"] else _("LOGIN OK"),
                e["user"], self._logon_type_label(e["type"]), e["ip"]),
                tags=("new",) if e["failed"] else ("dim",))
        events_msg = _("{n} logon events.", n=len(events))
        if fails:
            self.set_status(
                events_msg + "  "
                + _("⚠ {f} FAILED attempt(s) — shown in red.", f=fails),
                WARN_RED)
        else:
            self.set_status(events_msg + "  " + _("No failed attempts."),
                            OK_GREEN)

    # ---------------- actions: network ----------------
    def scan_network(self):
        self.set_status(_("Scanning your local network — this takes ~10 "
                          "seconds…"), ACCENT)
        threading.Thread(target=self._scan_network_bg, daemon=True).start()

    def _scan_network_bg(self):
        for prefix, _ in local_subnets() or []:
            ping_sweep(prefix)
        self.q.put(("network", read_arp()))

    def _show_network(self, devices):
        trusted = set(_load_json(TRUSTED_F, []))
        self._last_devices = devices
        tv = self.tv_net
        tv.delete(*tv.get_children())
        new_count = 0
        for ip, mac in devices:
            is_new = bool(trusted) and mac not in trusted
            if is_new:
                new_count += 1
            tv.insert("", "end", values=(
                _("NEW") if is_new else (_("trusted") if mac in trusted
                                         else "—"),
                ip, mac), tags=("new",) if is_new else ("dim",))
        if not trusted:
            self.set_status(_("{n} device(s) responded. Press 'Trust all "
                              "listed' on your own network to build the "
                              "trusted list.", n=len(devices)), AMBER)
        elif new_count:
            self.set_status(_("⚠ {n} UNKNOWN device(s) on your network!",
                              n=new_count), WARN_RED)
            self._mark_alert("Network", True)
        else:
            self.set_status(_("{n} device(s) — all trusted.", n=len(devices)),
                            OK_GREEN)
            self._mark_alert("Network", False)

    def trust_devices(self):
        devices = getattr(self, "_last_devices", None)
        if not devices:
            return
        trusted = set(_load_json(TRUSTED_F, []))
        trusted.update(mac for _, mac in devices)
        _save_json(TRUSTED_F, sorted(trusted))
        self._show_network(devices)
        self.set_status(_("Trusted list updated."), OK_GREEN)

    # ---------------- background loops ----------------
    def _consent_loop(self):
        while True:
            try:
                mic = read_consent("microphone")
                cam = read_consent("webcam")
                self.q.put(("consent", mic, cam))
            except Exception:
                pass
            time.sleep(3)

    def _show_consent(self, mic, cam):
        self._last_consent = (mic, cam)
        mic_on = any(d["active"] for d in mic)
        cam_on = any(d["active"] for d in cam)
        self.mic_dot.config(fg=WARN_RED if mic_on else TEXT_DIM)
        self.cam_dot.config(fg=WARN_RED if cam_on else TEXT_DIM)
        tv = self.tv_cam
        tv.delete(*tv.get_children())
        for label, rows in ((_("Microphone"), mic), (_("Camera"), cam)):
            for d in rows[:40]:
                last = (d["last"].strftime("%Y-%m-%d %H:%M")
                        if d["last"] else "-")
                tv.insert("", "end", values=(
                    label, d["app"],
                    _("IN USE") if d["active"] else _("idle"), last),
                    tags=("new",) if d["active"] else ("dim",))

    # ---------------- queue pump (thread → UI) ----------------
    def _drain_queue(self):
        try:
            while True:
                msg = self.q.get_nowait()
                kind = msg[0]
                if kind == "startup":
                    self._show_startup(msg[1])
                elif kind == "proc":
                    _, t, pid, path = msg
                    self.tv_proc.insert(
                        "", 0, values=(f"{t:%H:%M:%S}", pid, path),
                        tags=("ok",))
                    kids = self.tv_proc.get_children()
                    if len(kids) > 500:
                        self.tv_proc.delete(kids[-1])
                elif kind == "consent":
                    self._show_consent(msg[1], msg[2])
                elif kind == "logins":
                    self._show_logins(msg[1], msg[2])
                elif kind == "network":
                    self._show_network(msg[1])
        except queue.Empty:
            pass
        self.root.after(200, self._drain_queue)


# ============================================================================
def main():
    # Set the language (saved choice, else OS language) before anything is shown.
    _TR.set(load_lang())

    if not IS_WINDOWS:
        print(_("SENTINEL uses Windows system APIs and runs on Windows only."))
        sys.exit(1)

    kernel32.CreateMutexW(None, False, "SentinelMonitorMutex")
    if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
        user32.MessageBoxW(None, _("SENTINEL is already running."),
                           "Sentinel", 0x40)
        sys.exit(0)

    try:
        _sysdll("shcore.dll").SetProcessDpiAwareness(1)
    except Exception:
        pass

    root = tk.Tk()
    try:
        root.iconbitmap(os.path.join(
            getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__))),
            "sentinel.ico"))
    except Exception:
        pass
    SentinelApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
