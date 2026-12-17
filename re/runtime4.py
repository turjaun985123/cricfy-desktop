#!/usr/bin/env python3
"""Cricfy RE round 4, slice A: emulator runtime behaviour census. CI only.

Runs INSIDE CI after the emulator has booted (adb on PATH, APK already
downloaded + hash-verified by the workflow). Installs the APK, cold
launches it, walks a bounded set of label-matched screens, and records
behaviour SHAPE only:

  install result, launcher component + am-start timing, top activity,
  UI hierarchy TEXTS per screen (text / content-desc / resource-id
  tail / class tail -- the raw hierarchy XML is parsed in memory and
  NEVER written out), granted permissions, process/memory shape,
  logcat census (counts by tag+level, capped redacted samples gated
  by a residual-secret scan), crash/ANR counts, network byte volumes
  (uid + device totals, before/after), offline relaunch behaviour
  (wifi/data disabled, then re-enabled), synthetic deep-link handling
  (legal test HLS fired at the ExternalPlayback component if one is
  discoverable, else a plain VIEW intent), app-data file census
  (names/sizes only, inaccessibility recorded honestly), and dataf
  runtime-read evidence shape (logcat keyword counts, /proc maps
  categories + .so basenames when readable).

HARD BOUNDARY: no stream URLs, keys, tokens, config values, or
backend hostnames in any output (re/redact4.py on everything, plus a
final residual scan that drops sample/text fields if anything
secret-shaped survives). No TLS interception, no ad interaction
(navigation taps only exact drawer/settings/search/favourites/
playlists labels), no accounts, no app-provided stream is played --
the only media intent is the synthetic legal test stream
https://test-streams.mux.dev/x36xhzz/x36xhzz.m3u8, observed for
handling shape and backed out of after a few seconds.

Robustness: every step is isolated -- a failure is recorded in
steps[] and the run continues. Exit 0 unless the APK file is missing
(or outputs cannot be written). Every subprocess has a timeout; a
soft deadline skips optional steps so total runtime stays < ~12 min.

Outputs: <out-dir>/runtime4.json + <out-dir>/runtime4.md

Stdlib only.
"""

import argparse
import collections
import datetime
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from redact4 import redact_obj, redact_text, residual_scan
except Exception:  # pragma: no cover - redact4.py ships beside this file
    _URL = re.compile(r"\b(?:https?|rtsp|rtmps?|udp|ftp|wss?)://[^\s\"'<>\)\]\}]+")
    _IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    _HEX = re.compile(r"\b[0-9a-fA-F]{32,}\b")
    _JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b")
    _TOK = re.compile(
        r"(?i)\b([A-Za-z0-9_.\-]*(?:token|secret|password|passwd|auth|"
        r"api[_-]?key|signature|session|cookie|credential)[A-Za-z0-9_.\-]*)"
        r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s\"',;}\]]+)")

    def redact_text(text, redact_uuid=True):
        text = str(text)
        text = _URL.sub("{redacted-url}", text)
        text = _JWT.sub("{redacted-jwt}", text)
        text = _TOK.sub(lambda m: f"{m.group(1)}{m.group(2)}{{redacted}}", text)
        text = _IP.sub("{ip}", text)
        return _HEX.sub("{redacted-hex}", text)

    def redact_obj(obj, redact_uuid=True):
        if isinstance(obj, str):
            return redact_text(obj)
        if isinstance(obj, dict):
            return {k: redact_obj(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [redact_obj(v) for v in obj]
        return obj

    def residual_scan(text):
        if not isinstance(text, str):
            text = json.dumps(text, ensure_ascii=False, default=str)
        counts = {"url": len(_URL.findall(text)), "ip": len(_IP.findall(text)),
                  "long_hex": len(_HEX.findall(text)),
                  "jwt": len(_JWT.findall(text))}
        counts["total"] = sum(counts.values())
        return counts


DEFAULT_PACKAGE = "app.cricfy.tv"
TEST_STREAM_URL = "https://test-streams.mux.dev/x36xhzz/x36xhzz.m3u8"
SOFT_DEADLINE_S = 660          # skip optional steps past this
MAX_TEXTS_PER_SCREEN = 120
MAX_DESCS_PER_SCREEN = 60
MAX_RID_TAILS_PER_SCREEN = 80
MAX_LOGCAT_SAMPLES = 60
MAX_NAV_TAPS = 10
NAV_TARGETS = [
    ("drawer", [r"open navigation drawer", r"navigation drawer", r"^menu$"]),
    ("settings", [r"^settings$"]),
    ("search", [r"^search$"]),
    ("favourites", [r"favourites?", r"favorites?"]),
    ("playlists", [r"playlists?"]),
]
LOGCAT_KEYWORDS = [
    "dataf", ".dataf", "asset", "exoplayer", "media3", "okhttp",
    "firebase", "mintegral", "mbridge", "admaven", "webview",
    "update", "download", "hls", "m3u8", "ssl", "certificate",
    "crash", "anr", "player", "playlist", "channel",
]


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def cap(text, limit=300):
    text = redact_text(str(text)).strip()
    return text[:limit] + ("..." if len(text) > limit else "")


class Runner:
    def __init__(self, apk, out_dir, package, serial):
        self.apk = Path(apk)
        self.out_dir = Path(out_dir)
        self.package = package
        self.serial = serial
        self.started = time.monotonic()
        self.component = None
        self.uid = None
        self.pids_seen = set()
        self.connectivity_disabled = False
        self.nav_taps = 0
        self.report = {
            "meta": {
                "tool": "re/runtime4.py (round 4 slice A)",
                "package": package,
                "started_utc": utc_now(),
                "boundary": "behaviour shape only; no stream URLs/keys/"
                            "tokens/backend hosts; synthetic legal test "
                            "HLS only (test-streams.mux.dev)",
            },
            "steps": [],
            "screens": [],
            "navigation": [],
        }

    # -- plumbing ------------------------------------------------------

    def elapsed(self):
        return time.monotonic() - self.started

    def past_deadline(self):
        return self.elapsed() > SOFT_DEADLINE_S

    def run(self, cmd, timeout):
        """Bounded subprocess; raw output stays in memory, callers
        redact before anything reaches the report."""
        t0 = time.monotonic()
        try:
            proc = subprocess.run(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=timeout)
            return {
                "rc": proc.returncode,
                "stdout": proc.stdout.decode("utf-8", errors="replace"),
                "stderr": proc.stderr.decode("utf-8", errors="replace"),
                "timed_out": False, "error": None,
                "duration_s": round(time.monotonic() - t0, 2),
            }
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout.decode("utf-8", errors="replace") if exc.stdout else ""
            return {"rc": None, "stdout": out, "stderr": "",
                    "timed_out": True, "error": "timeout",
                    "duration_s": round(time.monotonic() - t0, 2)}
        except OSError as exc:
            return {"rc": None, "stdout": "", "stderr": "",
                    "timed_out": False, "error": repr(exc),
                    "duration_s": round(time.monotonic() - t0, 2)}

    def adb(self, args, timeout=30):
        cmd = ["adb"]
        if self.serial:
            cmd += ["-s", self.serial]
        return self.run(cmd + args, timeout)

    def shell(self, command, timeout=30):
        return self.adb(["shell", command], timeout=timeout)

    def step(self, name, fn, optional=False):
        """Run one isolated step; record outcome, never raise."""
        if optional and self.past_deadline():
            self.report["steps"].append({
                "name": name, "ok": False, "skipped": "soft deadline",
                "duration_s": 0})
            return None
        t0 = time.monotonic()
        try:
            detail = fn()
            ok = not (isinstance(detail, dict) and detail.get("ok") is False)
            entry = {"name": name, "ok": ok,
                     "duration_s": round(time.monotonic() - t0, 2)}
            if detail is not None:
                entry["detail"] = detail
            self.report["steps"].append(entry)
            return detail
        except Exception as exc:  # a step failure is evidence, not fatal
            self.report["steps"].append({
                "name": name, "ok": False, "error": cap(repr(exc)),
                "duration_s": round(time.monotonic() - t0, 2)})
            return None

    # -- device / package facts ----------------------------------------

    def device_facts(self):
        devices = self.adb(["devices"], timeout=20)
        wait = self.adb(["wait-for-device"], timeout=60)
        props = {}
        for key in ("ro.build.version.sdk", "ro.build.version.release",
                    "ro.product.model", "ro.product.cpu.abi",
                    "ro.kernel.qemu"):
            res = self.shell(f"getprop {key}", timeout=15)
            props[key] = cap(res["stdout"], 80) if res["rc"] == 0 else None
        boot = self.shell("getprop sys.boot_completed", timeout=15)
        self.report["meta"]["emulator"] = {
            "adb_devices": cap(devices["stdout"], 200),
            "wait_for_device_rc": wait["rc"],
            "sdk": props["ro.build.version.sdk"],
            "android_release": props["ro.build.version.release"],
            "model": props["ro.product.model"],
            "abi": props["ro.product.cpu.abi"],
            "qemu": props["ro.kernel.qemu"],
            "boot_completed": cap(boot["stdout"], 20),
        }
        return {"ok": wait["rc"] == 0, "sdk": props["ro.build.version.sdk"]}

    def install(self):
        res = self.adb(["install", "-r", "-g", str(self.apk)], timeout=240)
        out = (res["stdout"] + res["stderr"]).strip().splitlines()
        detail = {
            "ok": res["rc"] == 0 and any("Success" in ln for ln in out),
            "rc": res["rc"], "timed_out": res["timed_out"],
            "duration_s": res["duration_s"],
            "result_lines": [cap(ln, 200) for ln in out[-3:]],
        }
        self.report["install"] = detail
        return detail

    def package_info(self):
        dump = self.shell(f"dumpsys package {self.package}", timeout=45)
        text = dump["stdout"]
        self._package_dump = text

        def grab(pattern):
            m = re.search(pattern, text)
            return m.group(1) if m else None

        flags = grab(r"flags=\[([^\]]*)\]") or ""
        code_path = grab(r"codePath=(\S+)") or ""
        info = {
            "found": dump["rc"] == 0 and "versionCode" in text,
            "version_code": grab(r"versionCode=(\d+)"),
            "version_name": grab(r"versionName=(\S+)"),
            "target_sdk": grab(r"targetSdk=(\d+)"),
            "min_sdk": grab(r"minSdk=(\d+)"),
            "uid": grab(r"userId=(\d+)"),
            "first_install_time": grab(r"firstInstallTime=([^\n]+)"),
            "last_update_time": grab(r"lastUpdateTime=([^\n]+)"),
            "installer_package": grab(r"installerPackageName=(\S+)"),
            "debuggable": "DEBUGGABLE" in flags,
            "flags": [f for f in flags.split() if f.isupper() or "_" in f][:20],
            "code_path_category": ("/data/app" if code_path.startswith("/data/app")
                                   else "/system" if code_path.startswith("/system")
                                   else "other" if code_path else None),
        }
        if info["uid"]:
            self.uid = int(info["uid"])
        else:
            listed = self.shell(
                f"cmd package list packages -U {self.package}", timeout=20)
            m = re.search(r"uid:(\d+)", listed["stdout"])
            if m:
                self.uid = int(m.group(1))
                info["uid"] = m.group(1)
        self.report["package_info"] = info
        self.report["permissions"] = self._parse_permissions(text)
        return {"ok": info["found"], "version_name": info["version_name"],
                "debuggable": info["debuggable"]}

    @staticmethod
    def _parse_permissions(text):
        requested, granted, denied = [], [], []
        in_requested = False
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("requested permissions:"):
                in_requested = True
                continue
            if in_requested:
                if stripped.startswith("- ") and "permission" in stripped:
                    requested.append(stripped[2:].split()[0])
                    continue
                if stripped and not line.startswith((" ", "\t")):
                    in_requested = False
                elif stripped.endswith(":") and "permission" not in stripped:
                    in_requested = False
            m = re.match(r"([\w.]*permission\.[\w.]+): granted=(true|false)",
                         stripped)
            if m:
                (granted if m.group(2) == "true" else denied).append(m.group(1))
        return {
            "requested": sorted(set(requested)),
            "granted": sorted(set(granted)),
            "not_granted": sorted(set(denied) - set(granted)),
        }

    # -- launch / foreground --------------------------------------------

    def resolve_component(self):
        res = self.shell(
            "cmd package resolve-activity --brief "
            "-a android.intent.action.MAIN "
            f"-c android.intent.category.LAUNCHER {self.package}",
            timeout=20)
        component = None
        for line in res["stdout"].splitlines():
            line = line.strip()
            if "/" in line and line.startswith(self.package):
                component = line.split()[0]
        self.component = component
        return component

    def launch(self, label):
        """Cold-ish launch via resolved launcher component (am start -W
        timing), monkey fallback. Returns launch record."""
        if not self.component:
            self.resolve_component()
        record = {"label": label, "component": self.component}
        if self.component:
            res = self.shell(
                f"am start -W -n {shlex.quote(self.component)}", timeout=45)
            out = res["stdout"] + res["stderr"]
            record["method"] = "am start -W -n <launcher>"
            record["rc"] = res["rc"]
            for key, pat in (("status", r"Status:\s*(\S+)"),
                             ("total_time_ms", r"TotalTime:\s*(\d+)"),
                             ("wait_time_ms", r"WaitTime:\s*(\d+)"),
                             ("this_time_ms", r"ThisTime:\s*(\d+)")):
                m = re.search(pat, out)
                record[key] = int(m.group(1)) if m and m.group(1).isdigit() \
                    else (m.group(1) if m else None)
            if res["rc"] != 0 or "Error" in out:
                record["error_lines"] = [cap(ln, 200) for ln in
                                         out.splitlines() if "Error" in ln][:3]
        else:
            res = self.shell(
                f"monkey -p {self.package} "
                "-c android.intent.category.LAUNCHER 1", timeout=45)
            record["method"] = "monkey launcher (resolve-activity failed)"
            record["rc"] = res["rc"]
        time.sleep(8)
        record["top_activity"] = self.top_activity()
        record["pid"] = self.pid()
        return record

    def top_activity(self):
        res = self.shell("dumpsys activity activities", timeout=20)
        text = res["stdout"]
        for pat in (r"topResumedActivity=ActivityRecord\{[^}]*?\s"
                    r"([\w.]+/[\w.$]+)",
                    r"mResumedActivity:\s*ActivityRecord\{[^}]*?\s"
                    r"([\w.]+/[\w.$]+)",
                    r"ResumedActivity:\s*ActivityRecord\{[^}]*?\s"
                    r"([\w.]+/[\w.$]+)"):
            m = re.search(pat, text)
            if m:
                return cap(m.group(1), 160)
        focus = self.shell("dumpsys window windows", timeout=20)
        m = re.search(r"mCurrentFocus=Window\{[^}]*?\s([\w.]+/[\w.$]+)\}",
                      focus["stdout"])
        return cap(m.group(1), 160) if m else None

    def pid(self):
        res = self.shell(f"pidof {self.package}", timeout=15)
        m = re.search(r"\b(\d+)\b", res["stdout"])
        pid = int(m.group(1)) if m else None
        if pid:
            self.pids_seen.add(pid)
        return pid

    def ensure_foreground(self):
        top = self.top_activity()
        if top and top.startswith(self.package + "/"):
            return top
        self.launch("relaunch-ensure-foreground")
        return self.top_activity()

    # -- hierarchy -------------------------------------------------------

    def dump_hierarchy(self, label):
        """uiautomator dump -> parse in memory -> TEXTS ONLY record.
        Returns (screen_record, internal_nodes_for_tapping).
        The raw XML is never written anywhere."""
        self.shell("uiautomator dump /sdcard/window_dump.xml", timeout=20)
        res = self.shell("cat /sdcard/window_dump.xml", timeout=15)
        xml_text = res["stdout"]
        if "<hierarchy" not in xml_text:
            res = self.adb(["exec-out", "cat", "/sdcard/window_dump.xml"],
                           timeout=30)
            xml_text = res["stdout"]
        screen = {"label": label, "top_activity": self.top_activity()}
        nodes = []
        if "<hierarchy" not in xml_text:
            screen["error"] = "hierarchy dump unavailable"
            self.report["screens"].append(screen)
            return screen, nodes
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError as exc:
            screen["error"] = cap(f"hierarchy XML parse failed: {exc!r}")
            self.report["screens"].append(screen)
            return screen, nodes

        texts, descs, rid_tails = [], [], []
        class_tails = collections.Counter()
        packages = collections.Counter()
        clickable = edit_texts = 0
        webview = False

        def walk(el, ancestor_bounds):
            nonlocal clickable, edit_texts, webview
            attrib = el.attrib
            bounds = attrib.get("bounds", "")
            is_clickable = attrib.get("clickable") == "true"
            tap_bounds = bounds if is_clickable else ancestor_bounds
            cls = attrib.get("class", "")
            class_tail = cls.rsplit(".", 1)[-1] if cls else ""
            if class_tail:
                class_tails[class_tail] += 1
            if "WebView" in cls:
                webview = True
            if class_tail == "EditText":
                edit_texts += 1
            if is_clickable:
                clickable += 1
            pkg = attrib.get("package", "")
            if pkg:
                packages[pkg] += 1
            text = (attrib.get("text") or "").strip()
            desc = (attrib.get("content-desc") or "").strip()
            rid = attrib.get("resource-id") or ""
            rid_tail = rid.rsplit("/", 1)[-1] if "/" in rid else ""
            if text:
                texts.append(cap(text, 140))
            if desc:
                descs.append(cap(desc, 140))
            if rid_tail:
                rid_tails.append(cap(rid_tail, 80))
            if text or desc:
                nodes.append({
                    "text": text, "desc": desc, "package": pkg,
                    "enabled": attrib.get("enabled") != "false",
                    "tap_bounds": tap_bounds,
                })
            for child in el:
                walk(child, tap_bounds)

        walk(root, None)
        screen.update({
            "node_count": sum(class_tails.values()),
            "clickable_count": clickable,
            "edit_text_count": edit_texts,
            "webview_present": webview,
            "packages_present": dict(packages.most_common(6)),
            "class_tails_top": dict(class_tails.most_common(15)),
            "texts": list(dict.fromkeys(texts))[:MAX_TEXTS_PER_SCREEN],
            "content_descs": list(dict.fromkeys(descs))[:MAX_DESCS_PER_SCREEN],
            "resource_id_tails": list(dict.fromkeys(rid_tails))[
                :MAX_RID_TAILS_PER_SCREEN],
        })
        # Residual gate per screen: drop text fields if anything
        # secret-shaped survived redaction.
        scan = residual_scan({k: screen[k] for k in
                              ("texts", "content_descs", "resource_id_tails")})
        screen["residual"] = scan
        if scan["total"] > 0:
            screen["texts"] = []
            screen["content_descs"] = []
            screen["resource_id_tails"] = []
            screen["texts_dropped_residual"] = True
        self.report["screens"].append(screen)
        return screen, nodes

    @staticmethod
    def _bounds_center(bounds):
        m = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", bounds or "")
        if not m:
            return None
        x1, y1, x2, y2 = (int(v) for v in m.groups())
        if x2 <= x1 or y2 <= y1:
            return None
        return (x1 + x2) // 2, (y1 + y2) // 2

    def find_and_tap(self, nodes, patterns):
        """Tap first enabled app-package node whose text/desc matches.
        Returns matched label shape or None."""
        compiled = [re.compile(p, re.IGNORECASE) for p in patterns]
        for node in nodes:
            if not node["enabled"] or node["package"] != self.package:
                continue
            for value in (node["text"], node["desc"]):
                if value and any(p.search(value) for p in compiled):
                    center = self._bounds_center(node["tap_bounds"])
                    if center is None:
                        continue
                    self.shell(f"input tap {center[0]} {center[1]}",
                               timeout=15)
                    self.nav_taps += 1
                    time.sleep(3)
                    return cap(value, 80)
        return None

    def navigate(self):
        for target, patterns in NAV_TARGETS:
            if self.nav_taps >= MAX_NAV_TAPS or self.past_deadline():
                self.report["navigation"].append(
                    {"target": target, "skipped": "tap/deadline budget"})
                continue
            self.ensure_foreground()
            _screen, nodes = self.dump_hierarchy(f"pre-nav:{target}")
            matched = self.find_and_tap(nodes, patterns)
            via_drawer = False
            if matched is None and target != "drawer":
                # Target may live inside the drawer: open it, retry once.
                drawer = self.find_and_tap(
                    nodes, dict(NAV_TARGETS)["drawer"])
                if drawer is not None:
                    _screen, nodes = self.dump_hierarchy(
                        f"drawer-open-for:{target}")
                    matched = self.find_and_tap(nodes, patterns)
                    via_drawer = matched is not None
            entry = {"target": target, "found": matched is not None,
                     "matched_label": matched, "via_drawer": via_drawer}
            if matched is not None:
                screen, _nodes = self.dump_hierarchy(f"nav:{target}")
                entry["resulting_top_activity"] = screen["top_activity"]
                entry["screen_text_count"] = len(screen.get("texts", []))
                top = screen["top_activity"] or ""
                if top and not top.startswith(self.package + "/"):
                    entry["left_app_package"] = True
                self.shell("input keyevent 4", timeout=15)  # BACK
                time.sleep(2)
            self.report["navigation"].append(entry)
        return {"taps": self.nav_taps,
                "targets_found": [e["target"] for e in
                                  self.report["navigation"] if e.get("found")]}

    # -- network volumes (bytes only, never destinations) ---------------

    def network_snapshot(self, label):
        snap = {"label": label}
        res = self.shell("cat /proc/net/dev", timeout=15)
        rx = tx = 0
        seen = False
        for line in res["stdout"].splitlines():
            if ":" not in line:
                continue
            iface, rest = line.split(":", 1)
            fields = rest.split()
            if iface.strip() == "lo" or len(fields) < 16:
                continue
            try:
                rx += int(fields[0])
                tx += int(fields[8])
                seen = True
            except ValueError:
                continue
        snap["proc_net_dev"] = {"rx_bytes": rx, "tx_bytes": tx} if seen else None
        snap["uid_netstats"] = None
        if self.uid is not None:
            res = self.shell(
                f"dumpsys netstats detail | grep -m 100 'uid={self.uid} '",
                timeout=45)
            uid_rx = uid_tx = 0
            hits = 0
            for m in re.finditer(r"rb=(\d+).*?tb=(\d+)", res["stdout"]):
                uid_rx += int(m.group(1))
                uid_tx += int(m.group(2))
                hits += 1
            if hits:
                snap["uid_netstats"] = {"rx_bytes": uid_rx,
                                        "tx_bytes": uid_tx,
                                        "buckets": hits}
        self.report.setdefault("network", {})[label] = snap
        return snap

    @staticmethod
    def _net_deltas(network):
        def delta(a, b, section):
            if not a or not b or not a.get(section) or not b.get(section):
                return None
            return {
                "rx_bytes": b[section]["rx_bytes"] - a[section]["rx_bytes"],
                "tx_bytes": b[section]["tx_bytes"] - a[section]["tx_bytes"],
            }
        base = network.get("baseline_after_install")
        nav = network.get("after_launch_nav")
        final = network.get("final")
        return {
            "launch_nav_proc_net_dev": delta(base, nav, "proc_net_dev"),
            "launch_nav_uid": delta(base, nav, "uid_netstats"),
            "whole_run_proc_net_dev": delta(base, final, "proc_net_dev"),
            "whole_run_uid": delta(base, final, "uid_netstats"),
        }

    # -- process / memory -------------------------------------------------

    def process_facts(self):
        pid = self.pid()
        facts = {"pid": pid, "pids_seen": sorted(self.pids_seen)}
        if pid:
            status = self.shell(f"cat /proc/{pid}/status", timeout=15)
            m = re.search(r"VmRSS:\s*(\d+)\s*kB", status["stdout"])
            facts["vm_rss_kb"] = int(m.group(1)) if m else None
            facts["proc_status_readable"] = status["rc"] == 0
            cmdline = self.shell(f"cat /proc/{pid}/cmdline", timeout=15)
            raw = cmdline["stdout"].replace("\x00", " ").strip()
            if raw == self.package:
                facts["cmdline_shape"] = "package"
            elif raw.startswith(self.package + ":"):
                facts["cmdline_shape"] = "package:" + cap(
                    raw[len(self.package) + 1:].split()[0], 40)
            elif raw:
                facts["cmdline_shape"] = "other"
            else:
                facts["cmdline_shape"] = None
        mem = self.shell(f"dumpsys meminfo {self.package}", timeout=30)
        summary = {}
        for label in ("TOTAL PSS", "TOTAL RSS", "Java Heap", "Native Heap",
                      "Code", "Stack", "Graphics", "Private Other",
                      "System"):
            m = re.search(rf"^\s*{re.escape(label)}:\s*(\d+)",
                          mem["stdout"], re.M)
            if m:
                summary[label] = int(m.group(1))
        m = re.search(r"^\s*TOTAL:\s*(\d+)", mem["stdout"], re.M)
        if m:
            summary["TOTAL"] = int(m.group(1))
        facts["meminfo_kb"] = summary or None
        self.report["process"] = facts
        return {"ok": pid is not None, "pid": pid}

    # -- logcat census ------------------------------------------------------

    def logcat_census(self):
        res = self.adb(["logcat", "-d", "-v", "threadtime"], timeout=90)
        lines = res["stdout"].splitlines()
        line_re = re.compile(
            r"^\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}\s+(\d+)\s+\d+\s+"
            r"([VDIWEF])\s+([^:]+):\s?(.*)$")
        by_level = collections.Counter()
        by_tag = collections.Counter()
        keywords = collections.Counter()
        samples = []
        parsed = app_lines = fatal = anr = 0
        lower_all = res["stdout"].lower()
        for kw in LOGCAT_KEYWORDS:
            keywords[kw] = lower_all.count(kw)
        interesting = re.compile(
            r"(?i)dataf|exoplayer|media3|okhttp|firebase|mintegral|"
            r"mbridge|admaven|webview|androidruntime|crash|anr")
        for line in lines:
            m = line_re.match(line)
            if not m:
                continue
            parsed += 1
            pid_s, level, tag, _msg = m.groups()
            by_level[level] += 1
            by_tag[cap(tag.strip(), 60)] += 1
            if "FATAL EXCEPTION" in line:
                fatal += 1
            if "ANR in" in line:
                anr += 1
            is_app = pid_s.isdigit() and int(pid_s) in self.pids_seen
            if is_app:
                app_lines += 1
            if len(samples) < MAX_LOGCAT_SAMPLES and (
                    is_app or interesting.search(tag)):
                samples.append(cap(line, 240))
        scan = residual_scan("\n".join(samples))
        dropped = scan["total"] > 0
        census = {
            "total_lines": len(lines),
            "parsed_lines": parsed,
            "app_pid_lines": app_lines,
            "by_level": dict(by_level.most_common()),
            "top_tags": dict(by_tag.most_common(40)),
            "keyword_counts": dict(keywords),
            "fatal_exception_count": fatal,
            "anr_mention_count": anr,
            "samples": [] if dropped else samples,
            "samples_dropped_residual": dropped,
            "residual": scan,
            "note": "logcat cleared before cold launch; census covers "
                    "this run only",
        }
        self.report["logcat"] = census
        return {"lines": len(lines), "fatal": fatal,
                "samples_dropped": dropped}

    def crash_facts(self):
        crash = self.adb(["logcat", "-b", "crash", "-d"], timeout=30)
        dropbox = self.shell("dumpsys dropbox", timeout=30)
        entries = []
        for line in dropbox["stdout"].splitlines():
            m = re.match(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+"
                         r"([\w_]+)", line.strip())
            if m and ("crash" in m.group(2) or "anr" in m.group(2)):
                entries.append({"time": m.group(1), "type": m.group(2)})
        facts = {
            "crash_buffer_lines": len(crash["stdout"].splitlines()),
            "crash_buffer_fatal": crash["stdout"].count("FATAL EXCEPTION"),
            "dropbox_crash_anr_entries": entries[:20],
        }
        self.report["crash"] = facts
        return facts

    # -- file census ---------------------------------------------------------

    def file_census(self):
        facts = {}
        run_as = self.shell(f"run-as {self.package} ls -la", timeout=20)
        facts["run_as"] = {
            "accessible": run_as["rc"] == 0,
            "rc": run_as["rc"],
            "detail": cap((run_as["stdout"] + run_as["stderr"]).strip()
                          .splitlines()[0], 160)
            if (run_as["stdout"] + run_as["stderr"]).strip() else None,
        }
        if run_as["rc"] == 0:
            names = []
            for line in run_as["stdout"].splitlines():
                parts = line.split()
                if len(parts) >= 8 and parts[-1] not in (".", ".."):
                    names.append(cap(parts[-1], 80))
            facts["run_as"]["entries"] = names[:60]
            for sub in ("shared_prefs", "databases", "files", "cache"):
                sub_res = self.shell(
                    f"run-as {self.package} ls {sub}", timeout=15)
                if sub_res["rc"] == 0:
                    facts.setdefault("app_data_subdirs", {})[sub] = [
                        cap(ln, 80) for ln in
                        sub_res["stdout"].splitlines() if ln.strip()][:40]
        data_ls = self.shell(f"ls -la /data/data/{self.package}", timeout=15)
        facts["data_dir_ls"] = {
            "accessible": data_ls["rc"] == 0,
            "rc": data_ls["rc"],
            "detail": cap((data_ls["stdout"] + data_ls["stderr"]).strip()
                          .splitlines()[0], 160)
            if (data_ls["stdout"] + data_ls["stderr"]).strip() else None,
        }
        ext = self.shell(
            f"find /sdcard/Android/data/{self.package} -maxdepth 3 "
            "-type f 2>/dev/null", timeout=20)
        ext_files = [ln.strip() for ln in ext["stdout"].splitlines()
                     if ln.strip()]
        entries = [cap(p.replace(f"/sdcard/Android/data/{self.package}",
                                  "<ext-data>"), 140)
                   for p in ext_files[:100]]
        scan = residual_scan("\n".join(entries))
        facts["external_data"] = {
            "file_count": len(ext_files),
            "entries": [] if scan["total"] > 0 else entries,
            "entries_dropped_residual": scan["total"] > 0,
        }
        self.report["files"] = facts
        return {"run_as_accessible": facts["run_as"]["accessible"],
                "external_files": len(ext_files)}

    # -- dataf runtime-read evidence shape -----------------------------------

    def dataf_runtime(self):
        facts = {}
        logcat = self.report.get("logcat", {})
        kw = logcat.get("keyword_counts", {})
        facts["logcat_mentions"] = {
            k: kw.get(k, 0) for k in ("dataf", ".dataf", "asset")}
        pid = self.pid()
        maps = {"pid": pid, "accessible": False}
        if pid:
            res = self.shell(f"cat /proc/{pid}/maps", timeout=20)
            lines = [ln for ln in res["stdout"].splitlines() if ln.strip()]
            if res["rc"] == 0 and lines:
                categories = collections.Counter()
                so_names = collections.Counter()
                dataf_hits = 0
                for line in lines:
                    if "dataf" in line.lower():
                        dataf_hits += 1
                    parts = line.split(None, 5)
                    path = parts[5].strip() if len(parts) > 5 else ""
                    if not path:
                        categories["anonymous"] += 1
                    elif path.startswith("["):
                        categories[path.split("]")[0] + "]"] += 1
                    elif path.startswith("/system") or \
                            path.startswith("/apex"):
                        categories["system"] += 1
                    elif path.startswith("/data/app"):
                        categories["app_install"] += 1
                    elif path.startswith("/data/"):
                        categories["app_data_or_other_data"] += 1
                    elif path.startswith("/dev"):
                        categories["dev"] += 1
                    elif "memfd" in path:
                        categories["memfd"] += 1
                    else:
                        categories["other"] += 1
                    base = path.rsplit("/", 1)[-1]
                    if base.endswith(".so"):
                        so_names[cap(base, 80)] += 1
                maps.update({
                    "accessible": True,
                    "line_count": len(lines),
                    "categories": dict(categories.most_common()),
                    "dataf_mentions": dataf_hits,
                    "distinct_so_count": len(so_names),
                    "so_basenames_top": dict(so_names.most_common(30)),
                })
            else:
                maps["detail"] = cap(
                    (res["stdout"] + res["stderr"]).strip().splitlines()[0],
                    160) if (res["stdout"] + res["stderr"]).strip() else None
        facts["proc_maps"] = maps
        self.report["dataf_runtime"] = facts
        return {"maps_accessible": maps["accessible"],
                "logcat_dataf": facts["logcat_mentions"].get("dataf")}

    # -- offline relaunch -------------------------------------------------------

    def offline_relaunch(self):
        record = {}
        try:
            wifi_off = self.shell("svc wifi disable", timeout=20)
            data_off = self.shell("svc data disable", timeout=20)
            self.connectivity_disabled = True
            record["disable"] = {
                "wifi_rc": wifi_off["rc"], "data_rc": data_off["rc"]}
            time.sleep(2)
            self.shell(f"am force-stop {self.package}", timeout=20)
            time.sleep(1)
            record["launch"] = self.launch("offline-relaunch")
            screen, _nodes = self.dump_hierarchy("offline-relaunch")
            record["screen_label"] = screen["label"]
            record["screen_text_count"] = len(screen.get("texts", []))
        finally:
            wifi_on = self.shell("svc wifi enable", timeout=20)
            data_on = self.shell("svc data enable", timeout=20)
            self.connectivity_disabled = False
            record["reenable"] = {
                "wifi_rc": wifi_on["rc"], "data_rc": data_on["rc"]}
            time.sleep(4)
        self.report["offline"] = record
        return {"top_activity": (record.get("launch") or {}).get(
            "top_activity")}

    # -- synthetic deep link ------------------------------------------------------

    def deep_link(self):
        record = {"intent_shape": "VIEW + application/x-mpegURL + "
                                  "legal test HLS (test-streams.mux.dev)"}
        component = None
        dump_text = getattr(self, "_package_dump", "")
        for line in dump_text.splitlines():
            if "externalplayback" not in line.lower():
                continue
            m = re.search(r"([\w.]+)/([\w.$]+)", line)
            if m and "externalplayback" in m.group(2).lower():
                component = f"{m.group(1)}/{m.group(2)}"
                break
        record["external_playback_component"] = component
        base = ("am start -W -a android.intent.action.VIEW "
                f"-d {shlex.quote(TEST_STREAM_URL)} "
                "-t application/x-mpegURL")
        if component:
            cmd = base + f" -n {shlex.quote(component)}"
            record["method"] = "explicit component"
        else:
            cmd = base
            record["method"] = "implicit VIEW (no ExternalPlayback " \
                               "component found in package dump)"
        res = self.shell(cmd, timeout=45)
        out = res["stdout"] + res["stderr"]
        record["rc"] = res["rc"]
        m = re.search(r"Status:\s*(\S+)", out)
        record["status"] = m.group(1) if m else None
        if "Error" in out:
            record["error_lines"] = [cap(ln, 200) for ln in
                                     out.splitlines() if "Error" in ln][:3]
        time.sleep(6)
        record["top_activity_after"] = self.top_activity()
        screen, _nodes = self.dump_hierarchy("deeplink-test-hls")
        record["screen_text_count"] = len(screen.get("texts", []))
        record["webview_present"] = screen.get("webview_present")
        self.shell("input keyevent 4", timeout=15)  # BACK out of player
        time.sleep(2)
        record["back_pressed"] = True
        record["top_activity_after_back"] = self.top_activity()
        self.report["deep_link"] = record
        return {"method": record["method"],
                "top_activity_after": record["top_activity_after"]}

    # -- orchestration --------------------------------------------------------------

    def run_all(self):
        apk_bytes = self.apk.read_bytes()
        self.report["meta"]["apk"] = {
            "name": self.apk.name,
            "size_bytes": len(apk_bytes),
            # Full digest would be redacted as long hex; workflow already
            # hash-verified the APK, a prefix is enough to tie evidence.
            "sha256_prefix16": hashlib.sha256(apk_bytes).hexdigest()[:16],
        }
        self.step("device_facts", self.device_facts)
        self.step("install", self.install)
        self.step("package_info", self.package_info)
        self.step("network_baseline",
                  lambda: self.network_snapshot("baseline_after_install"))
        self.step("logcat_clear",
                  lambda: {"rc": self.adb(["logcat", "-c"], timeout=20)["rc"]})

        def cold_launch():
            record = self.launch("cold-launch")
            self.report["launch"] = record
            screen, _nodes = self.dump_hierarchy("cold-launch-home")
            record["home_screen_text_count"] = len(screen.get("texts", []))
            return {"component": record["component"],
                    "total_time_ms": record.get("total_time_ms"),
                    "top_activity": record["top_activity"]}
        self.step("cold_launch", cold_launch)

        self.step("navigation", self.navigate, optional=True)
        self.step("network_after_launch_nav",
                  lambda: self.network_snapshot("after_launch_nav"))
        self.step("process_facts", self.process_facts)
        self.step("offline_relaunch", self.offline_relaunch, optional=True)
        self.step("deep_link_synthetic", self.deep_link, optional=True)
        self.step("file_census", self.file_census, optional=True)
        self.step("logcat_census", self.logcat_census)
        self.step("crash_facts", self.crash_facts)
        self.step("dataf_runtime", self.dataf_runtime, optional=True)
        self.step("network_final",
                  lambda: self.network_snapshot("final"))
        if "network" in self.report:
            self.report["network"]["deltas"] = self._net_deltas(
                self.report["network"])
        # Leave the device clean and online no matter what happened.
        if self.connectivity_disabled:
            self.shell("svc wifi enable", timeout=20)
            self.shell("svc data enable", timeout=20)
            self.connectivity_disabled = False
        self.shell(f"am force-stop {self.package}", timeout=20)
        self.report["meta"]["finished_utc"] = utc_now()
        self.report["meta"]["duration_s"] = round(self.elapsed(), 1)
        return self.report


def render_md(report):
    meta = report.get("meta", {})
    emu = meta.get("emulator", {})
    install = report.get("install", {})
    pkg = report.get("package_info", {})
    launch = report.get("launch", {})
    perms = report.get("permissions", {})
    logcat = report.get("logcat", {})
    crash = report.get("crash", {})
    offline = report.get("offline", {})
    deep = report.get("deep_link", {})
    files = report.get("files", {})
    dataf = report.get("dataf_runtime", {})
    net = report.get("network", {}).get("deltas", {})
    lines = [
        "# Cricfy runtime census (round 4, slice A)",
        "",
        f"- Package: `{meta.get('package')}`; APK "
        f"`{meta.get('apk', {}).get('name')}` "
        f"({meta.get('apk', {}).get('size_bytes')} B, sha256 prefix "
        f"`{meta.get('apk', {}).get('sha256_prefix16')}`)",
        f"- Emulator: SDK {emu.get('sdk')} (Android "
        f"{emu.get('android_release')}), {emu.get('model')}, "
        f"{emu.get('abi')}; run {meta.get('duration_s')} s",
        "- Behaviour shape only: no stream URLs, keys, tokens, or "
        "backend hostnames. Raw hierarchy XML never written.",
        "",
        "## Headline",
        "",
        f"- Install: ok={install.get('ok')} rc={install.get('rc')} "
        f"{install.get('result_lines')}",
        f"- Version: {pkg.get('version_name')} ({pkg.get('version_code')}), "
        f"targetSdk {pkg.get('target_sdk')}, debuggable={pkg.get('debuggable')}",
        f"- Launcher: `{launch.get('component')}`, am-start total "
        f"{launch.get('total_time_ms')} ms, top after launch "
        f"`{launch.get('top_activity')}`",
        f"- Permissions: {len(perms.get('requested', []))} requested, "
        f"{len(perms.get('granted', []))} granted "
        f"{perms.get('granted')}",
        f"- Logcat: {logcat.get('total_lines')} lines, "
        f"{logcat.get('app_pid_lines')} app-pid, fatal="
        f"{logcat.get('fatal_exception_count')}, anr="
        f"{logcat.get('anr_mention_count')}, samples dropped="
        f"{logcat.get('samples_dropped_residual')}",
        f"- Crash buffer fatal={crash.get('crash_buffer_fatal')}, "
        f"dropbox crash/ANR entries="
        f"{len(crash.get('dropbox_crash_anr_entries', []))}",
        f"- Network deltas (bytes): {net}",
        f"- Offline relaunch top: "
        f"`{(offline.get('launch') or {}).get('top_activity')}` "
        f"(screen texts: {offline.get('screen_text_count')})",
        f"- Synthetic deep link: {deep.get('method')}, component "
        f"`{deep.get('external_playback_component')}`, top after "
        f"`{deep.get('top_activity_after')}`",
        f"- Files: run-as accessible="
        f"{files.get('run_as', {}).get('accessible')}, external-data "
        f"files={files.get('external_data', {}).get('file_count')}",
        f"- dataf runtime: logcat mentions {dataf.get('logcat_mentions')}, "
        f"maps accessible={dataf.get('proc_maps', {}).get('accessible')}, "
        f"maps dataf mentions="
        f"{dataf.get('proc_maps', {}).get('dataf_mentions')}",
        "",
        "## Steps",
        "",
        "| step | ok | seconds |",
        "|---|---|---|",
    ]
    for entry in report.get("steps", []):
        lines.append(f"| {entry['name']} | {entry['ok']} | "
                     f"{entry['duration_s']} |")
    lines += ["", "## Screens (hierarchy texts only)", ""]
    for screen in report.get("screens", []):
        lines.append(
            f"- **{screen['label']}** top=`{screen.get('top_activity')}` "
            f"nodes={screen.get('node_count')} clickable="
            f"{screen.get('clickable_count')} webview="
            f"{screen.get('webview_present')}")
        if screen.get("error"):
            lines.append(f"  - error: {screen['error']}")
        texts = screen.get("texts", [])
        if texts:
            lines.append("  - texts: " + " | ".join(texts[:40]))
        descs = screen.get("content_descs", [])
        if descs:
            lines.append("  - content-descs: " + " | ".join(descs[:25]))
    lines += ["", "## Navigation", ""]
    for entry in report.get("navigation", []):
        lines.append(f"- {entry}")
    lines += ["", "## Logcat top tags", "",
              f"{logcat.get('top_tags')}", "",
              "## Residual scan (final)", "",
              f"{report.get('residual_final')}", ""]
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", required=True)
    parser.add_argument("--out-dir", default="out")
    parser.add_argument("--package", default=DEFAULT_PACKAGE)
    parser.add_argument("--serial", default=None,
                        help="adb serial (default: only device)")
    args = parser.parse_args(argv)

    apk = Path(args.apk)
    if not apk.is_file():
        print(f"::error::runtime4: APK not found: {apk}", file=sys.stderr)
        return 2
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    runner = Runner(apk, out_dir, args.package, args.serial)
    report = runner.run_all()

    # Final redaction sweep + residual gate over the whole structure.
    report = redact_obj(report)
    scan = residual_scan(report)
    dropped = []
    if scan["total"] > 0:
        if report.get("logcat", {}).get("samples"):
            report["logcat"]["samples"] = []
            dropped.append("logcat.samples")
        for screen in report.get("screens", []):
            for key in ("texts", "content_descs", "resource_id_tails"):
                if screen.get(key):
                    screen[key] = []
            dropped.append(f"screens[{screen.get('label')}].texts")
        if report.get("files", {}).get("external_data", {}).get("entries"):
            report["files"]["external_data"]["entries"] = []
            dropped.append("files.external_data.entries")
        report = redact_obj(report)
        scan = residual_scan(report)
    report["residual_final"] = scan
    report["residual_dropped_fields"] = dropped

    (out_dir / "runtime4.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8")
    md = redact_text(render_md(report))
    if residual_scan(md)["total"] > 0:
        md = ("# Cricfy runtime census (round 4, slice A)\n\n"
              "Markdown dropped: residual secret-shaped content after "
              "redaction. See runtime4.json headline fields.\n")
    (out_dir / "runtime4.md").write_text(md, encoding="utf-8")
    print(f"runtime4: wrote {out_dir / 'runtime4.json'} and "
          f"{out_dir / 'runtime4.md'} "
          f"(install_ok={report.get('install', {}).get('ok')}, "
          f"screens={len(report.get('screens', []))}, "
          f"residual_total={scan['total']})", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
