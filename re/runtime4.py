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

System-dialog hygiene (CI run 50047211145: every hierarchy dump was
the 'Pixel Launcher isn't responding' ANR dialog and cold-launch top
was Chrome FirstRunActivity, so navigation saw no app labels):
before cold launch, Chrome is disabled (pm disable-user, rc
recorded), any system ANR/stopped dialog is dismissed, and HOME/BACK
clears a foreign foreground. Before EVERY hierarchy capture the same
dismissal runs -- tap Wait/Close app/OK only when the dialog title
and button belong to a system package (never the app package, so an
app ad/dialog can never be tapped) -- then wait for the app top
activity (BACK out of Chrome/chooser, relaunch from launcher) and
re-dump, bounded, until the texts are not the ANR dialog.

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
# System-dialog dismissal: only these packages may own a tappable
# ANR/stopped dialog. The app package is explicitly excluded in
# _system_dialog, so an in-app ad or app dialog is never tapped.
SYSTEM_DIALOG_PACKAGES = {
    "android",
    "com.android.systemui",
    "com.google.android.apps.nexuslauncher",   # Pixel Launcher
    "com.android.launcher3",
    "com.android.launcher",
}
LAUNCHER_PACKAGES = (
    "com.google.android.apps.nexuslauncher",
    "com.android.launcher3",
    "com.android.launcher",
)
SYSTEM_DIALOG_RE = re.compile(
    r"isn[’']?t responding|is not responding|keeps stopping|"
    r"has stopped|isn[’']?t working", re.IGNORECASE)
# First dismissal prefers Wait (keeps the launcher alive); if the
# dialog is still there on the next dump, Wait did not clear it, so
# Close app goes first. OK is only ever tapped alongside an
# ANR/stopped title from a system package.
SYSTEM_DIALOG_BUTTONS_FIRST = ("wait", "close app", "ok")
SYSTEM_DIALOG_BUTTONS_RETRY = ("close app", "wait", "ok")
MAX_DIALOG_ATTEMPTS = 6        # bounded capture/dismiss/re-dump loop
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
            "system_dialogs": [],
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

    @staticmethod
    def _is_launcher_top(top):
        return bool(top) and top.startswith(
            tuple(pkg + "/" for pkg in LAUNCHER_PACKAGES))

    def _keyevent(self, code, name, actions=None):
        self.shell(f"input keyevent {code}", timeout=15)
        if actions is not None:
            actions.append(name)

    def wait_for_app_top(self, timeout_s=18, wait_past_splash=True,
                         allow_relaunch=True, label="wait"):
        """Poll until the app package is the top activity.

        A foreign foreground (Chrome FirstRun, a chooser, another
        app) is backed out of, bounded; sitting on the launcher
        after a launch attempt gets one relaunch. Splash counts as
        the app but, when wait_past_splash, polling continues until
        a non-splash app activity (e.g. MainActivity) or timeout,
        so the following hierarchy capture sees real app texts."""
        deadline = time.monotonic() + timeout_s
        polls = backs = relaunches = idle_polls = 0
        actions = []
        last_top = None
        while True:
            polls += 1
            last_top = self.top_activity()
            if last_top and last_top.startswith(self.package + "/"):
                if wait_past_splash and "splash" in last_top.lower() \
                        and time.monotonic() < deadline:
                    time.sleep(2)
                    continue
                return {"ok": True, "top_activity": last_top,
                        "polls": polls, "actions": actions}
            if time.monotonic() >= deadline:
                break
            if last_top and "/" in last_top \
                    and not self._is_launcher_top(last_top) \
                    and not last_top.startswith("com.android.systemui/") \
                    and backs < 2:
                # Chrome FirstRun / resolver / other app in front:
                # BACK should return to the app (or the launcher,
                # from where the relaunch below recovers).
                self._keyevent(4, f"BACK_from_{last_top.split('/')[0]}",
                               actions)
                backs += 1
                time.sleep(2)
                continue
            if allow_relaunch and relaunches < 1 and polls >= 2:
                relaunches += 1
                actions.append("relaunch_from_launcher_or_none")
                self._start_app(f"{label}-wait-relaunch")
                continue
            # Launcher/systemui/nothing stays on top despite the
            # relaunch: likely a system dialog overlay, which the
            # capture loop dismisses -- don't burn the full deadline.
            idle_polls += 1
            if idle_polls >= 4:
                break
            time.sleep(2)
        return {"ok": bool(last_top and last_top.startswith(
                    self.package + "/")),
                "top_activity": last_top, "polls": polls,
                "actions": actions}

    def prepare_for_cold_launch(self):
        """Disable Chrome, dismiss system dialogs, clear any foreign
        foreground (HOME/BACK) before the cold launch. Every rc and
        action is recorded; failures are evidence, not fatal."""
        record = {}
        chrome = self.shell("pm disable-user com.android.chrome",
                            timeout=30)
        out = (chrome["stdout"] + chrome["stderr"]).strip().splitlines()
        record["chrome_disable"] = {
            "command": "pm disable-user com.android.chrome",
            "rc": chrome["rc"], "timed_out": chrome["timed_out"],
            "output_lines": [cap(ln, 200) for ln in out[-2:]],
        }
        _capture, cleanup = self._clean_capture(
            "pre-cold-launch", expect_app=False, recover_to_app=False)
        record["dialog_cleanup"] = cleanup
        top = self.top_activity()
        record["top_before_keys"] = top
        keys = []
        if top and not self._is_launcher_top(top) \
                and not top.startswith(self.package + "/"):
            self._keyevent(4, "BACK", keys)   # e.g. Chrome FirstRun
            time.sleep(2)
        self._keyevent(3, "HOME", keys)
        time.sleep(1.5)
        record["keys"] = keys
        record["top_after_keys"] = self.top_activity()
        self.report["system_prep"] = record
        return {"chrome_disable_rc": chrome["rc"],
                "dialog_taps": cleanup["dialog_tap_count"],
                "top_after_keys": record["top_after_keys"]}

    def _start_app(self, label):
        """Fire the launcher intent (am start -W timing, monkey
        fallback) and settle briefly. No top-activity waiting --
        launch()/wait_for_app_top own that, so dialog recovery can
        call this without recursion."""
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
        time.sleep(2)
        return record

    def launch(self, label, wait_past_splash=True):
        """Cold-ish launch, then wait (bounded) for the app top
        activity -- backing out of Chrome/chooser or relaunching
        from the launcher as needed -- before recording top/pid."""
        record = self._start_app(label)
        record["wait_for_app_top"] = self.wait_for_app_top(
            timeout_s=18, wait_past_splash=wait_past_splash,
            allow_relaunch=True, label=label)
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

    def _capture_hierarchy(self):
        """One raw uiautomator dump -> parse in memory -> TEXTS ONLY
        screen fields + internal nodes for tapping. The raw XML is
        never written anywhere. Callers go through _clean_capture /
        dump_hierarchy, which dismiss system dialogs and re-dump."""
        self.shell("uiautomator dump /sdcard/window_dump.xml", timeout=20)
        res = self.shell("cat /sdcard/window_dump.xml", timeout=15)
        xml_text = res["stdout"]
        if "<hierarchy" not in xml_text:
            res = self.adb(["exec-out", "cat", "/sdcard/window_dump.xml"],
                           timeout=30)
            xml_text = res["stdout"]
        screen = {}
        nodes = []
        if "<hierarchy" not in xml_text:
            return {"error": "hierarchy dump unavailable",
                    "screen": screen, "nodes": nodes}
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError as exc:
            return {"error": cap(f"hierarchy XML parse failed: {exc!r}"),
                    "screen": screen, "nodes": nodes}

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
        return {"error": None, "screen": screen, "nodes": nodes}

    def _system_dialog(self, capture):
        """Detect a system ANR/stopped dialog in a capture.

        Returns {title, buttons:[node,...]} or None. Both the title
        node and any button node must belong to a system package
        (SYSTEM_DIALOG_PACKAGES) -- a node from the app package can
        never qualify, so an in-app ad/app dialog is never tapped.
        A package-less node qualifies only when no app-package node
        is present at all (the dump is the top window; an app ad
        would carry the app package) and, for buttons, only for the
        unambiguous Wait/Close app labels, never a bare OK."""
        nodes = capture.get("nodes") or []
        app_present = any(n["package"] == self.package for n in nodes)

        def system_owned(node, allow_bare_ok=True):
            pkg = node["package"]
            if pkg == self.package:
                return False
            if pkg in SYSTEM_DIALOG_PACKAGES:
                return True
            if not pkg and not app_present:
                label = (node["text"] or node["desc"]).strip().lower()
                return allow_bare_ok or label in ("wait", "close app")
            return False

        titles = [n for n in nodes
                  if system_owned(n)
                  and SYSTEM_DIALOG_RE.search(
                      n["text"] or n["desc"] or "")]
        if not titles:
            return None
        buttons = []
        for node in nodes:
            label = (node["text"] or node["desc"]).strip().lower()
            if label in SYSTEM_DIALOG_BUTTONS_FIRST \
                    and node["enabled"] \
                    and system_owned(node, allow_bare_ok=False) \
                    and self._bounds_center(node["tap_bounds"]):
                buttons.append(node)
        title = titles[0]["text"] or titles[0]["desc"]
        return {"title": cap(title, 140), "buttons": buttons}

    def _clean_capture(self, context, expect_app=True,
                       recover_to_app=True):
        """Capture, dismissing system dialogs and recovering the app
        foreground, re-dumping until the texts are not an ANR dialog
        (and, when expect_app, the app is top) or the bounded retry
        budget runs out. Returns (capture, cleanup_record). A clean
        first capture is reused as-is -- no extra dump is paid for
        on the happy path, so navigation sees the app's own texts."""
        cleanup = {"context": context, "attempts": 0, "clean": False,
                   "dialog_detected": False, "dialog_titles": [],
                   "dialog_taps": [], "dialog_tap_count": 0,
                   "actions": [], "waits": [],
                   "final_top_activity": None}
        capture = {"error": "no capture attempted", "screen": {},
                   "nodes": []}
        relaunches = backs = 0
        for attempt in range(MAX_DIALOG_ATTEMPTS):
            cleanup["attempts"] = attempt + 1
            capture = self._capture_hierarchy()
            if capture["error"]:
                cleanup["actions"].append(
                    f"dump_error_retry_{attempt + 1}")
                time.sleep(2)
                continue
            dialog = self._system_dialog(capture)
            if dialog is not None:
                cleanup["dialog_detected"] = True
                if dialog["title"] not in cleanup["dialog_titles"]:
                    cleanup["dialog_titles"].append(dialog["title"])
                order = SYSTEM_DIALOG_BUTTONS_FIRST \
                    if not cleanup["dialog_taps"] \
                    else SYSTEM_DIALOG_BUTTONS_RETRY
                button = None
                for wanted in order:
                    for node in dialog["buttons"]:
                        label = (node["text"] or node["desc"]) \
                            .strip().lower()
                        if label == wanted:
                            button = node
                            break
                    if button is not None:
                        break
                if button is not None:
                    center = self._bounds_center(button["tap_bounds"])
                    self.shell(f"input tap {center[0]} {center[1]}",
                               timeout=15)
                    tap = {"context": context, "attempt": attempt + 1,
                           "button": cap(button["text"]
                                         or button["desc"], 40),
                           "button_package": button["package"] or None,
                           "dialog_title": dialog["title"]}
                    cleanup["dialog_taps"].append(tap)
                    self.report["system_dialogs"].append(tap)
                    time.sleep(2.5)
                    continue
                if backs < 2:
                    # Dialog with no tappable system button: BACK.
                    self._keyevent(4, "BACK_no_dialog_button",
                                   cleanup["actions"])
                    backs += 1
                    time.sleep(2)
                    continue
                break
            if not expect_app:
                cleanup["clean"] = True
                break
            top = self.top_activity()
            cleanup["final_top_activity"] = top
            if top and top.startswith(self.package + "/"):
                if "splash" in top.lower() \
                        and not context.startswith("offline") \
                        and attempt < 3:
                    # App is front but still Splash (e.g. restarted
                    # by a dialog dismissal): wait and re-dump so
                    # navigation sees MainActivity texts, not Splash.
                    cleanup["actions"].append("wait_past_splash")
                    time.sleep(2.5)
                    continue
                cleanup["clean"] = True
                break
            if not recover_to_app:
                # Observe-only capture (deep link): give the app a
                # brief chance to come to front, but never BACK or
                # relaunch away from whatever handling is shown.
                if attempt < 2:
                    cleanup["actions"].append("wait_for_app_top")
                    time.sleep(2.5)
                    continue
                break
            if top and "/" in top \
                    and not self._is_launcher_top(top) \
                    and not top.startswith("com.android.systemui/") \
                    and backs < 2:
                # Chrome FirstRun / chooser / other app in front.
                self._keyevent(4, f"BACK_from_{top.split('/')[0]}",
                               cleanup["actions"])
                backs += 1
                time.sleep(2)
                cleanup["waits"].append(self.wait_for_app_top(
                    timeout_s=6, wait_past_splash=False,
                    allow_relaunch=False, label=context))
                continue
            if relaunches < 2:
                # Launcher / systemui / nothing in front, or BACKs
                # exhausted: HOME (if a foreign app is still up),
                # then relaunch the app and wait for its top.
                if top and not self._is_launcher_top(top):
                    self._keyevent(3, "HOME_before_relaunch",
                                   cleanup["actions"])
                    time.sleep(1)
                relaunches += 1
                cleanup["actions"].append("relaunch_app")
                self._start_app(f"{context}-dialog-recovery")
                cleanup["waits"].append(self.wait_for_app_top(
                    timeout_s=12, wait_past_splash=True,
                    allow_relaunch=False, label=context))
                continue
            break
        cleanup["dialog_tap_count"] = len(cleanup["dialog_taps"])
        cleanup["relaunches"] = relaunches
        cleanup["backs"] = backs
        return capture, cleanup

    def dump_hierarchy(self, label, expect_app=True,
                       recover_to_app=True):
        """Hierarchy capture with system-dialog dismissal first (see
        _clean_capture). Returns (screen_record, nodes_for_tapping);
        the screen carries its dialog_cleanup record as evidence."""
        capture, cleanup = self._clean_capture(
            label, expect_app=expect_app, recover_to_app=recover_to_app)
        screen = {"label": label, "top_activity": self.top_activity(),
                  "dialog_cleanup": cleanup}
        cleanup["final_top_activity"] = screen["top_activity"]
        if capture["error"]:
            screen["error"] = capture["error"]
            self.report["screens"].append(screen)
            return screen, []
        screen.update(capture["screen"])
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
        return screen, capture["nodes"]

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
            # dump_hierarchy dismisses any system ANR dialog and
            # recovers the app foreground first, so nodes here are
            # the app's own (MainActivity) labels, not the dialog's.
            pre_screen, nodes = self.dump_hierarchy(f"pre-nav:{target}")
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
                     "matched_label": matched, "via_drawer": via_drawer,
                     "pre_nav_top_activity":
                         pre_screen.get("top_activity"),
                     "pre_nav_text_count":
                         len(pre_screen.get("texts", []))}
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

    @staticmethod
    def _parse_netstats_detail(text, uid):
        """Sum rb/tb buckets for one uid from `dumpsys netstats
        detail` output (in memory only, never recorded raw).

        The old grep for 'uid=<uid> ' matched only the header line;
        the bucket lines that carry rb=/tb= follow it and contain
        no uid, so hits were always 0 and uid_netstats was None.
        This is a state machine instead: a uid header (variants:
        uid=10123, uid="10123", uid: 10123, uid=-1 for device
        totals) sets the current uid/set, and following bucket
        lines (rb=/tb=, also rxBytes=/txBytes=, rx_bytes=/tx_bytes=)
        count while that uid is current. A header with no buckets
        yet (fresh install, no traffic) is a valid 0/0."""
        uid_re = re.compile(r"(?i)\buid[=:\s\"']*(-?\d+)")
        set_re = re.compile(r"\bset=([A-Za-z_]+)")
        rx_re = re.compile(r"(?i)\b(?:rb|rx_?bytes)[=:\s]*(\d+)")
        tx_re = re.compile(r"(?i)\b(?:tb|tx_?bytes)[=:\s]*(\d+)")
        current_uid = None
        current_set = None
        rx = tx = buckets = 0
        header_seen = False
        sets_seen = set()
        for line in text.splitlines():
            m = uid_re.search(line)
            if m:
                current_uid = int(m.group(1))
                sm = set_re.search(line)
                current_set = sm.group(1) if sm else None
                if current_uid == uid:
                    header_seen = True
            rxm = rx_re.search(line)
            txm = tx_re.search(line)
            if rxm and txm and current_uid == uid:
                rx += int(rxm.group(1))
                tx += int(txm.group(1))
                buckets += 1
                if current_set:
                    sets_seen.add(current_set)
        return {"rx_bytes": rx, "tx_bytes": tx, "buckets": buckets,
                "header_seen": header_seen,
                "sets_seen": sorted(sets_seen)}

    def _uid_network(self):
        """Uid byte volumes with recorded fallbacks, in order:
        dumpsys netstats detail --uid, full dumpsys netstats detail,
        /proc/uid_stat/<uid>/tcp_rcv+tcp_snd, /proc/net/xt_qtaguid.
        Returns (uid_netstats_or_None, attempts) -- every attempt's
        source/rc/outcome is recorded, success or not. The `source`
        label is normalised so deltas only ever subtract like from
        like (see _net_deltas)."""
        attempts = []
        if self.uid is None:
            return None, [{"source": None, "ok": False,
                           "detail": "uid unknown"}]
        for command in (f"dumpsys netstats detail --uid {self.uid}",
                        "dumpsys netstats detail"):
            res = self.shell(command, timeout=45)
            parsed = self._parse_netstats_detail(res["stdout"], self.uid)
            # Header-only counts as a valid 0/0 only on a clean rc,
            # so an unsupported --uid variant echoing the uid in an
            # error cannot masquerade as zero traffic.
            ok = parsed["buckets"] > 0 or \
                (parsed["header_seen"] and res["rc"] == 0)
            attempts.append({
                "source": command, "rc": res["rc"],
                "timed_out": res["timed_out"], "ok": ok,
                "buckets": parsed["buckets"],
                "header_seen": parsed["header_seen"]})
            if ok:
                return {"rx_bytes": parsed["rx_bytes"],
                        "tx_bytes": parsed["tx_bytes"],
                        "buckets": parsed["buckets"],
                        "sets_seen": parsed["sets_seen"],
                        "source": "dumpsys_netstats_detail"}, attempts
        # Fallback: per-uid TCP counters (often unreadable on modern
        # Android -- inaccessibility is recorded, not hidden).
        res = self.shell(
            f"cat /proc/uid_stat/{self.uid}/tcp_rcv "
            f"/proc/uid_stat/{self.uid}/tcp_snd", timeout=15)
        ints = re.findall(r"^\s*(\d+)\s*$", res["stdout"], re.M)
        ok = res["rc"] == 0 and len(ints) >= 2
        detail = None
        if not ok:
            lines = (res["stdout"] + res["stderr"]).strip().splitlines()
            detail = cap(lines[0], 160) if lines else None
        attempts.append({"source": "/proc/uid_stat/<uid>/tcp_rcv+tcp_snd",
                         "rc": res["rc"], "ok": ok, "detail": detail})
        if ok:
            return {"rx_bytes": int(ints[0]), "tx_bytes": int(ints[1]),
                    "buckets": None, "source": "proc_uid_stat_tcp"}, \
                attempts
        # Last resort: qtaguid stats (idx iface tag uid set rx_bytes
        # rx_packets tx_bytes tx_packets ...), summed over ifaces/sets.
        res = self.shell("cat /proc/net/xt_qtaguid/stats", timeout=20)
        rx = tx = hits = 0
        for line in res["stdout"].splitlines():
            fields = line.split()
            if len(fields) < 8 or fields[3] != str(self.uid):
                continue
            try:
                rx += int(fields[5])
                tx += int(fields[7])
                hits += 1
            except ValueError:
                continue
        attempts.append({"source": "/proc/net/xt_qtaguid/stats",
                         "rc": res["rc"], "ok": hits > 0, "hits": hits})
        if hits:
            return {"rx_bytes": rx, "tx_bytes": tx, "buckets": hits,
                    "source": "proc_net_xt_qtaguid"}, attempts
        return None, attempts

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
        snap["uid_netstats"], snap["uid_netstats_attempts"] = \
            self._uid_network()
        self.report.setdefault("network", {})[label] = snap
        return snap

    @staticmethod
    def _net_deltas(network):
        def delta(a, b, section):
            if not a or not b or not a.get(section) or not b.get(section):
                return None
            # Never subtract across sources (e.g. netstats totals vs
            # /proc tcp-only counters): that delta would be fiction.
            if a[section].get("source") != b[section].get("source"):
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
            # Offline the app may legitimately stay on Splash.
            record["launch"] = self.launch("offline-relaunch",
                                           wait_past_splash=False)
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
        # Dismiss system dialogs, but do not BACK/relaunch away from
        # whatever handled the intent -- that handling is the evidence.
        screen, _nodes = self.dump_hierarchy("deeplink-test-hls",
                                             recover_to_app=False)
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
        # Chrome off, system ANR dialog dismissed, foreign foreground
        # cleared -- before the cold launch, not after it is buried.
        self.step("system_prep", self.prepare_for_cold_launch)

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
    prep = report.get("system_prep", {})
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
        f"- System prep: Chrome disable rc="
        f"{(prep.get('chrome_disable') or {}).get('rc')}, "
        f"system-dialog taps={len(report.get('system_dialogs', []))} "
        f"{report.get('system_dialogs')}",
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
        cleanup = screen.get("dialog_cleanup") or {}
        if cleanup.get("dialog_taps") or cleanup.get("actions"):
            lines.append(
                f"  - dialog cleanup: attempts={cleanup.get('attempts')} "
                f"clean={cleanup.get('clean')} "
                f"taps={cleanup.get('dialog_taps')} "
                f"actions={cleanup.get('actions')}")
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
