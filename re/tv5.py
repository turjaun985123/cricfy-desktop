#!/usr/bin/env python3
"""Cricfy RE round 5, slice B: Android TV / leanback attempt + static
leanback census.

Two legs, either of which alone produces evidence:

  * Static leg (always runs, --static-only runs ONLY this): binary
    AXML manifest census from the APK zip -- leanback/touchscreen
    features with required flags, activities with their intent-filter
    actions/categories (LEANBACK_LAUNCHER entry), application
    banner/icon/label shape, TV-related meta-data names -- plus
    resource-entry census (tv/leanback/banner-named entries, banner
    PNG dimensions from IHDR headers, layout/drawable type counts)
    and dex/arsc keyword counts. No emulator needed.
  * Dynamic leg (default): assumes the workflow booted an Android TV
    emulator image. Detects TV-ness first (leanback feature /
    ro.build.characteristics / UiMode); if the image is not TV (or
    no device answers) it records a graceful verdict and stops --
    the static census is the fallback evidence. On a TV image it
    installs the APK, resolves the LEANBACK_LAUNCHER entry, launches
    it, censuses the TV hierarchy (text only, never screenshots),
    and navigates by D-pad keyevents with focus tracking: CENTER is
    pressed ONLY when the focused label is a known safe tab/action
    (Events/Sports/Categories/Favourites/Search/Playlists), never on
    an event/channel row, never on an ad, never on an update prompt.
    No catalogue stream is played; no accounts.

Hash gate: exact round-4 workflow size/SHA-256, checked before any
install; mismatch is the ONLY nonzero exit. Everything else exits 0
with tv5.json + tv5.md, per-step verdicts, timeouts everywhere, and
re/redact4.py over all output with a reported residual scan.
Event/channel names are counted, not listed (known UI chrome and
category-level labels only).

Workflow note (coordinator): API 34 TV images are x86 (32-bit), not
x86_64 -- reactivecircus/android-emulator-runner with
api-level 34, target android-tv (fallback google-tv), arch x86,
profile tv_1080p. See re/round5-notes-ui.md.

Outputs: <out-dir>/tv5.json + <out-dir>/tv5.md. Stdlib only.
"""

import argparse
import collections
import datetime
import hashlib
import json
import re
import shlex
import struct
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
import zipfile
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
EXPECTED_APK_SIZE = 20168036
EXPECTED_APK_SHA256 = (
    "43293f09dcd1a7090b9469305f90b46944fffaf440329c1b9e7876698b31b8ba")
SOFT_DEADLINE_S = 900

KEY_DPAD_UP, KEY_DPAD_DOWN = 19, 20
KEY_DPAD_LEFT, KEY_DPAD_RIGHT = 21, 22
KEY_DPAD_CENTER, KEY_BACK, KEY_HOME = 23, 4, 3
# CENTER is pressed only on these focused labels.
SAFE_CENTER_LABELS = {
    "events", "live events", "sports", "categories", "favourites",
    "favorites", "search", "search channels", "playlists",
    "playlists/iptv", "refresh", "home",
}
KNOWN_LABELS = SAFE_CENTER_LABELS | {
    "all", "live", "today", "finished", "tomorrow", "upcoming",
    "recent", "favourite channels", "menu", "settings",
    "network stream", "cric score", "foot score", "floating player",
    "enable low quality", "copyright", "telegram", "contact",
    "update app", "share", "exit", "notifications", "loading",
    "please wait", "no favourites found", "no relevant content found",
    "version: 7.5", "open wifi settings",
    "open mobile data settings", "add playlist", "xtream codes",
    "sponsored", "advertisement", "update available", "cancel",
    "close", "back", "ok",
}
CATEGORY_LABELS = {
    "cricket", "football", "soccer", "basketball", "baseball",
    "tennis", "golf", "hockey", "rugby", "boxing", "mma", "wwe",
    "darts", "f1", "motorsport", "handball", "premier league",
    "laliga", "serie a", "bundesliga", "champions league",
    "world cup", "live tv", "movies", "news", "kids", "music",
}
AD_LABEL_RE = re.compile(
    r"^(sponsored|advertisement|ad|skip( ad)?|watch ad)$",
    re.IGNORECASE)
UPDATE_LABEL_RE = re.compile(
    r"update available|new version|update now|please update",
    re.IGNORECASE)
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,95}$")
SYSTEM_DIALOG_PACKAGES = {
    "android", "com.android.systemui",
    "com.google.android.apps.nexuslauncher", "com.android.launcher3",
    "com.android.launcher", "com.google.android.tvlauncher",
    "com.google.android.leanbacklauncher",
}
SYSTEM_DIALOG_RE = re.compile(
    r"isn[’']?t responding|is not responding|keeps stopping|"
    r"has stopped", re.IGNORECASE)


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def cap(text, limit=300):
    text = redact_text(str(text)).strip()
    return text[:limit] + ("..." if len(text) > limit else "")


def norm_label(text):
    return re.sub(r"\s+", " ", (text or "").strip().lower())


def emit_label(text):
    raw = (text or "").strip()
    if not raw or len(raw) > 80 or "://" in raw or "@" in raw:
        return None
    if norm_label(raw) in KNOWN_LABELS \
            or norm_label(raw) in CATEGORY_LABELS:
        return cap(raw, 80)
    return None


def bounds_tuple(bounds):
    m = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", bounds or "")
    return tuple(int(v) for v in m.groups()) if m else None


def bounds_center(bounds):
    bt = bounds_tuple(bounds)
    if not bt or bt[2] <= bt[0] or bt[3] <= bt[1]:
        return None
    return (bt[0] + bt[2]) // 2, (bt[1] + bt[3]) // 2


def hash_gate(apk_path):
    record = {"expected_size": EXPECTED_APK_SIZE,
              "expected_sha256_prefix16": EXPECTED_APK_SHA256[:16]}
    if not apk_path.is_file():
        record.update({"ok": False, "reason": "APK not found"})
        return False, record
    digest = hashlib.sha256()
    size = 0
    with apk_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    sha = digest.hexdigest()
    record.update({"name": apk_path.name, "size_bytes": size,
                   "sha256_prefix16": sha[:16],
                   "size_match": size == EXPECTED_APK_SIZE,
                   "sha256_match": sha == EXPECTED_APK_SHA256})
    record["ok"] = record["size_match"] and record["sha256_match"]
    record["hash_gate"] = "pass" if record["ok"] else "FAIL"
    return record["ok"], record


# --------------------------------------------------------------------------
# Static leg: binary AXML manifest + resource/dex census (no emulator)
# AXML reader adapted from re/deep4_static.py, extended with an element
# stack so intent-filters attach to their activity and uses-feature
# required flags survive.
# --------------------------------------------------------------------------

def _axml_string_pool(data, off):
    _type, header_size, _size = struct.unpack_from("<HHI", data, off)
    count, _styles, flags, strings_start, _styles_start = \
        struct.unpack_from("<IIIII", data, off + 8)
    utf8 = bool(flags & 0x100)
    offsets = [struct.unpack_from("<I", data, off + header_size + 4 * i)[0]
               for i in range(count)]
    base = off + strings_start
    strings = []
    for rel in offsets:
        p = base + rel
        try:
            if utf8:
                n = data[p]
                p += 2 if n & 0x80 else 1
                nbytes = data[p]
                if nbytes & 0x80:
                    nbytes = ((nbytes & 0x7F) << 8) | data[p + 1]
                    p += 2
                else:
                    p += 1
                strings.append(data[p:p + nbytes].decode("utf-8",
                                                          "replace"))
            else:
                n = struct.unpack_from("<H", data, p)[0]
                p += 2
                if n & 0x8000:
                    n2 = struct.unpack_from("<H", data, p)[0]
                    p += 2
                    n = ((n & 0x7FFF) << 16) | n2
                strings.append(data[p:p + 2 * n].decode("utf-16-le",
                                                          "replace"))
        except (IndexError, struct.error):
            strings.append("")
    return strings


def _axml_value(strings, raw_idx, data_type, data_val):
    if raw_idx != 0xFFFFFFFF and raw_idx < len(strings):
        return strings[raw_idx]
    if data_type == 0x03:
        return strings[data_val] if data_val < len(strings) else None
    if data_type == 0x10:
        return str(struct.unpack("<i", struct.pack("<I", data_val))[0])
    if data_type == 0x11:
        return "0x%x" % data_val
    if data_type == 0x12:
        return "true" if data_val else "false"
    if data_type == 0x01:
        return "@0x%08x" % data_val
    return None


def parse_axml_manifest(data):
    if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != 0x0003:
        return {"error": "not a binary AXML document"}
    strings = []
    out = {"features": [], "permissions": [], "activities": [],
           "meta_data_names": [], "component_counts": {}}
    comp_counts = collections.Counter()
    stack = []          # (tag, record_or_None)
    current_activity = None
    current_filter = None
    off = struct.unpack_from("<H", data, 2)[0]
    while off + 8 <= len(data):
        chunk_type, _header_size, chunk_size = struct.unpack_from(
            "<HHI", data, off)
        if chunk_size < 8:
            break
        if chunk_type == 0x0001:
            strings = _axml_string_pool(data, off)
        elif chunk_type == 0x0102:      # start element
            try:
                _ns, name_idx = struct.unpack_from("<II", data, off + 16)
                attr_start, attr_size, attr_count = struct.unpack_from(
                    "<HHH", data, off + 24)
                tag = strings[name_idx] if name_idx < len(strings) \
                    else "?"
                attrs = {}
                base = off + 16 + attr_start
                for i in range(attr_count):
                    a = base + i * attr_size
                    _ans, aname, araw = struct.unpack_from("<III",
                                                           data, a)
                    _vsize, _zero, vtype, vdata = struct.unpack_from(
                        "<HBBI", data, a + 12)
                    local = strings[aname] if aname < len(strings) \
                        else "?"
                    attrs[local] = _axml_value(strings, araw, vtype,
                                               vdata)
            except (IndexError, struct.error):
                off += chunk_size
                continue
            record = None
            if tag == "manifest":
                out["package"] = attrs.get("package")
                out["version_code"] = attrs.get("versionCode")
                out["version_name"] = attrs.get("versionName")
            elif tag == "uses-sdk":
                out["min_sdk"] = attrs.get("minSdkVersion")
                out["target_sdk"] = attrs.get("targetSdkVersion")
            elif tag == "uses-feature":
                if attrs.get("name"):
                    out["features"].append({
                        "name": attrs["name"],
                        "required": attrs.get("required"),
                        "gl_es_version": attrs.get("glEsVersion"),
                    })
            elif tag in ("uses-permission",
                         "uses-permission-sdk-23"):
                if attrs.get("name"):
                    out["permissions"].append(attrs["name"])
            elif tag == "application":
                # banner/icon/label: resource-ref shape only; a literal
                # short label is app identity, still capped.
                app = {}
                for key in ("name", "banner", "icon", "label",
                            "debuggable", "allowBackup",
                            "usesCleartextTraffic", "largeHeap"):
                    value = attrs.get(key)
                    if value is None:
                        continue
                    if key in ("banner", "icon", "label") \
                            and value.startswith("@"):
                        app[key] = "resource_ref"
                        app[key + "_ref"] = value
                    elif key == "label":
                        app[key] = cap(value, 60)
                    else:
                        app[key] = value
                out["application"] = app
            elif tag in ("activity", "activity-alias", "service",
                         "receiver", "provider"):
                comp_counts[tag] += 1
                if tag in ("activity", "activity-alias"):
                    record = {
                        "name": attrs.get("name"),
                        "exported": attrs.get("exported"),
                        "label_shape": "resource_ref"
                        if (attrs.get("label") or "").startswith("@")
                        else ("literal" if attrs.get("label")
                              else None),
                        "banner_shape": "resource_ref"
                        if (attrs.get("banner") or "").startswith("@")
                        else ("literal" if attrs.get("banner")
                              else None),
                        "screen_orientation":
                            attrs.get("screenOrientation"),
                        "supports_picture_in_picture":
                            attrs.get("supportsPictureInPicture"),
                        "intent_filters": [],
                    }
                    out["activities"].append(record)
                    current_activity = record
            elif tag == "intent-filter":
                current_filter = {"actions": [], "categories": [],
                                  "data_schemes": [],
                                  "data_mime_types": []}
                record = current_filter
                if current_activity is not None:
                    current_activity["intent_filters"].append(
                        current_filter)
            elif tag == "action" and current_filter is not None:
                if attrs.get("name"):
                    current_filter["actions"].append(attrs["name"])
            elif tag == "category" and current_filter is not None:
                if attrs.get("name"):
                    current_filter["categories"].append(attrs["name"])
            elif tag == "data" and current_filter is not None:
                if attrs.get("scheme"):
                    current_filter["data_schemes"].append(
                        attrs["scheme"])
                if attrs.get("mimeType"):
                    current_filter["data_mime_types"].append(
                        attrs["mimeType"])
            elif tag == "meta-data":
                if attrs.get("name"):
                    out["meta_data_names"].append(attrs["name"])
            stack.append((tag, record))
        elif chunk_type == 0x0103:      # end element
            try:
                _ns, name_idx = struct.unpack_from("<II", data, off + 16)
                tag = strings[name_idx] if name_idx < len(strings) \
                    else "?"
            except (IndexError, struct.error):
                tag = "?"
            if stack:
                # Pop to the matching tag (tolerate imbalance).
                for i in range(len(stack) - 1, -1, -1):
                    if stack[i][0] == tag:
                        del stack[i:]
                        break
            if tag == "intent-filter":
                current_filter = None
            if tag in ("activity", "activity-alias"):
                current_activity = None
                current_filter = None
        off += chunk_size
    out["permissions"] = sorted(set(out["permissions"]))
    out["meta_data_names"] = sorted(set(out["meta_data_names"]))
    out["component_counts"] = dict(comp_counts)
    return out


def _png_dimensions(data):
    if len(data) >= 24 and data[:8] == b"\x89PNG\r\n\x1a\n" \
            and data[12:16] == b"IHDR":
        width, height = struct.unpack_from(">II", data, 16)
        return {"width": width, "height": height}
    return None


def static_census(apk_path):
    record = {}
    try:
        zf = zipfile.ZipFile(apk_path)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"APK zip unreadable: {type(exc).__name__}"}
    with zf:
        names = zf.namelist()
        try:
            manifest = parse_axml_manifest(zf.read("AndroidManifest.xml"))
        except KeyError:
            manifest = {"error": "AndroidManifest.xml entry missing"}
        record["manifest"] = manifest
        # Resource entry census: type counts + TV-named entries.
        res_types = collections.Counter()
        tv_entries = []
        banner_entries = []
        layout_names = []
        for name in names:
            if name.startswith("res/"):
                parts = name.split("/")
                if len(parts) >= 3:
                    res_types[parts[1].split("-")[0]] += 1
                    if parts[1].startswith("layout"):
                        layout_names.append(parts[2])
            low = name.lower()
            if any(k in low for k in ("leanback", "/tv", "_tv",
                                      "tv_", "banner")) \
                    and SAFE_NAME_RE.match(name):
                tv_entries.append(name)
            if "banner" in low or "ic_launcher" in low:
                banner_entries.append(name)
        record["resources"] = {
            "entry_count": len(names),
            "res_type_counts": dict(res_types.most_common()),
            "tv_named_entries": sorted(set(tv_entries))[:80],
            "tv_named_entry_count": len(set(tv_entries)),
            "tv_layout_names": sorted(
                {n for n in layout_names if "tv" in n.lower()})[:40],
            "layout_count": len(set(layout_names)),
        }
        banners = []
        for name in sorted(set(banner_entries))[:40]:
            entry = {"entry": name if SAFE_NAME_RE.match(name)
                     else "entry_shape"}
            try:
                info = zf.getinfo(name)
                entry["bytes"] = info.file_size
                if name.lower().endswith(".png"):
                    entry["png"] = _png_dimensions(zf.read(name)[:64])
            except (KeyError, RuntimeError, zipfile.BadZipFile):
                entry["error"] = "unreadable"
            banners.append(entry)
        record["banner_entries"] = banners
        # Dex / arsc keyword counts (names only, no string dump).
        keywords = [b"TvActivity", b"leanback", b"LEANBACK_LAUNCHER",
                    b"UiModeManager", b"android.software.leanback",
                    b"com.google.android.tv", b"is_tv"]
        dex_counts = collections.Counter()
        dex_files = []
        for name in names:
            if re.fullmatch(r"classes\d*\.dex", name):
                dex_files.append(name)
                try:
                    blob = zf.read(name)
                except (KeyError, RuntimeError, zipfile.BadZipFile):
                    continue
                for kw in keywords:
                    dex_counts[kw.decode()] += blob.count(kw)
        record["dex"] = {"files": dex_files,
                         "keyword_counts": dict(dex_counts)}
        arsc_counts = {}
        if "resources.arsc" in names:
            try:
                blob = zf.read("resources.arsc").lower()
                for kw in (b"leanback", b"banner", b"tv_"):
                    arsc_counts[kw.decode()] = blob.count(kw)
            except (KeyError, RuntimeError, zipfile.BadZipFile):
                arsc_counts = {"error": "unreadable"}
        record["arsc_keyword_counts"] = arsc_counts
    # Leanback verdict from static shape alone.
    features = {f["name"]: f.get("required")
                for f in manifest.get("features", [])}
    leanback_activities = []
    launcher_activities = []
    for activity in manifest.get("activities", []):
        for filt in activity.get("intent_filters", []):
            cats = filt.get("categories", [])
            if "android.intent.category.LEANBACK_LAUNCHER" in cats:
                leanback_activities.append(activity.get("name"))
            if "android.intent.category.LAUNCHER" in cats:
                launcher_activities.append(activity.get("name"))
    app = manifest.get("application", {})
    record["leanback_static"] = {
        "leanback_feature": features.get("android.software.leanback"),
        "leanback_feature_present":
            "android.software.leanback" in features,
        "touchscreen_feature": features.get(
            "android.hardware.touchscreen"),
        "leanback_launcher_activities": leanback_activities,
        "launcher_activities": launcher_activities,
        "application_banner": app.get("banner"),
        "application_icon": app.get("icon"),
        "banner_same_ref_as_icon": bool(
            app.get("banner_ref")
            and app.get("banner_ref") == app.get("icon_ref")),
        "tv_meta_data_names": [
            n for n in manifest.get("meta_data_names", [])
            if "tv" in n.lower() or "leanback" in n.lower()],
        "verdict": (
            "leanback_entry_declared"
            if leanback_activities
            and "android.software.leanback" in features
            else "partial_leanback_shape"
            if leanback_activities or "android.software.leanback"
            in features else "no_leanback_shape"),
    }
    return record


# --------------------------------------------------------------------------
# Dynamic leg: TV detection, leanback launch, D-pad navigation shape
# --------------------------------------------------------------------------

class TvRunner:
    def __init__(self, apk, package, serial, report):
        self.apk = Path(apk)
        self.package = package
        self.serial = serial
        self.report = report
        self.started = time.monotonic()
        self.component = None
        self.current_screen = "tv-start"

    def elapsed(self):
        return time.monotonic() - self.started

    def run(self, cmd, timeout):
        t0 = time.monotonic()
        try:
            proc = subprocess.run(cmd, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE,
                                  timeout=timeout)
            return {"rc": proc.returncode,
                    "stdout": proc.stdout.decode("utf-8", "replace"),
                    "stderr": proc.stderr.decode("utf-8", "replace"),
                    "timed_out": False,
                    "duration_s": round(time.monotonic() - t0, 2)}
        except subprocess.TimeoutExpired as exc:
            return {"rc": None,
                    "stdout": exc.stdout.decode("utf-8", "replace")
                    if exc.stdout else "",
                    "stderr": "", "timed_out": True,
                    "duration_s": round(time.monotonic() - t0, 2)}
        except OSError as exc:
            return {"rc": None, "stdout": "", "stderr": repr(exc),
                    "timed_out": False,
                    "duration_s": round(time.monotonic() - t0, 2)}

    def adb(self, args, timeout=30):
        cmd = ["adb"]
        if self.serial:
            cmd += ["-s", self.serial]
        return self.run(cmd + args, timeout)

    def shell(self, command, timeout=30):
        return self.adb(["shell", command], timeout=timeout)

    def step(self, name, fn, optional=False):
        if optional and self.elapsed() > SOFT_DEADLINE_S:
            self.report["steps"].append(
                {"name": name, "ok": False,
                 "skipped": "soft deadline", "duration_s": 0})
            return None
        t0 = time.monotonic()
        try:
            detail = fn()
            ok = not (isinstance(detail, dict)
                      and detail.get("ok") is False)
            entry = {"name": name, "ok": ok,
                     "duration_s": round(time.monotonic() - t0, 2)}
            if detail is not None:
                entry["detail"] = detail
            self.report["steps"].append(entry)
            return detail
        except Exception as exc:
            self.report["steps"].append(
                {"name": name, "ok": False, "error": cap(repr(exc)),
                 "duration_s": round(time.monotonic() - t0, 2)})
            return None

    def verdict(self, feature, status, evidence=None):
        entry = {"status": status}
        if evidence is not None:
            entry["evidence"] = evidence
        self.report["verdicts"][feature] = entry

    def keyevent(self, code, settle_s=1.2):
        self.shell(f"input keyevent {code}", timeout=15)
        time.sleep(settle_s)

    def top_activity(self):
        res = self.shell("dumpsys activity activities", timeout=20)
        for pat in (r"topResumedActivity=ActivityRecord\{[^}]*?\s"
                    r"([\w.]+/[\w.$]+)",
                    r"mResumedActivity:\s*ActivityRecord\{[^}]*?\s"
                    r"([\w.]+/[\w.$]+)"):
            m = re.search(pat, res["stdout"])
            if m:
                return cap(m.group(1), 160)
        focus = self.shell("dumpsys window windows", timeout=20)
        m = re.search(r"mCurrentFocus=Window\{[^}]*?\s([\w.]+/[\w.$]+)\}",
                      focus["stdout"])
        return cap(m.group(1), 160) if m else None

    # -- detection --------------------------------------------------------

    def detect_tv(self):
        wait = self.adb(["wait-for-device"], timeout=45)
        record = {"wait_for_device_rc": wait["rc"]}
        if wait["rc"] != 0:
            record["is_tv"] = False
            record["verdict"] = "no_device"
            self.report["tv_detection"] = record
            return record
        props = {}
        for key in ("ro.build.version.sdk", "ro.build.version.release",
                    "ro.product.model", "ro.product.cpu.abi",
                    "ro.build.characteristics", "ro.build.type"):
            res = self.shell(f"getprop {key}", timeout=15)
            props[key] = cap(res["stdout"], 80) \
                if res["rc"] == 0 else None
        features = self.shell("pm list features", timeout=20)["stdout"]
        leanback_feature = "android.software.leanback" in features
        tv_feature = "com.google.android.tv" in features
        uimode = self.shell("dumpsys uimode", timeout=20)["stdout"]
        size = self.shell("wm size", timeout=15)
        density = self.shell("wm density", timeout=15)
        characteristics = (props["ro.build.characteristics"] or "")
        record.update({
            "sdk": props["ro.build.version.sdk"],
            "android_release": props["ro.build.version.release"],
            "model": props["ro.product.model"],
            "abi": props["ro.product.cpu.abi"],
            "characteristics": characteristics,
            "build_type": props["ro.build.type"],
            "leanback_feature_present": leanback_feature,
            "google_tv_feature_present": tv_feature,
            "uimode_mentions_tv": bool(
                re.search(r"(?i)television|ui.?mode.*\btv\b", uimode)),
            "wm_size": cap(size["stdout"], 80),
            "wm_density": cap(density["stdout"], 80),
        })
        record["is_tv"] = bool(
            leanback_feature or tv_feature
            or "tv" in characteristics.split(","))
        record["verdict"] = "tv_image" if record["is_tv"] \
            else "not_a_tv_image"
        self.report["meta"]["emulator"] = {
            k: record.get(k) for k in
            ("sdk", "android_release", "model", "abi",
             "characteristics")}
        self.report["tv_detection"] = record
        self.verdict("tv_image_detection", record["verdict"], record)
        return record

    # -- hierarchy census ---------------------------------------------------

    def _capture_raw(self):
        self.shell("uiautomator dump /sdcard/window_dump.xml",
                   timeout=20)
        res = self.shell("cat /sdcard/window_dump.xml", timeout=15)
        xml_text = res["stdout"]
        if "<hierarchy" not in xml_text:
            res = self.adb(["exec-out", "cat",
                            "/sdcard/window_dump.xml"], timeout=30)
            xml_text = res["stdout"]
        if "<hierarchy" not in xml_text:
            return {"error": "hierarchy dump unavailable", "nodes": []}
        try:
            root_el = ET.fromstring(xml_text)
        except ET.ParseError as exc:
            return {"error": cap(f"hierarchy XML parse failed: {exc!r}"),
                    "nodes": []}
        flat = []

        def build(el, ancestor_tap_bounds):
            attrib = el.attrib
            bounds = attrib.get("bounds", "")
            clickable = attrib.get("clickable") == "true"
            tap_bounds = bounds if clickable else ancestor_tap_bounds
            cls = attrib.get("class", "")
            rid = attrib.get("resource-id") or ""
            node = {
                "text": (attrib.get("text") or "").strip(),
                "desc": (attrib.get("content-desc") or "").strip(),
                "package": attrib.get("package", ""),
                "class_tail": cls.rsplit(".", 1)[-1] if cls else "",
                "rid_tail": rid.rsplit("/", 1)[-1] if "/" in rid
                else "",
                "bounds": bounds, "tap_bounds": tap_bounds,
                "clickable": clickable,
                "focusable": attrib.get("focusable") == "true",
                "focused": attrib.get("focused") == "true",
                "enabled": attrib.get("enabled") != "false",
                "selected": attrib.get("selected") == "true",
                "children": [],
            }
            flat.append(node)
            for child in el:
                node["children"].append(build(child, tap_bounds))
            return node

        build(root_el, None)
        return {"error": None, "nodes": flat}

    @staticmethod
    def _descendant_labels(node):
        labels, stack = [], [node]
        while stack:
            cur = stack.pop()
            for value in (cur["text"], cur["desc"]):
                if value:
                    labels.append(value)
            stack.extend(cur["children"])
        return labels

    def _focused_shape(self, nodes):
        focused = [n for n in nodes if n["focused"]
                   and n["package"] == self.package]
        if not focused:
            focused = [n for n in nodes if n["focused"]]
        if not focused:
            return {"focused_count": 0}
        node = focused[0]
        labels = self._descendant_labels(node)
        shown = None
        for value in labels:
            shown = emit_label(value)
            if shown:
                break
        return {
            "focused_count": len(focused),
            "label": shown,
            "label_known": shown is not None,
            "class_tail": node["class_tail"],
            "bounds": node["bounds"],
            "package_is_app": node["package"] == self.package,
        }

    def dump_screen(self, label, record_screen=True):
        """Capture with system-dialog dismissal (system packages
        only) and ad-gate wait/BACK (never an ad CENTER/tap)."""
        cleanup = {"attempts": 0, "dialog_taps": 0, "actions": []}
        capture = {"error": "no capture", "nodes": []}
        for attempt in range(5):
            cleanup["attempts"] = attempt + 1
            capture = self._capture_raw()
            if capture["error"]:
                time.sleep(2)
                continue
            nodes = capture["nodes"]
            app_present = any(n["package"] == self.package
                              for n in nodes)
            titles = [n for n in nodes
                      if n["package"] in SYSTEM_DIALOG_PACKAGES
                      and SYSTEM_DIALOG_RE.search(
                          n["text"] or n["desc"])]
            if titles and not app_present:
                buttons = [n for n in nodes
                           if n["package"] in SYSTEM_DIALOG_PACKAGES
                           and norm_label(n["text"] or n["desc"])
                           in ("wait", "close app")
                           and bounds_center(n["tap_bounds"])]
                if buttons:
                    center = bounds_center(buttons[0]["tap_bounds"])
                    self.shell(f"input tap {center[0]} {center[1]}",
                               timeout=15)
                    cleanup["dialog_taps"] += 1
                    time.sleep(2.5)
                    continue
            break
        top = self.top_activity()
        if capture["error"]:
            screen = {"label": label, "top_activity": top,
                      "error": capture["error"],
                      "dialog_cleanup": cleanup}
            if record_screen:
                self.report["screens"].append(screen)
            return screen, []
        nodes = capture["nodes"]
        app_nodes = [n for n in nodes if n["package"] == self.package]
        known, categories = [], []
        unknown = 0
        for node in nodes:
            for value in (node["text"], node["desc"]):
                if not value:
                    continue
                shown = emit_label(value)
                if shown is None:
                    unknown += 1
                elif norm_label(value) in CATEGORY_LABELS:
                    if shown not in categories:
                        categories.append(shown)
                elif shown not in known:
                    known.append(shown)
        class_tails = collections.Counter(
            n["class_tail"] for n in nodes if n["class_tail"])
        packages = collections.Counter(
            n["package"] for n in nodes if n["package"])
        rows = 0
        for node in app_nodes:
            if not node["clickable"]:
                continue
            bt = bounds_tuple(node["bounds"])
            if bt and (bt[2] - bt[0]) >= 240 \
                    and 56 <= (bt[3] - bt[1]) <= 720 \
                    and any(emit_label(v) is None
                            for v in self._descendant_labels(node)):
                rows += 1
        screen = {
            "label": label,
            "top_activity": top,
            "node_count": len(nodes),
            "app_node_count": len(app_nodes),
            "packages_present": dict(packages.most_common(6)),
            "class_tails_top": dict(class_tails.most_common(15)),
            "controls": {
                "clickable": sum(1 for n in app_nodes
                                 if n["clickable"]),
                "focusable": sum(1 for n in app_nodes
                                 if n["focusable"]),
                "focused": sum(1 for n in app_nodes if n["focused"]),
                "selected": sum(1 for n in app_nodes
                                if n["selected"]),
                "edit_text": sum(1 for n in app_nodes
                                 if n["class_tail"] == "EditText"),
                "webview_present": any("WebView" in n["class_tail"]
                                       for n in nodes),
                "row_candidates": rows,
            },
            "known_labels": known[:80],
            "category_examples": categories[:20],
            "unknown_label_count": unknown,
            "focused": self._focused_shape(nodes),
            "ad_gate_present": any(
                AD_LABEL_RE.match(norm_label(v))
                for n in nodes for v in (n["text"], n["desc"]) if v),
            "update_prompt_present": any(
                UPDATE_LABEL_RE.search(v)
                for n in nodes for v in (n["text"], n["desc"]) if v),
            "dialog_cleanup": cleanup,
        }
        scan = residual_scan({k: screen[k] for k in
                              ("known_labels", "category_examples")})
        screen["residual"] = scan
        if scan["total"] > 0:
            screen["known_labels"] = []
            screen["category_examples"] = []
            screen["labels_dropped_residual"] = True
        if record_screen:
            self.report["screens"].append(screen)
        return screen, nodes


    # -- install / leanback launch -------------------------------------------

    def install_and_resolve(self):
        res = self.adb(["install", "-r", "-g", str(self.apk)],
                       timeout=240)
        out = (res["stdout"] + res["stderr"]).strip().splitlines()
        install = {"ok": res["rc"] == 0
                   and any("Success" in ln for ln in out),
                   "rc": res["rc"],
                   "result_lines": [cap(ln, 200) for ln in out[-3:]]}
        self.report["install"] = install
        resolve = {}
        for category in ("LEANBACK_LAUNCHER", "LAUNCHER"):
            r = self.shell(
                "cmd package resolve-activity --brief "
                "-a android.intent.action.MAIN "
                f"-c android.intent.category.{category} "
                f"{self.package}", timeout=20)
            component = None
            for line in r["stdout"].splitlines():
                line = line.strip()
                if "/" in line and line.startswith(self.package):
                    component = line.split()[0]
            resolve[category.lower()] = {
                "component": component, "rc": r["rc"]}
            if category == "LEANBACK_LAUNCHER":
                self.component = component
        query = self.shell(
            "cmd package query-activities --brief "
            "-a android.intent.action.MAIN "
            "-c android.intent.category.LEANBACK_LAUNCHER",
            timeout=20)
        resolve["leanback_query_mentions_package"] = \
            self.package in query["stdout"]
        self.report["leanback_resolve"] = resolve
        self.verdict(
            "leanback_launcher_entry",
            "proved" if self.component else "not_resolved",
            resolve)
        return {"ok": install["ok"],
                "leanback_component": self.component}

    def launch_tv(self):
        record = {"component": self.component}
        if self.component:
            res = self.shell(
                f"am start -W -n {shlex.quote(self.component)}",
                timeout=45)
            record["method"] = "am start -W -n <leanback launcher>"
            record["rc"] = res["rc"]
            m = re.search(r"TotalTime:\s*(\d+)",
                          res["stdout"] + res["stderr"])
            record["total_time_ms"] = int(m.group(1)) if m else None
        else:
            res = self.shell(
                f"monkey -p {self.package} "
                "-c android.intent.category.LEANBACK_LAUNCHER 1",
                timeout=45)
            record["method"] = "monkey LEANBACK_LAUNCHER fallback"
            record["rc"] = res["rc"]
        # Wait past splash for a Tv/Main activity (bounded).
        deadline = time.monotonic() + 25
        top = None
        while time.monotonic() < deadline:
            top = self.top_activity()
            if top and top.startswith(self.package + "/") \
                    and "splash" not in top.lower():
                break
            time.sleep(2)
        record["top_activity"] = top
        record["tv_activity_reached"] = bool(
            top and "tv" in top.rsplit("/", 1)[-1].lower())
        screen, _nodes = self.dump_screen("tv-home")
        record["home_known_labels"] = screen.get("known_labels", [])
        record["home_focused"] = screen.get("focused", {})
        record["ad_gate_present"] = screen.get("ad_gate_present")
        record["update_prompt_present"] = \
            screen.get("update_prompt_present")
        self.report["tv_launch"] = record
        self.current_screen = "tv-home"
        self.verdict(
            "tv_launch",
            "proved_tv_activity" if record["tv_activity_reached"]
            else "proved_app_activity"
            if top and top.startswith(self.package + "/")
            else "partial", record)
        return record

    # -- D-pad navigation -----------------------------------------------------

    def _focus_label(self):
        _screen, nodes = self.dump_screen("focus-check",
                                          record_screen=False)
        shape = self._focused_shape(nodes)
        return shape, nodes

    def dpad_focus_path(self):
        """Move focus without activating: DOWN/RIGHT/UP/LEFT shape."""
        path = []
        shape, _n = self._focus_label()
        path.append({"move": "initial", "focused": shape})
        for name, code in (("DOWN", KEY_DPAD_DOWN),
                           ("DOWN", KEY_DPAD_DOWN),
                           ("RIGHT", KEY_DPAD_RIGHT),
                           ("RIGHT", KEY_DPAD_RIGHT),
                           ("UP", KEY_DPAD_UP),
                           ("LEFT", KEY_DPAD_LEFT)):
            self.keyevent(code)
            shape, _n = self._focus_label()
            path.append({"move": name, "focused": shape})
        moved = len({json.dumps(p["focused"], sort_keys=True)
                     for p in path}) > 1
        record = {"path": path, "focus_moved": moved}
        self.report["dpad_focus_path"] = record
        self.verdict("dpad_focus_movement",
                     "proved" if moved else "no_focus_movement",
                     {"steps": len(path)})
        return record

    def _focus_search_center(self, target_label, screen_label,
                             max_moves=28):
        """D-pad search for a safe tab/action label; CENTER only when
        focus is exactly on that known safe label."""
        target = norm_label(target_label)
        record = {"target": target_label, "moves": [],
                  "centered": False}
        if target not in SAFE_CENTER_LABELS:
            record["reason"] = "target not in safe CENTER allowlist"
            return record
        moves_cycle = [("UP", KEY_DPAD_UP), ("UP", KEY_DPAD_UP),
                       ("LEFT", KEY_DPAD_LEFT), ("RIGHT", KEY_DPAD_RIGHT),
                       ("RIGHT", KEY_DPAD_RIGHT),
                       ("RIGHT", KEY_DPAD_RIGHT),
                       ("DOWN", KEY_DPAD_DOWN), ("LEFT", KEY_DPAD_LEFT),
                       ("LEFT", KEY_DPAD_LEFT), ("LEFT", KEY_DPAD_LEFT)]
        seen_focus = []
        for i in range(max_moves + 1):
            shape, _nodes = self._focus_label()
            focused_label = norm_label(shape.get("label") or "")
            seen_focus.append(shape.get("label"))
            if focused_label == target:
                self.keyevent(KEY_DPAD_CENTER, settle_s=3.0)
                screen, _n = self.dump_screen(screen_label)
                record["centered"] = True
                record["moves_used"] = i
                record["resulting_top_activity"] = \
                    screen.get("top_activity")
                record["known_labels"] = screen.get("known_labels", [])
                record["category_examples"] = \
                    screen.get("category_examples", [])
                record["row_candidates"] = \
                    screen.get("controls", {}).get("row_candidates")
                record["focused_after"] = screen.get("focused", {})
                record["ad_gate_present"] = \
                    screen.get("ad_gate_present")
                self.report["navigation_map"].append({
                    "from": self.current_screen, "to": screen_label,
                    "action": f"D-pad CENTER on {target_label}",
                    "found": True})
                self.current_screen = screen_label
                return record
            if i == max_moves:
                break
            name, code = moves_cycle[i % len(moves_cycle)]
            record["moves"].append(name)
            self.keyevent(code, settle_s=0.9)
        record["reason"] = "safe label never focused within move budget"
        record["focused_labels_seen"] = \
            list(dict.fromkeys(seen_focus))[:20]
        self.report["navigation_map"].append({
            "from": self.current_screen, "to": screen_label,
            "action": f"D-pad search {target_label}", "found": False})
        return record

    def dpad_tab_tour(self):
        tour = {}
        for target in ("Events", "Sports", "Categories",
                       "Favourites"):
            slug = target.lower()
            tour[slug] = self._focus_search_center(
                target, f"tv-tab-{slug}")
            if tour[slug].get("centered") and slug != "events":
                # Return toward the tab bar for the next search.
                for _ in range(3):
                    self.keyevent(KEY_DPAD_UP, settle_s=0.8)
        # Search + Playlists surfaces if focusable (census only;
        # no query typed on TV, no playlist values entered).
        tour["search"] = self._focus_search_center(
            "Search", "tv-search")
        if tour["search"].get("centered"):
            self.keyevent(KEY_BACK, settle_s=2.0)
            self.dump_screen("tv-after-search-back")
        tour["playlists"] = self._focus_search_center(
            "Playlists", "tv-playlists")
        if tour["playlists"].get("centered"):
            self.keyevent(KEY_BACK, settle_s=2.0)
            self.dump_screen("tv-after-playlists-back")
        self.report["dpad_tab_tour"] = tour
        centered = [k for k, v in tour.items() if v.get("centered")]
        self.verdict("dpad_tab_tour",
                     "proved" if len(centered) >= 3 else "partial",
                     {"centered": centered})
        return {"centered": centered}

    def run_dynamic(self):
        detection = self.step("tv_detection", self.detect_tv)
        if not detection or not detection.get("is_tv"):
            verdict = (detection or {}).get("verdict", "no_device")
            self.verdict("tv_dynamic_leg",
                         f"skipped_{verdict}",
                         {"note": "TV image unavailable or not TV; "
                                  "static leanback census is the "
                                  "fallback evidence"})
            self.report["tv_dynamic"] = {
                "ran": False, "reason": verdict}
            return {"ran": False, "reason": verdict}
        self.step("install_and_resolve", self.install_and_resolve)
        self.step("launch_tv", self.launch_tv)
        self.step("dpad_focus_path", self.dpad_focus_path,
                  optional=True)
        self.step("dpad_tab_tour", self.dpad_tab_tour, optional=True)
        self.shell(f"am force-stop {self.package}", timeout=20)
        self.report["tv_dynamic"] = {"ran": True}
        self.verdict("tv_dynamic_leg", "ran")
        return {"ran": True}


def render_md(report):
    meta = report.get("meta", {})
    static = report.get("static", {})
    leanback = static.get("leanback_static", {})
    manifest = static.get("manifest", {})
    lines = [
        "# Cricfy Android TV / leanback (round 5, slice B)",
        "",
        f"- Package: `{meta.get('package')}`; APK "
        f"`{meta.get('apk', {}).get('name')}` "
        f"({meta.get('apk', {}).get('size_bytes')} B, sha256 prefix "
        f"`{meta.get('apk', {}).get('sha256_prefix16')}`, hash gate "
        f"{meta.get('apk', {}).get('hash_gate')}); "
        f"static-only={meta.get('static_only')}",
        "- Shape only: hierarchy text census, no screenshots, D-pad "
        "CENTER only on known safe tabs, no catalogue playback, "
        "event/channel names counted not listed.",
        "",
        "## Verdicts",
        "",
        "| feature | status |",
        "|---|---|",
    ]
    for feature, entry in report.get("verdicts", {}).items():
        lines.append(f"| {feature} | {entry.get('status')} |")
    lines += [
        "", "## Static leanback census", "",
        f"- Manifest package {manifest.get('package')} version "
        f"{manifest.get('version_name')} "
        f"({manifest.get('version_code')}), minSdk "
        f"{manifest.get('min_sdk')}, targetSdk "
        f"{manifest.get('target_sdk')}",
        f"- Features: {manifest.get('features')}",
        f"- Leanback launcher activities: "
        f"{leanback.get('leanback_launcher_activities')}",
        f"- Launcher activities: "
        f"{leanback.get('launcher_activities')}",
        f"- Application banner={leanback.get('application_banner')} "
        f"icon={leanback.get('application_icon')} "
        f"same ref={leanback.get('banner_same_ref_as_icon')}",
        f"- Static verdict: {leanback.get('verdict')}",
        f"- Resources: {static.get('resources')}",
        f"- Banner entries: {static.get('banner_entries')}",
        f"- Dex keywords: {static.get('dex')}",
        "", "## Activities (intent filters)", "",
    ]
    for activity in manifest.get("activities", []):
        lines.append(f"- `{activity.get('name')}` exported="
                     f"{activity.get('exported')} filters="
                     f"{activity.get('intent_filters')}")
    lines += ["", "## Dynamic TV leg", "",
              f"- Detection: {report.get('tv_detection')}",
              f"- Resolve: {report.get('leanback_resolve')}",
              f"- Launch: {report.get('tv_launch')}",
              f"- D-pad focus path: "
              f"{report.get('dpad_focus_path', {}).get('path')}",
              f"- D-pad tab tour: {report.get('dpad_tab_tour')}",
              "", "## Screens", ""]
    for screen in report.get("screens", []):
        lines.append(
            f"- **{screen['label']}** top="
            f"`{screen.get('top_activity')}` nodes="
            f"{screen.get('node_count')} focused="
            f"{screen.get('focused')} ad="
            f"{screen.get('ad_gate_present')} update="
            f"{screen.get('update_prompt_present')}")
        if screen.get("known_labels"):
            lines.append("  - known labels: "
                         + " | ".join(screen["known_labels"][:40]))
        if screen.get("category_examples"):
            lines.append("  - categories: "
                         + " | ".join(screen["category_examples"][:20]))
    lines += ["", "## Steps", "", "| step | ok | seconds |",
              "|---|---|---|"]
    for entry in report.get("steps", []):
        lines.append(f"| {entry['name']} | {entry['ok']} | "
                     f"{entry['duration_s']} |")
    lines += ["", "## Residual scan (final)", "",
              f"{report.get('residual_final')}", ""]
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", required=True)
    parser.add_argument("--out-dir", default="out")
    parser.add_argument("--package", default=DEFAULT_PACKAGE)
    parser.add_argument("--serial", default=None,
                        help="adb serial (default: only device)")
    parser.add_argument("--static-only", action="store_true",
                        help="static leanback census only; no adb")
    args = parser.parse_args(argv)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ok, gate = hash_gate(Path(args.apk))
    report = {
        "meta": {"tool": "re/tv5.py (round 5 slice B: TV)",
                 "package": args.package, "started_utc": utc_now(),
                 "apk": gate, "static_only": args.static_only,
                 "boundary": "TV shape only; D-pad CENTER only on "
                             "known safe tabs; no catalogue "
                             "playback; names counted not listed"},
        "steps": [], "screens": [], "navigation_map": [],
        "verdicts": {},
    }
    if not ok:
        report["verdicts"]["hash_gate"] = {"status": "FAIL",
                                           "evidence": gate}
        report = redact_obj(report)
        report["residual_final"] = residual_scan(report)
        (out_dir / "tv5.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8")
        (out_dir / "tv5.md").write_text(
            "# Cricfy Android TV / leanback (round 5, slice B)\n\n"
            "Hash gate FAIL: APK does not match the round-4 workflow "
            "size/SHA-256. Nothing was run. See tv5.json.\n",
            encoding="utf-8")
        print("::error::tv5: APK hash gate failed", file=sys.stderr)
        return 3

    started = time.monotonic()
    try:
        report["static"] = static_census(Path(args.apk))
        leanback = report["static"].get("leanback_static", {})
        report["verdicts"]["leanback_static"] = {
            "status": leanback.get("verdict", "unknown"),
            "evidence": leanback}
    except Exception as exc:  # static failure is evidence, not fatal
        report["static"] = {"error": cap(repr(exc))}
        report["verdicts"]["leanback_static"] = {
            "status": "error", "evidence": cap(repr(exc), 200)}

    if args.static_only:
        report["tv_dynamic"] = {"ran": False,
                                "reason": "static_only_requested"}
        report["verdicts"]["tv_dynamic_leg"] = {
            "status": "skipped_static_only"}
    else:
        runner = TvRunner(Path(args.apk), args.package, args.serial,
                          report)
        runner.run_dynamic()

    report["meta"]["finished_utc"] = utc_now()
    report["meta"]["duration_s"] = round(time.monotonic() - started, 1)
    report = redact_obj(report)
    scan = residual_scan(report)
    dropped = []
    if scan["total"] > 0:
        for screen in report.get("screens", []):
            screen["known_labels"] = []
            screen["category_examples"] = []
            dropped.append(f"screens[{screen.get('label')}].labels")
        report = redact_obj(report)
        scan = residual_scan(report)
    report["residual_final"] = scan
    report["residual_dropped_fields"] = dropped

    (out_dir / "tv5.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8")
    md = redact_text(render_md(report))
    if residual_scan(md)["total"] > 0:
        md = ("# Cricfy Android TV / leanback (round 5, slice B)\n\n"
              "Markdown dropped: residual secret-shaped content after "
              "redaction. See tv5.json headline fields.\n")
    (out_dir / "tv5.md").write_text(md, encoding="utf-8")
    print(f"tv5: wrote {out_dir / 'tv5.json'} and "
          f"{out_dir / 'tv5.md'} "
          f"(static={report.get('verdicts', {}).get('leanback_static', {}).get('status')}, "
          f"dynamic={report.get('tv_dynamic', {})}, "
          f"residual_total={scan['total']})", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
