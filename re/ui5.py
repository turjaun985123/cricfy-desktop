#!/usr/bin/env python3
"""Cricfy RE round 5, slice B: full UI exploration + storage forensics.

Runs INSIDE CI after a phone emulator has booted (adb on PATH). The APK
is hash-gated here against the round-4 workflow values before install;
a mismatch is the ONLY nonzero exit. Every other failure is recorded
as evidence and the script still exits 0 with ui5.json + ui5.md.

Navigation is hierarchy-TEXT driven only (uiautomator dump parsed in
memory, raw XML never written, NEVER screenshots): find a node by
text/content-desc, tap its clickable-ancestor bounds centre, census
the resulting screen, repeat with bounded retries. Screens walked:
home + event filters + refresh, Sports, Categories (+ one category
channel list), Search (harmless query "cricket", result-count shape
only), Favourites (empty state, add/remove via long-press menu only),
Playlists/IPTV (add-form census; LEGAL test M3U URL and manual legal
HLS submitted, Xtream form fields censused with NO credentials and NO
submit, file-picker option censused without picking), every drawer
item, Settings and its sub-items if present, rotation, and PiP via
the legal test stream only. Then persistence (force-stop/relaunch,
offline relaunch) and storage forensics shape.

HARD BOUNDARY: architecture/behaviour SHAPE only.
  * No catalogue stream is ever played. Event/channel rows are never
    tapped: the event-card probe only taps an explicit detail/info
    affordance if one exists distinct from the card, otherwise it
    records the boundary and stops before the card. Channel rows are
    only long-pressed (favourite menu), never tapped.
  * Ads are never clicked (not even a close box): ad-gate presence
    shape is recorded, the script waits bounded, then uses BACK.
  * Update prompts are recorded, never accepted; no download/install
    affordance is tapped. Share/Telegram/Contact/Email destinations
    are recorded as "left app" and backed out of, never interacted.
  * The only media/playlist values entered are the well-known public
    legal test HLS (test-streams.mux.dev) under our own "Legal Test"
    names; the full URL is never written to output. No accounts, no
    Xtream credentials, no TLS interception, no pinning/anti-tamper
    bypass.
  * Event/channel NAMES are not listed: screens record known UI
    chrome labels (allowlist), category-level examples (sport names),
    and counts/shape buckets for everything else. Drawer/settings/
    form labels may be emitted when they pass a strict safe-label
    shape (those screens carry no catalogue titles).
  * Storage forensics is shape only: file-tree categories/sizes/
    types, SharedPreferences KEY NAMES + value-type counts (values
    dropped in memory), SQLite table/column NAMES only (schema, no
    rows, no row counts), cache shape. Access via adb root on the
    google_apis image or run-as; denial is recorded honestly. A
    pulled database copy (schema fallback only) is deleted before
    exit and must never be uploaded -- workflows upload ui5.json/md
    by name, never out/** wholesale.
  * Everything passes through re/redact4.py; a final residual scan
    is reported and label/name fields are dropped if it trips.

Robustness: every step isolated (try/except -> steps[] verdict),
timeouts on every subprocess, soft deadline skips optional legs.
System-dialog hygiene follows runtime4.py: Chrome disabled before
cold launch; ANR/stopped dialogs dismissed only when title+button
belong to a system package (never the app package).

Fix round (CI 50059339312: phone job SUCCESS; cold launch, home
after Refresh 162 nodes/8 rows, tabs, favourites-empty, legal
playback+PiP and storage proved; event_filters found=[], drawer
open false on a 34-node degraded screen, playlists unreachable,
settings absent, rotation bounds unchanged, initial home was the
34-node launcher until Refresh): a pre-navigation health gate
(app top + home tabs + sane app-node count; relaunch + settle +
Refresh when launcher/degraded) runs before the filter/search/
playlists/drawer/settings/rotation legs and inside open_drawer;
the drawer is opened by verified strategies in order (left-edge
swipe, hamburger content-desc/rid variants, top-left clickable
bounds candidates) with the winning strategy recorded; event
filters match text/content-desc variants inside a chip-sized
tap-bounds guard (never a card row) plus a horizontal chip-row
scroll/position heuristic, with a safe-labels census shape when
still not found; search waits longer for an EditText/SearchView/
focused field and types only into a real field; playlists (and
settings) fall back to drawer-scroll then overflow-menu routes;
rotation uses wm user-rotation lock + settings user_rotation and
verifies via dumpsys window orientation shape, restoring after.

Fix round 2 (CI 50062546064 REGRESSED vs 50059339312: refresh/
search/favourites/sports/categories/drawer/playlists all
not_found, settings/rotation/playback/persistence/offline
skipped_soft_deadline, storage still proved). Diagnosis: the
round-1 health gate was itself the starvation source. Each gate
ran up to 3 full dump_screen() captures, and dump_screen() on a
degraded/launcher screen internally relaunches (up to 2), waits
out ad/splash/loading and re-dumps (up to 6 attempts, each a
uiautomator dump + cat + dumpsys) -- so one gate could cost
minutes, and gates were stacked: per leg, again inside
open_drawer/_open_overflow_menu, again after EVERY failed drawer
strategy (_recover_home_if_needed), three times inside
open_playlists, and open_playlists itself repeats per playlist
branch; back_to_home() added up to 5 more recovering dumps plus
a relaunch after almost every leg/item. On a persistently
degraded home (e.g. app state left by a preceding Frida session)
every gate also relaunched/refreshed/backed, so legs kept
inheriting a just-relaunched or still-degraded screen (label
matching not_found) while the 25-min soft deadline -- which
applied equally to core and optional legs -- burned in recovery
instead of exploration; by settings it was exhausted. A sparse
but navigable home (tabs visible, <50 app nodes, e.g. empty
catalogue) also counted unhealthy and triggered needless
relaunch/refresh thrash. Fix: gates are now CHEAP and
non-blocking (one raw hierarchy capture, no dump_screen recovery
loop, no dumpsys unless the hierarchy is ambiguous; at most ONE
recovery action -- back / refresh tap / launch -- then one
recheck capture, freshest nodes returned, degraded state
recorded and the leg proceeds anyway); gate launches/refreshes
are globally capped with a cooldown and a cumulative gate-time
budget, and gates never recover past the core deadline reserve;
navigable (app on top + home tabs, no drawer/overlay) is healthy
enough regardless of node count. back_to_home and drawer/
overflow strategy recovery use the same cheap captures with
bounded backs/launches and a per-call drawer time budget;
dump_screen itself gets a wall budget and at most one relaunch.
Core legs (filters, tabs, favourites, search, playlists, drawer,
settings, event-card boundary) run FIRST under a later core
deadline; optional legs (rotation, PiP playback, persistence,
offline) keep an earlier start cutoff so storage forensics
(always run) cannot be starved by either tier.

Outputs: <out-dir>/ui5.json + <out-dir>/ui5.md. Stdlib only.
"""

import argparse
import collections
import datetime
import hashlib
import json
import os
import re
import shlex
import sqlite3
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
# Hash gate: exact values from .github/workflows/re4.yml (round 4).
EXPECTED_APK_SIZE = 20168036
EXPECTED_APK_SHA256 = (
    "43293f09dcd1a7090b9469305f90b46944fffaf440329c1b9e7876698b31b8ba")
# Legal test HLS only; the full URL is typed into the app but NEVER
# written to output (referred to as "legal test HLS (mux.dev)").
TEST_STREAM_URL = "https://test-streams.mux.dev/x36xhzz/x36xhzz.m3u8"
LEGAL_PLAYLIST_NAME = "Legal Test"
LEGAL_STREAM_NAME = "Legal Test Stream"
SEARCH_QUERY = "cricket"
# Two-tier deadlines (fix round 2). Core legs run first and may
# START up to the core deadline; optional legs (rotation/PiP/
# persistence/offline) only start before the earlier optional
# cutoff, reserving the tail for storage forensics, which always
# runs. The old single 1500 s soft deadline applied to core legs
# too, so gate/recovery burn starved them (CI 50062546064).
CORE_DEADLINE_S = 2400         # core legs may start before ~40 min
OPTIONAL_DEADLINE_S = 1800     # optional legs start before ~30 min
SOFT_DEADLINE_S = OPTIONAL_DEADLINE_S   # legacy alias (optional tier)
MAX_CAPTURE_ATTEMPTS = 6
DUMP_SCREEN_BUDGET_S = 60      # wall cap for one dump_screen() call
MAX_DRAWER_ITEMS = 20
MAX_SETTINGS_ITEMS = 14
MAX_STORAGE_FILES = 2000
# Health gate: proved home was 162 nodes; launcher/degraded screens
# were 34 nodes. Navigable = app on top + home tabs + no drawer/
# overlay; node count is recorded as quality shape only (a sparse
# empty-catalogue home is still navigable and must not trigger
# relaunch/refresh thrash -- fix round 2).
HEALTH_MIN_APP_NODES = 50
# Cheap-gate caps: at most 2 raw captures (check + post-recovery
# recheck) and ONE recovery action per gate; launches/refreshes
# globally capped with a cooldown; cumulative gate wall time
# capped so gates can never consume the deadline by repetition.
HEALTH_GATE_BUDGET_S = 60
HEALTH_GATE_MAX_LAUNCHES = 4
HEALTH_GATE_MAX_REFRESHES = 4
HEALTH_GATE_TOTAL_BUDGET_S = 420
HEALTH_RECOVERY_COOLDOWN_S = 120
# Gate recovery only while this much core-deadline time remains
# after it, so a gate can never eat the leg it precedes.
HEALTH_GATE_CORE_RESERVE_S = 300
BACK_HOME_BUDGET_S = 60
DRAWER_BUDGET_S = 150          # per open_drawer() call, all strategies
OVERFLOW_BUDGET_S = 90         # per _open_overflow_menu() call
# dump_screen()/back_to_home() recovery launches share this cap
# (explicit leg launches -- persistence/offline/exit -- do not).
MAX_RECOVERY_LAUNCHES = 6
MAX_PREF_KEYS_PER_FILE = 200
MAX_DB_PULL_BYTES = 64 * 1024 * 1024

SYSTEM_DIALOG_PACKAGES = {
    "android",
    "com.android.systemui",
    "com.google.android.apps.nexuslauncher",
    "com.android.launcher3",
    "com.android.launcher",
}
LAUNCHER_PACKAGES = (
    "com.google.android.apps.nexuslauncher",
    "com.android.launcher3",
    "com.android.launcher",
)
# Packages whose foreground presence means an ad SDK surface. Presence
# is recorded; nothing in them is ever tapped.
AD_PACKAGES = (
    "com.mbridge", "com.mintegral", "com.google.android.gms.ads",
    "com.facebook.ads", "com.applovin", "com.unity3d.ads",
)
SYSTEM_DIALOG_RE = re.compile(
    r"isn[’']?t responding|is not responding|keeps stopping|"
    r"has stopped|isn[’']?t working", re.IGNORECASE)
SYSTEM_DIALOG_BUTTONS_FIRST = ("wait", "close app", "ok")
SYSTEM_DIALOG_BUTTONS_RETRY = ("close app", "wait", "ok")

# Known UI chrome vocabulary (round-4 runtime labels + static drawer /
# form / dialog labels from docs/RE-REPORT.md). Only labels matching
# this allowlist (case-insensitive, whole-label) are emitted verbatim
# from catalogue-bearing screens; everything else is counted.
KNOWN_LABELS = {
    # shell / tabs / top actions / filters
    "live events", "events", "sports", "categories", "favourites",
    "favorites", "favourite channels", "favorite channels", "refresh",
    "search channels", "search", "all", "live", "today", "finished",
    "tomorrow", "upcoming", "recent", "home", "menu",
    "open navigation drawer", "navigation drawer", "more options",
    "open drawer", "main menu", "options", "all events", "live now",
    "completed", "ended", "scheduled", "fixtures", "my playlists",
    "playlist", "navigate up", "back", "close", "cancel", "ok",
    "done", "save",
    "add", "delete", "remove", "edit", "retry", "try again",
    "loading", "please wait", "no favourites found",
    "no favorites found", "no relevant content found",
    "no channels found", "no events found", "no results found",
    "nothing found", "empty", "version: 7.5", "version 7.5",
    "open wifi settings", "open mobile data settings",
    "no internet connection", "no connection", "offline",
    # drawer (static inventory, RE-REPORT round 3)
    "network stream", "playlists", "playlists/iptv", "iptv",
    "cric score", "foot score", "floating player",
    "enable low quality", "low quality", "copyright", "telegram",
    "contact", "contact us", "email", "update app", "update",
    "share", "exit", "notifications", "notification", "settings",
    "about", "privacy policy", "terms", "rate us", "support",
    "delete all", "clear all",
    # playlists / forms
    "add playlist", "add from url", "from url", "m3u url",
    "add from file", "from file", "pick playlist file",
    "xtream codes", "xtream", "add stream", "manual stream",
    "playlist name", "name", "title", "stream title", "url",
    "playlist url", "stream url", "server url", "server",
    "username", "password", "user-agent", "user agent", "referer",
    "origin", "licence", "license", "drm", "drm type", "http",
    "https", "login", "connect", "submit", "create", "import",
    "advanced", "headers",
    # favourite menu / generic actions
    "add to favourites", "add to favorites", "remove from favourites",
    "remove from favorites", "favourite", "favorite", "unfavourite",
    "details", "info", "more", "play", "pause", "stop",
    # update / ad shape labels (recorded, never tapped)
    "update available", "new version available", "download",
    "install", "later", "not now", "skip", "sponsored",
    "advertisement", "ad", "watch ad", "support ad",
    # player chrome (legal stream only)
    "show player controls", "hide player controls",
    # our own legal entries
    "legal test", "legal test stream",
}
# Category-level examples that may be emitted (sport/category names,
# never event/channel titles).
CATEGORY_LABELS = {
    "cricket", "football", "soccer", "basketball", "baseball",
    "tennis", "golf", "hockey", "ice hockey", "rugby", "boxing",
    "mma", "wwe", "darts", "f1", "formula 1", "motorsport",
    "netball", "aussie rules", "american football", "handball",
    "pubg", "premier league", "laliga", "serie a", "bundesliga",
    "ucl", "champions league", "world cup", "copa del rey",
    "championship", "ligue 1", "süper lig", "mls", "usl",
    "king's cup", "dazn live", "live tv", "movies", "news",
    "kids", "music", "documentary", "entertainment",
}
# Contexts whose labels are UI chrome by construction (no catalogue
# titles), where a strict safe-label shape may also be emitted.
LABEL_SAFE_CONTEXTS = {"drawer", "settings", "form", "dialog",
                       "playlists", "menu"}
SAFE_LABEL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9 &/()'’.-]{1,47}$")
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SAFE_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
TIME_SHAPE_RE = re.compile(
    r"\b\d{1,2}:\d{2}\b|\b\d{1,2}\s*(am|pm)\b|"
    r"\b\d+\s*(min|mins|hour|hours|day|days)\b|countdown|starts in",
    re.IGNORECASE)
SCORE_SHAPE_RE = re.compile(r"\b\d+\s*[-/]\s*\d+\b|\bvs\.?\b",
                            re.IGNORECASE)
AD_LABEL_RE = re.compile(
    r"^(sponsored|advertisement|ad|skip( ad)?|watch ad|"
    r"reward(ed)? ad|support ad)$", re.IGNORECASE)
UPDATE_LABEL_RE = re.compile(
    r"update available|new version|update now|download update|"
    r"force update|please update", re.IGNORECASE)
EMPTY_LABEL_RE = re.compile(
    r"no .{0,30}(found|available)|nothing (found|here)|"
    r"list is empty|no favourites|no favorites", re.IGNORECASE)
LOADING_LABEL_RE = re.compile(r"^(loading|please wait)\b",
                              re.IGNORECASE)


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def cap(text, limit=300):
    text = redact_text(str(text)).strip()
    return text[:limit] + ("..." if len(text) > limit else "")


def norm_label(text):
    return re.sub(r"\s+", " ", (text or "").strip().lower())


def emit_label(text, context):
    """Verbatim label if allowlisted / category / safe-context shape,
    else None (caller counts it as unknown). Never returns a label
    containing a URL, @, or long digit run."""
    raw = (text or "").strip()
    if not raw or len(raw) > 80:
        return None
    if "://" in raw or "@" in raw or re.search(r"\d{6,}", raw):
        return None
    low = norm_label(raw)
    if low in KNOWN_LABELS or low in CATEGORY_LABELS:
        return cap(raw, 80)
    if context in LABEL_SAFE_CONTEXTS and SAFE_LABEL_RE.match(raw) \
            and not re.search(r"\d{3,}", raw):
        return cap(raw, 80)
    return None


def label_category(text):
    low = norm_label(text)
    if low in KNOWN_LABELS:
        return "known_ui"
    if low in CATEGORY_LABELS:
        return "category"
    if AD_LABEL_RE.match(low):
        return "ad_label"
    if UPDATE_LABEL_RE.search(low):
        return "update_label"
    if EMPTY_LABEL_RE.search(low):
        return "empty_state"
    if TIME_SHAPE_RE.search(text or ""):
        return "time_shape"
    if SCORE_SHAPE_RE.search(text or ""):
        return "score_shape"
    if re.fullmatch(r"[\d\s:./-]+", text or ""):
        return "numeric_shape"
    return "unknown"


def bounds_tuple(bounds):
    m = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", bounds or "")
    if not m:
        return None
    return tuple(int(v) for v in m.groups())


def bounds_center(bounds):
    bt = bounds_tuple(bounds)
    if not bt or bt[2] <= bt[0] or bt[3] <= bt[1]:
        return None
    return (bt[0] + bt[2]) // 2, (bt[1] + bt[3]) // 2


class Runner:
    def __init__(self, apk, out_dir, package, serial):
        self.apk = Path(apk)
        self.out_dir = Path(out_dir)
        self.package = package
        self.serial = serial
        self.started = time.monotonic()
        self.component = None
        self.external_component = None
        self.uid = None
        self.density_dpi = None
        self.connectivity_disabled = False
        self.root_mode = False
        self.run_as_ok = False
        self.display_w = None
        self.display_h = None
        self.last_drawer_strategy = None
        self.playlists_route = None
        self.current_screen = "start"
        # Fix round 2 budget state: cumulative gate wall time and
        # recovery-action counts, so repeated gates/recoveries on a
        # persistently degraded home degrade to check-only instead
        # of consuming the deadline.
        self.gate_total_s = 0.0
        self.gate_launches = 0
        self.gate_refreshes = 0
        self.recovery_launches = 0
        self.last_gate_recovery_at = None
        self.drawer_failed_at = None
        self.overflow_failed_at = None
        self.report = {
            "meta": {
                "tool": "re/ui5.py (round 5 slice B: UI + storage)",
                "package": package,
                "started_utc": utc_now(),
                "boundary": "UI/storage shape only; no catalogue "
                            "playback, no ad clicks, no update "
                            "acceptance, legal test HLS (mux.dev) "
                            "only, no event/channel name listing",
                "deadlines_s": {
                    "core_leg_start": CORE_DEADLINE_S,
                    "optional_leg_start": OPTIONAL_DEADLINE_S,
                    "storage": "always",
                    "health_gate_per_call": HEALTH_GATE_BUDGET_S,
                    "health_gate_total": HEALTH_GATE_TOTAL_BUDGET_S,
                    "drawer_per_call": DRAWER_BUDGET_S,
                },
            },
            "steps": [],
            "screens": [],
            "navigation_map": [],
            "verdicts": {},
            "health_gates": [],
            "drawer_open_attempts": [],
        }

    # -- plumbing ------------------------------------------------------

    def elapsed(self):
        return time.monotonic() - self.started

    def past_deadline(self, limit_s=OPTIONAL_DEADLINE_S):
        return self.elapsed() > limit_s

    def past_core_deadline(self):
        return self.elapsed() > CORE_DEADLINE_S

    def run(self, cmd, timeout):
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
            out = exc.stdout.decode("utf-8", errors="replace") \
                if exc.stdout else ""
            return {"rc": None, "stdout": out, "stderr": "",
                    "timed_out": True, "error": "timeout",
                    "duration_s": round(time.monotonic() - t0, 2)}
        except OSError as exc:
            return {"rc": None, "stdout": "", "stderr": "",
                    "timed_out": False, "error": repr(exc),
                    "duration_s": round(time.monotonic() - t0, 2)}

    def run_bytes(self, cmd, timeout, max_bytes):
        """Binary-safe bounded capture (database schema fallback)."""
        try:
            proc = subprocess.run(cmd, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE,
                                  timeout=timeout)
            return proc.returncode, proc.stdout[:max_bytes], \
                len(proc.stdout) > max_bytes
        except (subprocess.TimeoutExpired, OSError):
            return None, b"", False

    def adb(self, args, timeout=30):
        cmd = ["adb"]
        if self.serial:
            cmd += ["-s", self.serial]
        return self.run(cmd + args, timeout)

    def shell(self, command, timeout=30):
        return self.adb(["shell", command], timeout=timeout)

    def step(self, name, fn, optional=False, tier=None):
        """tier: "core" (start before CORE_DEADLINE_S), "optional"
        (start before OPTIONAL_DEADLINE_S, reserving the tail for
        storage), or "always" (storage/aggregates/setup). The legacy
        optional=True maps to the optional tier."""
        if tier is None:
            tier = "optional" if optional else "always"
        limit = {"core": CORE_DEADLINE_S,
                 "optional": OPTIONAL_DEADLINE_S}.get(tier)
        if limit is not None and self.past_deadline(limit):
            status = ("skipped_soft_deadline" if tier == "optional"
                      else "skipped_core_deadline")
            self.report["steps"].append({
                "name": name, "ok": False, "tier": tier,
                "skipped": f"{tier} deadline",
                "elapsed_s": round(self.elapsed(), 1),
                "duration_s": 0})
            self.verdict(name, status,
                         {"elapsed_s": round(self.elapsed(), 1),
                          "deadline_s": limit})
            return None
        t0 = time.monotonic()
        try:
            detail = fn()
            ok = not (isinstance(detail, dict)
                      and detail.get("ok") is False)
            entry = {"name": name, "ok": ok, "tier": tier,
                     "elapsed_s": round(self.elapsed(), 1),
                     "duration_s": round(time.monotonic() - t0, 2)}
            if detail is not None:
                entry["detail"] = detail
            self.report["steps"].append(entry)
            return detail
        except Exception as exc:  # a step failure is evidence
            self.report["steps"].append({
                "name": name, "ok": False, "tier": tier,
                "error": cap(repr(exc)),
                "elapsed_s": round(self.elapsed(), 1),
                "duration_s": round(time.monotonic() - t0, 2)})
            self.verdict(name, "error", cap(repr(exc), 160))
            return None

    def verdict(self, feature, status, evidence=None):
        entry = {"status": status}
        if evidence is not None:
            entry["evidence"] = evidence
        self.report["verdicts"][feature] = entry

    def edge(self, to_label, action, found, detail=None):
        entry = {"from": self.current_screen, "to": to_label,
                 "action": action, "found": bool(found)}
        if detail:
            entry["detail"] = detail
        self.report["navigation_map"].append(entry)
        if found:
            self.current_screen = to_label
        return entry

    # -- device / package ------------------------------------------------

    def device_facts(self):
        wait = self.adb(["wait-for-device"], timeout=60)
        props = {}
        for key in ("ro.build.version.sdk", "ro.build.version.release",
                    "ro.product.model", "ro.product.cpu.abi",
                    "ro.build.characteristics"):
            res = self.shell(f"getprop {key}", timeout=15)
            props[key] = cap(res["stdout"], 80) if res["rc"] == 0 else None
        size = self.shell("wm size", timeout=15)
        density = self.shell("wm density", timeout=15)
        m = re.search(r"(\d+)", density["stdout"])
        self.density_dpi = int(m.group(1)) if m else None
        wm = re.search(r"(\d+)x(\d+)", size["stdout"])
        if wm:
            self.display_w = int(wm.group(1))
            self.display_h = int(wm.group(2))
        self.report["meta"]["emulator"] = {
            "wait_for_device_rc": wait["rc"],
            "sdk": props["ro.build.version.sdk"],
            "android_release": props["ro.build.version.release"],
            "model": props["ro.product.model"],
            "abi": props["ro.product.cpu.abi"],
            "characteristics": props["ro.build.characteristics"],
            "wm_size": cap(size["stdout"], 80),
            "density_dpi": self.density_dpi,
        }
        return {"ok": wait["rc"] == 0, "sdk": props["ro.build.version.sdk"]}

    def install(self):
        res = self.adb(["install", "-r", "-g", str(self.apk)],
                       timeout=240)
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

        def grab(pattern):
            m = re.search(pattern, text)
            return m.group(1) if m else None

        flags = grab(r"flags=\[([^\]]*)\]") or ""
        info = {
            "found": dump["rc"] == 0 and "versionCode" in text,
            "version_code": grab(r"versionCode=(\d+)"),
            "version_name": grab(r"versionName=(\S+)"),
            "target_sdk": grab(r"targetSdk=(\d+)"),
            "min_sdk": grab(r"minSdk=(\d+)"),
            "uid": grab(r"userId=(\d+)"),
            "debuggable": "DEBUGGABLE" in flags,
        }
        if info["uid"]:
            self.uid = int(info["uid"])
        for line in text.splitlines():
            if "externalplayback" not in line.lower():
                continue
            m = re.search(r"([\w.]+)/([\w.$]+)", line)
            if m and "externalplayback" in m.group(2).lower():
                self.external_component = f"{m.group(1)}/{m.group(2)}"
                break
        info["external_playback_component"] = self.external_component
        self.report["package_info"] = info
        return {"ok": info["found"], "version_name": info["version_name"]}

    # -- launch / foreground --------------------------------------------

    def resolve_component(self):
        res = self.shell(
            "cmd package resolve-activity --brief "
            "-a android.intent.action.MAIN "
            f"-c android.intent.category.LAUNCHER {self.package}",
            timeout=20)
        for line in res["stdout"].splitlines():
            line = line.strip()
            if "/" in line and line.startswith(self.package):
                self.component = line.split()[0]
        return self.component

    @staticmethod
    def _is_launcher_top(top):
        return bool(top) and top.startswith(
            tuple(pkg + "/" for pkg in LAUNCHER_PACKAGES))

    def keyevent(self, code, name=None, actions=None):
        self.shell(f"input keyevent {code}", timeout=15)
        if actions is not None and name:
            actions.append(name)

    def top_activity(self):
        res = self.shell("dumpsys activity activities", timeout=20)
        for pat in (r"topResumedActivity=ActivityRecord\{[^}]*?\s"
                    r"([\w.]+/[\w.$]+)",
                    r"mResumedActivity:\s*ActivityRecord\{[^}]*?\s"
                    r"([\w.]+/[\w.$]+)",
                    r"ResumedActivity:\s*ActivityRecord\{[^}]*?\s"
                    r"([\w.]+/[\w.$]+)"):
            m = re.search(pat, res["stdout"])
            if m:
                return cap(m.group(1), 160)
        focus = self.shell("dumpsys window windows", timeout=20)
        m = re.search(r"mCurrentFocus=Window\{[^}]*?\s([\w.]+/[\w.$]+)\}",
                      focus["stdout"])
        return cap(m.group(1), 160) if m else None

    def pid(self):
        res = self.shell(f"pidof {self.package}", timeout=15)
        m = re.search(r"\b(\d+)\b", res["stdout"])
        return int(m.group(1)) if m else None

    def start_app(self, label):
        if not self.component:
            self.resolve_component()
        record = {"label": label, "component": self.component}
        if self.component:
            res = self.shell(
                f"am start -W -n {shlex.quote(self.component)}",
                timeout=45)
            out = res["stdout"] + res["stderr"]
            record["method"] = "am start -W -n <launcher>"
            record["rc"] = res["rc"]
            for key, pat in (("status", r"Status:\s*(\S+)"),
                             ("total_time_ms", r"TotalTime:\s*(\d+)")):
                m = re.search(pat, out)
                record[key] = int(m.group(1)) if m \
                    and m.group(1).isdigit() else (m.group(1) if m
                                                   else None)
        else:
            res = self.shell(
                f"monkey -p {self.package} "
                "-c android.intent.category.LAUNCHER 1", timeout=45)
            record["method"] = "monkey launcher (resolve failed)"
            record["rc"] = res["rc"]
        time.sleep(2)
        return record

    def wait_for_app_top(self, timeout_s=20, wait_past_splash=True,
                         allow_relaunch=True, label="wait"):
        deadline = time.monotonic() + timeout_s
        polls = backs = relaunches = idle = 0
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
                    and not last_top.startswith(
                        tuple(p + "/" for p in AD_PACKAGES)) \
                    and backs < 2:
                self.keyevent(4, f"BACK_from_{last_top.split('/')[0]}",
                              actions)
                backs += 1
                time.sleep(2)
                continue
            if allow_relaunch and relaunches < 1 and polls >= 2:
                relaunches += 1
                actions.append("relaunch")
                self.start_app(f"{label}-wait-relaunch")
                continue
            idle += 1
            if idle >= 5:
                break
            time.sleep(2)
        return {"ok": bool(last_top and last_top.startswith(
                    self.package + "/")),
                "top_activity": last_top, "polls": polls,
                "actions": actions}

    def launch(self, label, wait_past_splash=True):
        record = self.start_app(label)
        record["wait_for_app_top"] = self.wait_for_app_top(
            timeout_s=20, wait_past_splash=wait_past_splash,
            allow_relaunch=True, label=label)
        record["top_activity"] = self.top_activity()
        record["pid"] = self.pid()
        return record

    def ensure_foreground(self):
        top = self.top_activity()
        if top and top.startswith(self.package + "/"):
            return top
        self.launch("relaunch-ensure-foreground")
        return self.top_activity()

    def prepare_for_cold_launch(self):
        record = {}
        chrome = self.shell("pm disable-user com.android.chrome",
                            timeout=30)
        out = (chrome["stdout"] + chrome["stderr"]).strip().splitlines()
        record["chrome_disable_rc"] = chrome["rc"]
        record["chrome_disable_lines"] = [cap(ln, 160)
                                          for ln in out[-2:]]
        _screen, _nodes, cleanup = self.dump_screen(
            "pre-cold-launch", context="system", expect_app=False,
            recover=False, record_screen=False)
        record["dialog_cleanup"] = cleanup
        top = self.top_activity()
        keys = []
        if top and not self._is_launcher_top(top) \
                and not top.startswith(self.package + "/"):
            self.keyevent(4, "BACK", keys)
            time.sleep(2)
        self.keyevent(3, "HOME", keys)
        time.sleep(1.5)
        record["keys"] = keys
        record["top_after_keys"] = self.top_activity()
        self.report["system_prep"] = record
        return {"chrome_disable_rc": chrome["rc"],
                "dialog_taps": cleanup["dialog_tap_count"]}


    # -- hierarchy capture + census --------------------------------------
    # Raw XML is parsed in memory and never written. Internal nodes
    # keep raw text/desc for matching; the emitted screen census only
    # carries allowlisted/category/safe-context labels plus counts.

    def _capture_raw(self, dump_timeout=20, cat_timeout=15,
                     exec_out_fallback=True):
        self.shell("uiautomator dump /sdcard/window_dump.xml",
                   timeout=dump_timeout)
        res = self.shell("cat /sdcard/window_dump.xml",
                         timeout=cat_timeout)
        xml_text = res["stdout"]
        if "<hierarchy" not in xml_text and exec_out_fallback:
            res = self.adb(["exec-out", "cat",
                            "/sdcard/window_dump.xml"], timeout=30)
            xml_text = res["stdout"]
        if "<hierarchy" not in xml_text:
            return {"error": "hierarchy dump unavailable", "nodes": [],
                    "root": None}
        try:
            root_el = ET.fromstring(xml_text)
        except ET.ParseError as exc:
            return {"error": cap(f"hierarchy XML parse failed: {exc!r}"),
                    "nodes": [], "root": None}
        flat = []

        def build(el, ancestor_tap_bounds, depth):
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
                "rid_tail": rid.rsplit("/", 1)[-1] if "/" in rid else "",
                "bounds": bounds,
                "tap_bounds": tap_bounds,
                "clickable": clickable,
                "long_clickable":
                    attrib.get("long-clickable") == "true",
                "scrollable": attrib.get("scrollable") == "true",
                "focusable": attrib.get("focusable") == "true",
                "focused": attrib.get("focused") == "true",
                "enabled": attrib.get("enabled") != "false",
                "selected": attrib.get("selected") == "true",
                "checked": attrib.get("checked") == "true",
                "checkable": attrib.get("checkable") == "true",
                "password": attrib.get("password") == "true",
                "depth": depth,
                "children": [],
            }
            flat.append(node)
            for child in el:
                node["children"].append(build(child, tap_bounds,
                                              depth + 1))
            return node

        root = build(root_el, None, 0)
        return {"error": None, "nodes": flat, "root": root}

    @staticmethod
    def _descendant_labels(node):
        labels = []
        stack = [node]
        while stack:
            cur = stack.pop()
            for value in (cur["text"], cur["desc"]):
                if value:
                    labels.append(value)
            stack.extend(cur["children"])
        return labels

    def _row_candidates(self, nodes):
        """Clickable app rows carrying unknown (catalogue) text:
        event/channel/playlist row SHAPE. Counted, never listed.
        Chrome rows (known label only) and tiny icon buttons are
        excluded by size/label shape."""
        rows = []
        seen_bounds = set()
        for node in nodes:
            if node["package"] != self.package or not node["clickable"]:
                continue
            bt = bounds_tuple(node["bounds"])
            if not bt:
                continue
            width, height = bt[2] - bt[0], bt[3] - bt[1]
            if width < 240 or height < 56 or height > 720:
                continue
            labels = self._descendant_labels(node)
            cats = [label_category(v) for v in labels]
            if "unknown" not in cats and "time_shape" not in cats \
                    and "score_shape" not in cats:
                continue
            if node["bounds"] in seen_bounds:
                continue
            seen_bounds.add(node["bounds"])
            rows.append(node)
        # Drop rows fully contained in another row (nested clickables
        # would double-count one card).
        kept = []
        for node in rows:
            bt = bounds_tuple(node["bounds"])
            contained = False
            for other in rows:
                if other is node:
                    continue
                ot = bounds_tuple(other["bounds"])
                if ot[0] <= bt[0] and ot[1] <= bt[1] \
                        and ot[2] >= bt[2] and ot[3] >= bt[3] \
                        and ot != bt:
                    contained = True
                    break
            if not contained:
                kept.append(node)
        return kept

    def census_screen(self, label, context, capture, top):
        nodes = capture["nodes"]
        app_nodes = [n for n in nodes if n["package"] == self.package]
        known, categories = [], []
        label_cats = collections.Counter()
        unknown_text = unknown_desc = 0
        for node in nodes:
            for field in ("text", "desc"):
                value = node[field]
                if not value:
                    continue
                label_cats[label_category(value)] += 1
                shown = emit_label(value, context)
                if shown is None:
                    if field == "text":
                        unknown_text += 1
                    else:
                        unknown_desc += 1
                elif norm_label(value) in CATEGORY_LABELS:
                    if shown not in categories:
                        categories.append(shown)
                elif shown not in known:
                    known.append(shown)
        class_tails = collections.Counter(
            n["class_tail"] for n in nodes if n["class_tail"])
        packages = collections.Counter(
            n["package"] for n in nodes if n["package"])
        rid_tails = []
        for node in app_nodes:
            tail = node["rid_tail"]
            if tail and SAFE_NAME_RE.match(tail) \
                    and tail not in rid_tails:
                rid_tails.append(tail)
        edit_fields = []
        for node in app_nodes:
            if node["class_tail"] != "EditText":
                continue
            hint = emit_label(node["text"], "form") \
                or emit_label(node["desc"], "form")
            edit_fields.append({
                "rid_tail": node["rid_tail"]
                if SAFE_NAME_RE.match(node["rid_tail"] or "") else None,
                "label_or_hint": hint,
                "masked_input": node["password"],
                "filled_shape": "filled" if node["text"]
                and hint is None else "empty_or_hint",
                "text_length_bucket":
                    "0" if not node["text"] else
                    "1-16" if len(node["text"]) <= 16 else
                    "17-64" if len(node["text"]) <= 64 else "65+",
            })
        switches = []
        for node in app_nodes:
            if node["class_tail"] in ("Switch", "ToggleButton",
                                      "CheckBox") or node["checkable"]:
                labels = self._descendant_labels(node)
                shown = None
                for value in labels:
                    shown = emit_label(value, context)
                    if shown:
                        break
                switches.append({"label": shown,
                                 "class_tail": node["class_tail"],
                                 "checked": node["checked"]})
        rows = self._row_candidates(nodes)
        ad_packages = sorted({p for p in packages
                              if p.startswith(AD_PACKAGES)})
        ad_labels = [v for n in nodes for v in (n["text"], n["desc"])
                     if v and AD_LABEL_RE.match(norm_label(v))]
        update_labels = [emit_label(v, context) or "update_prompt_shape"
                         for n in nodes
                         for v in (n["text"], n["desc"])
                         if v and UPDATE_LABEL_RE.search(v)]
        empty_labels = [emit_label(v, context) or "empty_state_shape"
                        for n in nodes
                        for v in (n["text"], n["desc"])
                        if v and EMPTY_LABEL_RE.search(v)]
        title = None
        for wanted in ("live events", "sports", "categories",
                       "favourites", "playlists/iptv", "playlists",
                       "settings", "notifications", "search"):
            for shown in known:
                if norm_label(shown) == wanted:
                    title = shown
                    break
            if title:
                break
        screen = {
            "label": label,
            "context": context,
            "top_activity": top,
            "title_known": title,
            "node_count": len(nodes),
            "app_node_count": len(app_nodes),
            "packages_present": dict(packages.most_common(6)),
            "class_tails_top": dict(class_tails.most_common(15)),
            "controls": {
                "clickable": sum(1 for n in app_nodes if n["clickable"]),
                "long_clickable": sum(1 for n in app_nodes
                                      if n["long_clickable"]),
                "scrollable": sum(1 for n in app_nodes
                                  if n["scrollable"]),
                "edit_text": len(edit_fields),
                "switch_or_checkable": len(switches),
                "webview_present": any("WebView" in n["class_tail"]
                                       for n in nodes),
                "image_nodes": sum(1 for n in app_nodes
                                   if "Image" in n["class_tail"]),
                "button_nodes": sum(1 for n in app_nodes
                                    if "Button" in n["class_tail"]),
                "row_candidates": len(rows),
            },
            "known_labels": known[:80],
            "category_examples": categories[:20],
            "label_categories": dict(label_cats),
            "unknown_text_count": unknown_text,
            "unknown_desc_count": unknown_desc,
            "resource_id_tails": rid_tails[:80],
            "edit_fields": edit_fields,
            "switches": switches[:20],
            "ad_gate": {
                "present": bool(ad_packages or ad_labels),
                "ad_packages": ad_packages,
                "ad_label_count": len(ad_labels),
                "webview_present": any("WebView" in n["class_tail"]
                                       for n in nodes),
            },
            "update_prompt": {
                "present": bool(update_labels),
                "labels": list(dict.fromkeys(update_labels))[:6],
            },
            "empty_state": {
                "present": bool(empty_labels),
                "labels": list(dict.fromkeys(empty_labels))[:6],
            },
            "loading_present": any(
                LOADING_LABEL_RE.match(v)
                for n in nodes for v in (n["text"], n["desc"]) if v),
            "a11y": self._a11y_census(app_nodes),
        }
        return screen

    def _a11y_census(self, app_nodes):
        clickable = [n for n in app_nodes if n["clickable"]]
        images = [n for n in app_nodes if "Image" in n["class_tail"]]
        edits = [n for n in app_nodes
                 if n["class_tail"] == "EditText"]
        small_targets = 0
        measured = 0
        if self.density_dpi:
            min_px = 48 * self.density_dpi / 160.0
            for node in clickable:
                bt = bounds_tuple(node["bounds"])
                if not bt:
                    continue
                measured += 1
                if (bt[2] - bt[0]) < min_px or (bt[3] - bt[1]) < min_px:
                    small_targets += 1
        return {
            "nodes": len(app_nodes),
            "with_text": sum(1 for n in app_nodes if n["text"]),
            "with_content_desc": sum(1 for n in app_nodes if n["desc"]),
            "clickable": len(clickable),
            "clickable_with_label": sum(
                1 for n in clickable if n["text"] or n["desc"]
                or self._descendant_labels(n)),
            "clickable_unlabelled": sum(
                1 for n in clickable if not n["text"] and not n["desc"]
                and not self._descendant_labels(n)),
            "images": len(images),
            "images_with_desc": sum(1 for n in images if n["desc"]),
            "edit_texts": len(edits),
            "edit_texts_with_label_or_hint": sum(
                1 for n in edits if n["text"] or n["desc"]
                or n["rid_tail"]),
            "focusable": sum(1 for n in app_nodes if n["focusable"]),
            "focused": sum(1 for n in app_nodes if n["focused"]),
            "selected": sum(1 for n in app_nodes if n["selected"]),
            "small_touch_targets_lt48dp": small_targets,
            "touch_targets_measured": measured,
        }

    def _system_dialog(self, capture):
        nodes = capture["nodes"]
        app_present = any(n["package"] == self.package for n in nodes)

        def system_owned(node, allow_bare_ok=True):
            pkg = node["package"]
            if pkg == self.package:
                return False
            if pkg in SYSTEM_DIALOG_PACKAGES:
                return True
            if not pkg and not app_present:
                label = norm_label(node["text"] or node["desc"])
                return allow_bare_ok or label in ("wait", "close app")
            return False

        titles = [n for n in nodes if system_owned(n)
                  and SYSTEM_DIALOG_RE.search(n["text"] or n["desc"])]
        if not titles:
            return None
        buttons = []
        for node in nodes:
            label = norm_label(node["text"] or node["desc"])
            if label in SYSTEM_DIALOG_BUTTONS_FIRST and node["enabled"] \
                    and system_owned(node, allow_bare_ok=False) \
                    and bounds_center(node["tap_bounds"]):
                buttons.append(node)
        return {"title": cap(titles[0]["text"] or titles[0]["desc"], 140),
                "buttons": buttons}

    def dump_screen(self, label, context="app", expect_app=True,
                    recover=True, record_screen=True, settle_loading=True,
                    budget_s=DUMP_SCREEN_BUDGET_S):
        """Capture + census with system-dialog dismissal, ad-gate
        wait/BACK (never an ad tap), foreign-foreground recovery and
        one loading settle. Returns (screen, nodes, cleanup).
        Fix round 2: wall-budgeted (budget_s) with at most ONE
        recovery relaunch, itself under a global cap -- this loop
        nested inside health gates was a deadline sink on degraded
        screens (CI 50062546064). On budget exhaustion the freshest
        capture is returned as-is; callers proceed and record it."""
        cleanup = {"context": label, "attempts": 0, "clean": False,
                   "dialog_taps": [], "dialog_tap_count": 0,
                   "actions": [], "ad_gate_waits": 0,
                   "budget_s": budget_s, "budget_exceeded": False,
                   "final_top_activity": None}
        capture = {"error": "no capture attempted", "nodes": []}
        relaunches = backs = loading_waits = 0
        deadline = time.monotonic() + budget_s
        for attempt in range(MAX_CAPTURE_ATTEMPTS):
            if attempt and time.monotonic() > deadline:
                cleanup["budget_exceeded"] = True
                cleanup["actions"].append("dump_budget_exceeded")
                break
            cleanup["attempts"] = attempt + 1
            capture = self._capture_raw()
            if capture["error"]:
                cleanup["actions"].append("dump_error_retry")
                time.sleep(2)
                continue
            dialog = self._system_dialog(capture)
            if dialog is not None:
                order = SYSTEM_DIALOG_BUTTONS_FIRST \
                    if not cleanup["dialog_taps"] \
                    else SYSTEM_DIALOG_BUTTONS_RETRY
                button = None
                for wanted in order:
                    for node in dialog["buttons"]:
                        if norm_label(node["text"] or node["desc"]) \
                                == wanted:
                            button = node
                            break
                    if button is not None:
                        break
                if button is not None:
                    center = bounds_center(button["tap_bounds"])
                    self.shell(f"input tap {center[0]} {center[1]}",
                               timeout=15)
                    cleanup["dialog_taps"].append({
                        "button": cap(button["text"] or button["desc"],
                                      40),
                        "dialog_title": dialog["title"]})
                    time.sleep(2.5)
                    continue
                if backs < 2:
                    self.keyevent(4, "BACK_no_dialog_button",
                                  cleanup["actions"])
                    backs += 1
                    time.sleep(2)
                    continue
                break
            top = self.top_activity()
            cleanup["final_top_activity"] = top
            if not expect_app:
                cleanup["clean"] = True
                break
            # Ad SDK foreground: wait bounded for auto-dismiss, then
            # BACK (never tap anything ad-owned).
            if top and top.startswith(tuple(p + "/" for p in AD_PACKAGES)):
                if cleanup["ad_gate_waits"] < 3:
                    cleanup["ad_gate_waits"] += 1
                    cleanup["actions"].append("wait_ad_gate")
                    time.sleep(5)
                    continue
                if backs < 2:
                    self.keyevent(4, "BACK_from_ad_gate",
                                  cleanup["actions"])
                    backs += 1
                    time.sleep(2.5)
                    continue
                break
            if top and top.startswith(self.package + "/"):
                if "splash" in top.lower() \
                        and not label.startswith("offline") \
                        and attempt < 3:
                    cleanup["actions"].append("wait_past_splash")
                    time.sleep(2.5)
                    continue
                if settle_loading and loading_waits < 2 and any(
                        LOADING_LABEL_RE.match(v)
                        for n in capture["nodes"]
                        for v in (n["text"], n["desc"]) if v):
                    loading_waits += 1
                    cleanup["actions"].append("wait_loading")
                    time.sleep(3)
                    continue
                cleanup["clean"] = True
                break
            if not recover:
                if attempt < 2:
                    cleanup["actions"].append("wait_for_app_top")
                    time.sleep(2.5)
                    continue
                break
            if top and "/" in top and not self._is_launcher_top(top) \
                    and not top.startswith("com.android.systemui/") \
                    and backs < 2:
                self.keyevent(4, f"BACK_from_{top.split('/')[0]}",
                              cleanup["actions"])
                backs += 1
                time.sleep(2)
                continue
            if relaunches < 1 \
                    and self.recovery_launches < MAX_RECOVERY_LAUNCHES \
                    and time.monotonic() < deadline:
                if top and not self._is_launcher_top(top):
                    self.keyevent(3, "HOME_before_relaunch",
                                  cleanup["actions"])
                    time.sleep(1)
                relaunches += 1
                self.recovery_launches += 1
                cleanup["actions"].append("relaunch_app")
                self.start_app(f"{label}-recovery")
                self.wait_for_app_top(timeout_s=12,
                                      wait_past_splash=True,
                                      allow_relaunch=False,
                                      label=label)
                continue
            break
        cleanup["dialog_tap_count"] = len(cleanup["dialog_taps"])
        cleanup["duration_s"] = round(
            budget_s - (deadline - time.monotonic()), 2)
        # Reuse the in-loop top check on a clean capture instead of
        # paying another dumpsys; re-query only when stale/absent.
        top = cleanup["final_top_activity"] if cleanup["clean"] \
            else self.top_activity()
        cleanup["final_top_activity"] = top
        if capture["error"]:
            screen = {"label": label, "context": context,
                      "top_activity": top, "error": capture["error"],
                      "dialog_cleanup": cleanup}
            if record_screen:
                self.report["screens"].append(screen)
            return screen, [], cleanup
        screen = self.census_screen(label, context, capture, top)
        screen["dialog_cleanup"] = cleanup
        scan = residual_scan({k: screen[k] for k in
                              ("known_labels", "category_examples",
                               "resource_id_tails")})
        screen["residual"] = scan
        if scan["total"] > 0:
            screen["known_labels"] = []
            screen["category_examples"] = []
            screen["resource_id_tails"] = []
            screen["labels_dropped_residual"] = True
        if record_screen:
            self.report["screens"].append(screen)
        return screen, capture["nodes"], cleanup


    # -- navigation primitives --------------------------------------------

    def find_node(self, nodes, patterns, prefer="small",
                  app_only=True, require_tap=True):
        """First enabled node whose text/desc matches a pattern.
        Exact whole-label matches outrank substring matches; prefer
        bottom/top/smallest breaks ties (bottom tabs vs drawer)."""
        compiled = [re.compile(p, re.IGNORECASE) for p in patterns]
        candidates = []
        for node in nodes:
            if not node["enabled"]:
                continue
            if app_only and node["package"] != self.package:
                continue
            if require_tap and not bounds_center(node["tap_bounds"]):
                continue
            for value in (node["text"], node["desc"]):
                if not value:
                    continue
                for idx, pat in enumerate(compiled):
                    if pat.search(value):
                        exact = 0 if pat.fullmatch(value.strip()) else 1
                        bt = bounds_tuple(node["tap_bounds"]) or (0, 0, 0, 0)
                        area = max(1, (bt[2] - bt[0]) * (bt[3] - bt[1]))
                        if prefer == "bottom":
                            pos = -bt[1]
                        elif prefer == "top":
                            pos = bt[1]
                        else:
                            pos = area
                        candidates.append(
                            ((idx, exact, pos), node, value))
                        break
                else:
                    continue
                break
        if not candidates:
            return None, None
        candidates.sort(key=lambda item: item[0])
        return candidates[0][1], candidates[0][2]

    def tap_node(self, node, settle_s=2.5):
        center = bounds_center(node["tap_bounds"]) if node else None
        if center is None:
            return False
        self.shell(f"input tap {center[0]} {center[1]}", timeout=15)
        time.sleep(settle_s)
        return True

    def long_press_node(self, node, hold_ms=900, settle_s=2.0):
        center = bounds_center(node["bounds"]) if node else None
        if center is None:
            center = bounds_center(node["tap_bounds"]) if node else None
        if center is None:
            return False
        self.shell(f"input swipe {center[0]} {center[1]} "
                   f"{center[0]} {center[1]} {hold_ms}", timeout=15)
        time.sleep(settle_s)
        return True

    def back(self, settle_s=2.0):
        self.keyevent(4)
        time.sleep(settle_s)

    def type_text(self, text):
        """Type via adb input; spaces as %s. The value itself is
        never recorded by callers."""
        encoded = text.replace("%", "%25").replace(" ", "%s")
        res = self.shell(f"input text {shlex.quote(encoded)}",
                         timeout=20)
        time.sleep(1.2)
        return res["rc"] == 0

    def goto(self, patterns, screen_label, context="app",
              prefer="small", from_nodes=None, action=None):
        """Find + tap a labelled affordance on the current screen
        (fresh dump unless nodes supplied), census the result.
        Returns (screen, nodes, matched_label_or_None)."""
        if from_nodes is None:
            _pre, from_nodes, _c = self.dump_screen(
                f"pre:{screen_label}", context=context,
                record_screen=False)
        node, matched = self.find_node(from_nodes, patterns,
                                       prefer=prefer)
        if node is None:
            self.edge(screen_label, action or patterns[0], False,
                      "affordance not found")
            return None, from_nodes, None
        shown = emit_label(matched, context) or "labelled_affordance"
        self.tap_node(node)
        screen, nodes, _c = self.dump_screen(screen_label,
                                             context=context)
        self.edge(screen_label, action or f"tap:{shown}", True,
                  f"top={screen.get('top_activity')}")
        return screen, nodes, matched

    def home_visible(self, nodes):
        labels = {norm_label(v) for n in nodes
                  for v in (n["text"], n["desc"]) if v}
        return bool({"live events", "sports", "categories"}
                    & labels) and "sports" in labels

    def _cheap_capture(self, label, context="app",
                       record_screen=False):
        """ONE raw hierarchy capture + census, NO dump_screen
        recovery loop, NO ad/splash/loading waits, short timeouts,
        no exec-out fallback. App-on-top is inferred from hierarchy
        packages (the dump is the active window); dumpsys
        top_activity is paid only when no app nodes are present and
        the foreground is genuinely ambiguous. This is the health
        gate / back-to-home / drawer-recovery capture (fix round 2:
        gates must be cheap and non-blocking). Returns
        (screen, nodes); screen carries top_activity (may be None
        when inferred), top_source and app_top_inferred."""
        capture = self._capture_raw(dump_timeout=12, cat_timeout=8,
                                    exec_out_fallback=False)
        nodes = capture["nodes"]
        app_nodes = sum(1 for n in nodes
                        if n["package"] == self.package)
        launcher_nodes = sum(
            1 for n in nodes if n["package"] in LAUNCHER_PACKAGES)
        top = None
        top_source = "hierarchy_packages"
        app_top = app_nodes > 0 and launcher_nodes == 0
        if app_nodes == 0 and not capture["error"]:
            top = self.top_activity()
            top_source = "dumpsys_no_app_nodes"
            app_top = bool(top and top.startswith(
                self.package + "/"))
        if capture["error"]:
            screen = {"label": label, "context": context,
                      "top_activity": top, "top_source": top_source,
                      "app_top_inferred": False,
                      "error": capture["error"], "controls": {},
                      "known_labels": [], "category_examples": []}
        else:
            screen = self.census_screen(label, context, capture, top)
            screen["top_source"] = top_source
            screen["app_top_inferred"] = app_top
            scan = residual_scan({k: screen[k] for k in
                                  ("known_labels",
                                   "category_examples",
                                   "resource_id_tails")})
            screen["residual"] = scan
            if scan["total"] > 0:
                screen["known_labels"] = []
                screen["category_examples"] = []
                screen["resource_id_tails"] = []
                screen["labels_dropped_residual"] = True
        if record_screen:
            self.report["screens"].append(screen)
        return screen, nodes

    def back_to_home(self, max_backs=4):
        """BACK (bounded, cheap captures) until bottom tabs visible.
        Relaunch ONLY if the app is not on top (exited/left) and the
        global recovery-launch cap allows; a merely deep in-app
        stack is recorded degraded and left for the next leg's gate
        instead of being relaunched away. Wall-budgeted; never
        blocks a leg. Returns (screen, nodes, record)."""
        record = {"backs": 0, "relaunched": False, "home": False,
                  "degraded": False}
        t0 = time.monotonic()
        screen, nodes = self._cheap_capture("return-home-check")
        for _ in range(max_backs):
            if self.home_visible(nodes) \
                    and not self._drawer_open(nodes) \
                    and not self._overlay_open(nodes):
                record["home"] = True
                break
            if screen.get("error") \
                    or time.monotonic() - t0 > BACK_HOME_BUDGET_S:
                record["degraded"] = True
                record["reason"] = screen.get("error") \
                    or "back_home_budget_exceeded"
                break
            if not screen.get("app_top_inferred"):
                break   # exited/left: relaunch below, no BACK spam
            # Exit-confirm dialog: cancel/back, never confirm exit
            # unless the exit leg itself is being probed.
            self.back(settle_s=1.2)
            record["backs"] += 1
            screen, nodes = self._cheap_capture("return-home-check")
            if not screen.get("app_top_inferred") \
                    and not screen.get("error"):
                break
        if not record["home"] and self.home_visible(nodes) \
                and not self._drawer_open(nodes) \
                and not self._overlay_open(nodes):
            record["home"] = True   # final BACK landed home
        if record["home"]:
            self.current_screen = "home"
        elif not screen.get("error") \
                and not screen.get("app_top_inferred") \
                and self.recovery_launches < MAX_RECOVERY_LAUNCHES \
                and time.monotonic() - t0 <= BACK_HOME_BUDGET_S:
            self.recovery_launches += 1
            record["relaunched"] = True
            self.start_app("return-home-relaunch")
            screen, nodes = self._cheap_capture(
                "home-after-relaunch", record_screen=True)
            record["home"] = self.home_visible(nodes) \
                and not self._drawer_open(nodes)
            record["degraded"] = not record["home"]
            if record["home"]:
                self.current_screen = "home"
        else:
            record["degraded"] = True
        record["duration_s"] = round(time.monotonic() - t0, 2)
        return screen, nodes, record

    # -- health gate / shape helpers (fix round) -------------------------

    def _display_size(self, nodes=None):
        """Current-orientation size from node bounds, else wm size,
        else the pixel_6 profile the workflow pins."""
        max_x = max_y = 0
        for node in nodes or []:
            bt = bounds_tuple(node["bounds"])
            if bt:
                max_x = max(max_x, bt[2])
                max_y = max(max_y, bt[3])
        if max_x >= 320 and max_y >= 320:
            return max_x, max_y
        if self.display_w and self.display_h:
            return self.display_w, self.display_h
        return 1080, 2400

    def _swipe(self, x1, y1, x2, y2, duration_ms=350, settle_s=2.0):
        self.shell(
            f"input swipe {int(x1)} {int(y1)} {int(x2)} {int(y2)} "
            f"{int(duration_ms)}", timeout=15)
        time.sleep(settle_s)

    def _labels_census_shape(self, nodes, context="app"):
        """Safe-labels census shape for a not-found diagnosis: known/
        category/safe-context labels verbatim, everything else only
        as category counts. Never an unknown label verbatim."""
        known, categories = [], []
        cats = collections.Counter()
        unknown = 0
        for node in nodes:
            if node["package"] != self.package:
                continue
            for value in (node["text"], node["desc"]):
                if not value:
                    continue
                cats[label_category(value)] += 1
                shown = emit_label(value, context)
                if shown is None:
                    unknown += 1
                elif norm_label(value) in CATEGORY_LABELS:
                    if shown not in categories:
                        categories.append(shown)
                elif shown not in known:
                    known.append(shown)
        width, height = self._display_size(nodes)
        top_clickables = []
        for node in nodes:
            if node["package"] != self.package \
                    or not node["clickable"]:
                continue
            bt = bounds_tuple(node["tap_bounds"])
            if not bt or bt[1] > height * 0.5:
                continue
            labels = [emit_label(v, context)
                      for v in self._descendant_labels(node) if v]
            top_clickables.append({
                "x": bt[0], "y": bt[1],
                "w": bt[2] - bt[0], "h": bt[3] - bt[1],
                "class_tail": node["class_tail"],
                "safe_labels": [v for v in labels if v][:4],
                "label_categories": dict(collections.Counter(
                    label_category(v)
                    for v in self._descendant_labels(node) if v)),
            })
        top_clickables.sort(key=lambda c: (c["y"], c["x"]))
        return {
            "node_count": len(nodes),
            "app_node_count": sum(
                1 for n in nodes if n["package"] == self.package),
            "display_shape": [width, height],
            "known_labels": known[:60],
            "category_examples": categories[:20],
            "label_categories": dict(cats),
            "unknown_label_count": unknown,
            "top_clickables": top_clickables[:24],
            "chip_rows": [self._chip_row_shape(row, context)
                          for row in self._chip_row_candidates(nodes)],
        }

    def _chip_row_candidates(self, nodes):
        """Horizontal scrollable rows in the upper screen that could
        be a filter chip row, with their chip-sized clickable
        children in x order. Internal: carries node refs."""
        width, height = self._display_size(nodes)
        rows = []
        for node in nodes:
            if node["package"] != self.package \
                    or not node["scrollable"]:
                continue
            bt = bounds_tuple(node["bounds"])
            if not bt:
                continue
            row_w, row_h = bt[2] - bt[0], bt[3] - bt[1]
            if row_w < width * 0.6 or not 40 <= row_h <= 320 \
                    or bt[1] > height * 0.55:
                continue
            chips = []
            seen = set()
            for child in self._walk(node):
                if child is node or not child["clickable"]:
                    continue
                ct = bounds_tuple(child["bounds"])
                if not ct or child["bounds"] in seen:
                    continue
                chip_w, chip_h = ct[2] - ct[0], ct[3] - ct[1]
                if chip_w < 48 or chip_w > width * 0.5 \
                        or chip_h < 32 or chip_h > row_h + 40:
                    continue
                seen.add(child["bounds"])
                chips.append({
                    "node": child, "bounds": child["bounds"],
                    "x": ct[0], "w": chip_w, "h": chip_h,
                    "labels": [v for v in
                               self._descendant_labels(child) if v],
                    "selected": child["selected"],
                    "checked": child["checked"],
                })
            # Drop chips contained in a wider chip (nested clickables).
            chips = [c for c in chips if not any(
                o is not c
                and bounds_tuple(o["bounds"])[0]
                <= bounds_tuple(c["bounds"])[0]
                and bounds_tuple(o["bounds"])[2]
                >= bounds_tuple(c["bounds"])[2]
                for o in chips)]
            chips.sort(key=lambda c: c["x"])
            if len(chips) >= 2:
                rows.append({"node": node, "bounds": node["bounds"],
                             "x": bt[0], "y": bt[1], "w": row_w,
                             "h": row_h, "chips": chips})
        rows.sort(key=lambda r: r["y"])
        return rows

    def _chip_row_shape(self, row, context="app"):
        return {
            "y": row["y"], "h": row["h"], "w": row["w"],
            "chip_count": len(row["chips"]),
            "chips": [{
                "x": chip["x"], "w": chip["w"], "h": chip["h"],
                "safe_labels": [v for v in (
                    emit_label(v, context) for v in chip["labels"])
                    if v][:3],
                "label_categories": dict(collections.Counter(
                    label_category(v) for v in chip["labels"])),
                "selected": chip["selected"],
            } for chip in row["chips"][:12]],
        }

    def _health_assessment(self, screen, nodes):
        top = (screen or {}).get("top_activity")
        app_nodes = sum(1 for n in nodes
                        if n["package"] == self.package)
        # Cheap captures infer app-on-top from hierarchy packages
        # and may carry no dumpsys top_activity (fix round 2).
        app_top = bool(top and top.startswith(self.package + "/")) \
            or bool((screen or {}).get("app_top_inferred"))
        labels = {norm_label(v) for n in nodes
                  if n["package"] == self.package
                  for v in (n["text"], n["desc"]) if v}
        tab_labels = sorted(labels & {"live events", "sports",
                                      "categories"})
        home = self.home_visible(nodes) or len(tab_labels) >= 2
        drawer = self._drawer_open(nodes)
        overlay = self._overlay_open(nodes)
        reasons = []
        if not app_top:
            reasons.append("launcher_top" if self._is_launcher_top(top)
                           else "app_not_on_top")
        if app_top and not home:
            reasons.append("home_tabs_not_visible")
        if drawer:
            reasons.append("drawer_open")
        if overlay:
            reasons.append("overlay_open")
        if (screen or {}).get("error"):
            reasons.append("capture_error")
        quality_notes = []
        if app_nodes < HEALTH_MIN_APP_NODES:
            # Quality shape only: a sparse tab shell (empty
            # catalogue / still loading rows) is navigable and
            # must not trigger relaunch/refresh thrash.
            quality_notes.append(
                f"app_nodes_{app_nodes}_below_{HEALTH_MIN_APP_NODES}")
        navigable = app_top and home and not drawer and not overlay \
            and not (screen or {}).get("error")
        return {
            "top_activity": top, "app_top": app_top,
            "top_source": (screen or {}).get("top_source"),
            "launcher_top": self._is_launcher_top(top),
            "node_count": len(nodes), "app_node_count": app_nodes,
            "home_tabs_visible": home, "tab_labels": tab_labels,
            "drawer_open": drawer, "overlay_open": overlay,
            "row_candidates": (screen or {}).get(
                "controls", {}).get("row_candidates"),
            "navigable": navigable,
            "healthy": navigable,
            "degraded": not navigable,
            "reasons": reasons,
            "quality_notes": quality_notes,
        }

    def _tap_refresh(self, nodes, settle_s=4.0):
        """Tap an exact Refresh top action (chip-sized tap bounds in
        the toolbar zone only, never a row). Returns True if tapped."""
        width, height = self._display_size(nodes)
        candidates = []
        for node in nodes:
            if node["package"] != self.package or not node["enabled"]:
                continue
            if not any(norm_label(v) == "refresh"
                       for v in (node["text"], node["desc"]) if v):
                continue
            bt = bounds_tuple(node["tap_bounds"])
            if bt and bt[1] < height * 0.35 \
                    and (bt[2] - bt[0]) <= width * 0.45 \
                    and (bt[3] - bt[1]) <= 240:
                candidates.append((bt[1], bt[0], node))
        if not candidates:
            return False
        candidates.sort(key=lambda item: (item[0], item[1]))
        return self.tap_node(candidates[0][2], settle_s=settle_s)

    def ensure_healthy_home(self, label, allow_recovery=True,
                            initial=None):
        """Cheap, non-blocking pre-navigation health gate (fix
        round 2). ONE raw capture; if navigable (app on top + home
        tabs, no drawer/overlay -- node count is quality shape
        only) return immediately. If degraded, at most ONE recovery
        action (system-dialog Wait tap / BACK / Refresh tap /
        launch / settle wait, chosen by diagnosis), then ONE
        recheck capture; the freshest screen/nodes are returned
        either way and the leg proceeds, recording degraded state
        instead of looping. Launches/refreshes are globally capped
        with a cooldown, cumulative gate time is capped, and no
        recovery starts inside the core-deadline reserve -- a gate
        can never consume the deadline it guards. Never raises."""
        t0 = time.monotonic()
        record = {"label": label, "checks": [], "actions": [],
                  "healthy": False, "navigable": False,
                  "degraded": True, "dumps": 0, "launches": 0,
                  "refreshes": 0, "check_only": False,
                  "recovery_skipped_reason": None}
        if initial is None and \
                self.gate_total_s >= HEALTH_GATE_TOTAL_BUDGET_S:
            # Cumulative gate budget exhausted: do not even capture.
            # The leg proceeds on its own navigation and records
            # this degraded gate; gates cannot eat the deadline.
            record["check_only"] = True
            record["recovery_skipped_reason"] = \
                "gate_total_budget_exhausted_no_capture"
            record["final"] = {
                "navigable": False, "healthy": False,
                "degraded": True, "app_top": False,
                "home_tabs_visible": False, "drawer_open": False,
                "overlay_open": False, "node_count": 0,
                "app_node_count": 0,
                "reasons": ["gate_total_budget_exhausted"],
                "quality_notes": []}
            record["duration_s"] = round(
                time.monotonic() - t0, 2)
            record["gate_total_s"] = round(self.gate_total_s, 1)
            self.report["health_gates"].append(record)
            return {"label": f"pre:health-{label}",
                    "context": "app", "top_activity": None,
                    "controls": {}, "known_labels": []}, [], record
        if initial is not None:
            # Caller just captured this screen; reuse it instead of
            # paying a second dump for the same check.
            screen, nodes = initial
            record["initial_capture_reused"] = True
        else:
            screen, nodes = self._cheap_capture(
                f"pre:health-{label}")
            record["dumps"] += 1
        check = self._health_assessment(screen, nodes)
        record["checks"].append(check)
        if not check["navigable"]:
            action, skip_reason = self._gate_recovery_plan(
                label, screen, nodes, check, allow_recovery, t0)
            if action is None:
                record["check_only"] = True
                record["recovery_skipped_reason"] = skip_reason
            else:
                record["actions"].append(action)
                if action == "launch":
                    record["launches"] += 1
                elif action == "refresh":
                    record["refreshes"] += 1
                screen, nodes = self._cheap_capture(
                    f"pre:health-{label}-recheck")
                record["dumps"] += 1
                check = self._health_assessment(screen, nodes)
                record["checks"].append(check)
        record["healthy"] = check["navigable"]
        record["navigable"] = check["navigable"]
        record["degraded"] = not check["navigable"]
        record["final"] = check
        record["duration_s"] = round(time.monotonic() - t0, 2)
        self.gate_total_s += record["duration_s"]
        record["gate_total_s"] = round(self.gate_total_s, 1)
        if check["navigable"]:
            self.current_screen = "home"
        self.report["health_gates"].append(record)
        return screen, nodes, record

    def _gate_recovery_plan(self, label, screen, nodes, check,
                            allow_recovery, t0):
        """Pick and perform the gate's single recovery action.
        Returns (action_name, None) or (None, skip_reason). BACK and
        settle waits are always allowed (cheap, state-preserving);
        launch/refresh obey global caps + cooldown + budgets."""
        if screen.get("error"):
            return None, "capture_error_proceed_degraded"
        if not allow_recovery:
            return None, "recovery_not_allowed"
        if time.monotonic() - t0 > HEALTH_GATE_BUDGET_S:
            return None, "gate_budget_exceeded"
        if self.gate_total_s >= HEALTH_GATE_TOTAL_BUDGET_S:
            return None, "gate_total_budget_exhausted"
        if self.elapsed() > CORE_DEADLINE_S \
                - HEALTH_GATE_CORE_RESERVE_S:
            return None, "core_deadline_reserve"
        # System ANR/stopped dialog over the app: Wait/Close only,
        # system-owned button only (same hygiene as dump_screen).
        dialog = self._system_dialog({"nodes": nodes})
        if dialog is not None and dialog["buttons"]:
            for wanted in SYSTEM_DIALOG_BUTTONS_FIRST:
                for node in dialog["buttons"]:
                    if norm_label(node["text"] or node["desc"]) \
                            == wanted:
                        center = bounds_center(node["tap_bounds"])
                        self.shell(
                            f"input tap {center[0]} {center[1]}",
                            timeout=15)
                        time.sleep(2)
                        return f"system_dialog_{wanted}", None
        top = check.get("top_activity") or ""
        if check["drawer_open"] or check["overlay_open"]:
            self.back(settle_s=1.2)
            return "back_close_drawer_or_overlay", None
        if not check["app_top"]:
            if top.startswith(tuple(p + "/" for p in AD_PACKAGES)) \
                    or (top and not check["launcher_top"]):
                # Ad/foreign foreground: BACK out, never tap it,
                # never relaunch over it.
                self.back(settle_s=1.2)
                return "back_from_foreign_foreground", None
            return self._gate_launch(label)
        if check["app_node_count"] >= HEALTH_MIN_APP_NODES:
            # Full in-app sub-screen without tab shell: one BACK
            # toward home; deeper stacks are the leg's business.
            self.back(settle_s=1.2)
            return "back_toward_home", None
        # Sparse in-app screen (splash/loading/empty shell): the
        # round-1 lesson was Refresh fixing this shape; tap it if
        # present and budget allows, else just settle once. No
        # relaunch -- the app is already on top.
        if self._gate_refresh_allowed():
            if self._tap_refresh(nodes, settle_s=2.5):
                self.gate_refreshes += 1
                self.last_gate_recovery_at = time.monotonic()
                return "refresh", None
        if self._gate_cooldown_active():
            return None, "sparse_screen_recovery_cooldown"
        self.last_gate_recovery_at = time.monotonic()
        time.sleep(3)
        return "settle_wait", None

    def _gate_cooldown_active(self):
        return self.last_gate_recovery_at is not None and \
            time.monotonic() - self.last_gate_recovery_at \
            < HEALTH_RECOVERY_COOLDOWN_S

    def _gate_refresh_allowed(self):
        return self.gate_refreshes < HEALTH_GATE_MAX_REFRESHES \
            and not self._gate_cooldown_active()

    def _gate_launch(self, label):
        if self.gate_launches >= HEALTH_GATE_MAX_LAUNCHES:
            return None, "gate_launch_cap_exhausted"
        if self._gate_cooldown_active():
            return None, "gate_recovery_cooldown"
        self.gate_launches += 1
        self.last_gate_recovery_at = time.monotonic()
        # start_app only (am start -W + settle): launch()'s
        # wait_for_app_top polling + possible second relaunch was
        # part of the round-1 gate cost.
        self.start_app(f"health-{label}-relaunch")
        time.sleep(2)
        return "launch", None

    def _overlay_open(self, nodes):
        labels = {norm_label(v) for n in nodes
                  for v in (n["text"], n["desc"]) if v}
        overlays = {"favourites", "playlists/iptv", "settings",
                    "notifications"}
        return bool(labels & overlays) and "navigate up" in labels

    def _drawer_evidence(self, nodes):
        labels = {norm_label(v) for n in nodes
                  if n["package"] == self.package
                  for v in (n["text"], n["desc"]) if v}
        strong = {"playlists/iptv", "network stream", "telegram",
                  "exit", "update app", "floating player",
                  "cric score", "foot score", "enable low quality"}
        drawerish = strong | {"playlists", "copyright", "settings",
                              "notifications", "contact", "share",
                              "favourites", "favorites", "about",
                              "privacy policy"}
        return {
            "opened": len(labels & strong) >= 2
            or len(labels & drawerish) >= 4,
            "strong_labels": sorted(labels & strong),
            "drawerish_labels": sorted(labels & drawerish),
            "node_count": len(nodes),
            "app_node_count": sum(
                1 for n in nodes if n["package"] == self.package),
        }

    def _drawer_open(self, nodes):
        return self._drawer_evidence(nodes)["opened"]

    def _toolbar_candidates(self, nodes, side):
        """Small clickable toolbar-zone nodes on one side, excluding
        known top actions (search/refresh/favourites/tabs) so a
        bounds guess can never tap those, a row, or an ad."""
        width, height = self._display_size(nodes)
        excluded = {"search", "search channels", "refresh",
                    "favourite channels", "favorite channels",
                    "favourites", "favorites", "live events",
                    "sports", "categories", "navigate up", "back",
                    "close", "more options"}
        candidates = []
        seen = set()
        for node in nodes:
            if node["package"] != self.package \
                    or not node["clickable"] or not node["enabled"]:
                continue
            bt = bounds_tuple(node["bounds"])
            if not bt or node["bounds"] in seen:
                continue
            node_w, node_h = bt[2] - bt[0], bt[3] - bt[1]
            if not 40 <= node_w <= width * 0.35 \
                    or not 40 <= node_h <= 240 \
                    or bt[1] > height * 0.18:
                continue
            if side == "left" and bt[0] > width * 0.25:
                continue
            if side == "right" and bt[2] < width * 0.75:
                continue
            labels = {norm_label(v) for v in
                      self._descendant_labels(node) if v}
            if labels & excluded:
                continue
            seen.add(node["bounds"])
            candidates.append((bt[0] if side == "left" else -bt[2],
                               bt[1], node_w * node_h, node))
        candidates.sort(key=lambda item: (item[0], item[1], item[2]))
        return [item[3] for item in candidates]

    def _recover_home_if_needed(self, label, nodes):
        """After a failed drawer/overflow strategy: CHEAP recovery
        only (fix round 2 -- this used to run a full health gate
        after every failed strategy). If still on the tab shell,
        reuse the attempt nodes for the next strategy; if a
        strategy landed on a sub-screen/overlay, one BACK + one
        cheap capture; never a launch/refresh between strategies.
        Returns nodes for the next strategy."""
        if self.home_visible(nodes) \
                and not self._drawer_open(nodes) \
                and not self._overlay_open(nodes):
            return nodes
        if not any(n["package"] == self.package for n in nodes):
            return nodes   # degraded/foreign: next strategy records it
        self.back(settle_s=1.2)
        _screen, fresh = self._cheap_capture(f"pre:{label}")
        self.report.setdefault("strategy_recoveries", []).append({
            "label": label, "action": "back_once_cheap_capture",
            "home_visible_after": self.home_visible(fresh)})
        return fresh

    def open_drawer(self, screen_label="drawer",
                    bypass_cooldown=False):
        """Open the navigation drawer, verified by drawer item
        labels appearing. Strategies in order: (1) left-edge swipe
        from x=0, (2) hamburger content-desc / resource-id variants,
        (3) top-left clickable nodes by bounds. Fix round 2: cheap
        captures only, ONE cheap health gate before strategies (not
        per strategy), a per-call wall budget (DRAWER_BUDGET_S)
        checked before every strategy, and a failure cooldown so
        repeated callers (playlist branches, settings) do not
        re-run every strategy on a persistently unopenable drawer.
        The winning strategy is recorded in
        report['drawer_open_attempts'] and returned as method;
        (screen, nodes, None) if every strategy fails."""
        t0 = time.monotonic()
        deadline = t0 + DRAWER_BUDGET_S
        attempts = []

        def finish(screen, fresh, method):
            self.report["drawer_open_attempts"].append({
                "screen_label": screen_label, "method": method,
                "attempts": attempts,
                "duration_s": round(time.monotonic() - t0, 2),
                "budget_s": DRAWER_BUDGET_S,
                "budget_exceeded": time.monotonic() > deadline})
            self.last_drawer_strategy = method
            if method is None:
                # A cooldown skip must not extend its own cooldown,
                # or repeated callers lock the drawer out forever.
                if not any(a.get("strategy")
                           == "drawer_failure_cooldown"
                           for a in attempts):
                    self.drawer_failed_at = time.monotonic()
            else:
                self.drawer_failed_at = None
            if screen is not None:
                self.report["screens"].append(screen)
            self.edge(screen_label,
                      f"open drawer ({method or 'failed'})",
                      method is not None,
                      f"top={(screen or {}).get('top_activity')}")
            return screen, fresh, method

        def already_open(nodes):
            screen, fresh = self._cheap_capture(
                screen_label, context="drawer")
            return finish(screen, fresh, "already_open")

        _pre, nodes = self._cheap_capture("pre:drawer")
        if self._drawer_open(nodes):
            return already_open(nodes)
        if not bypass_cooldown \
                and self.drawer_failed_at is not None and \
                time.monotonic() - self.drawer_failed_at \
                < HEALTH_RECOVERY_COOLDOWN_S:
            attempts.append({
                "strategy": "drawer_failure_cooldown",
                "verified": False,
                "evidence": {"reason": "all strategies failed "
                                       "recently; not re-running "
                                       "them this call"}})
            return finish(_pre, nodes, None)
        check = self._health_assessment(_pre, nodes)
        if not check["navigable"]:
            _screen, nodes, _record = self.ensure_healthy_home(
                "drawer", initial=(_pre, nodes))
            if self._drawer_open(nodes):
                return already_open(nodes)

        def attempt(strategy, act):
            act()
            screen, fresh = self._cheap_capture(
                screen_label, context="drawer")
            evidence = self._drawer_evidence(fresh)
            attempts.append({"strategy": strategy,
                             "verified": evidence["opened"],
                             "evidence": evidence,
                             "elapsed_in_call_s": round(
                                 time.monotonic() - t0, 2)})
            return screen, fresh, evidence["opened"]

        def budget_left(strategy):
            if time.monotonic() <= deadline:
                return True
            attempts.append({"strategy": strategy,
                             "verified": False,
                             "evidence": {"reason":
                                          "drawer_budget_exceeded"}})
            return False

        screen = _pre
        # 1. Left-edge swipe gesture (drawer edge drag; horizontal
        #    only, never a row tap, so no playback risk).
        if not budget_left("edge_swipe"):
            return finish(screen, nodes, None)
        width, height = self._display_size(nodes)
        screen, nodes, opened = attempt(
            "edge_swipe",
            lambda: self._swipe(0, height * 0.45, width * 0.62,
                                height * 0.45, duration_ms=350,
                                settle_s=2.5))
        if opened:
            return finish(screen, nodes, "edge_swipe")
        nodes = self._recover_home_if_needed("drawer-retry", nodes)
        # 2. Hamburger content-desc variants, then resource-id shape.
        width, height = self._display_size(nodes)
        hamburger = None
        hamburger_method = "hamburger_content_desc"
        for pattern in (r"open navigation drawer",
                        r"navigation drawer", r"open drawer",
                        r"main menu", r"open menu", r"^menu$",
                        r"hamburger"):
            node, _matched = self.find_node(nodes, [pattern],
                                            prefer="top")
            if node is None:
                continue
            bt = bounds_tuple(node["tap_bounds"])
            if bt and bt[1] < height * 0.25 \
                    and (bt[2] - bt[0]) <= width * 0.45 \
                    and (bt[3] - bt[1]) <= 280:
                hamburger = node
                break
        if hamburger is None:
            for node in nodes:
                if node["package"] != self.package \
                        or not node["enabled"]:
                    continue
                if not re.search(
                        r"drawer|hamburger|nav[_-]?menu|menu[_-]?icon|"
                        r"navigation", node["rid_tail"],
                        re.IGNORECASE):
                    continue
                bt = bounds_tuple(node["tap_bounds"])
                if bt and bt[0] < width * 0.3 \
                        and bt[1] < height * 0.25 \
                        and (bt[2] - bt[0]) <= width * 0.45:
                    hamburger = node
                    hamburger_method = "hamburger_rid_tail"
                    break
        if hamburger is not None and budget_left(hamburger_method):
            screen, nodes, opened = attempt(
                hamburger_method,
                lambda: self.tap_node(hamburger, settle_s=2.5))
            if opened:
                return finish(screen, nodes, hamburger_method)
            nodes = self._recover_home_if_needed("drawer-retry",
                                                 nodes)
        elif hamburger is None:
            attempts.append({"strategy": "hamburger_content_desc",
                             "verified": False,
                             "evidence": {"reason":
                                          "no desc/rid variant"}})
        # 3. Top-left clickable nodes by bounds (not just icon
        #    shape), each verified, bounded to three candidates.
        for index in range(3):
            if not budget_left(
                    f"top_left_clickable_bounds_{index}"):
                break
            candidates = self._toolbar_candidates(nodes, "left")
            if index >= len(candidates):
                break
            candidate = candidates[index]
            screen, nodes, opened = attempt(
                f"top_left_clickable_bounds_{index}",
                lambda c=candidate: self.tap_node(c, settle_s=2.5))
            if opened:
                return finish(
                    screen, nodes,
                    f"top_left_clickable_bounds_{index}")
            nodes = self._recover_home_if_needed("drawer-retry",
                                                 nodes)
        return finish(screen, nodes, None)

    def _open_overflow_menu(self, screen_label="overflow-menu"):
        """Overflow (three-dot) menu via content-desc variants, then
        top-right clickable bounds candidates, verified by menu
        labels appearing. Cheap captures, per-call wall budget and
        a failure cooldown (fix round 2, same as open_drawer).
        Returns (screen, nodes, method|None)."""
        t0 = time.monotonic()
        deadline = t0 + OVERFLOW_BUDGET_S
        _pre, nodes = self._cheap_capture(f"pre:{screen_label}")
        menuish = {"settings", "playlists", "playlists/iptv",
                   "share", "about", "exit", "update app", "update",
                   "notifications", "telegram", "contact",
                   "copyright", "network stream", "privacy policy"}
        attempts = []

        def verify(fresh):
            labels = {norm_label(v) for n in fresh
                      if n["package"] == self.package
                      for v in (n["text"], n["desc"]) if v}
            return sorted(labels & menuish)

        width, height = self._display_size(nodes)
        targets = []
        for pattern in (r"more options", r"^overflow$",
                        r"overflow menu", r"^options$", r"^more$"):
            node, _matched = self.find_node(nodes, [pattern],
                                            prefer="top")
            if node is None:
                continue
            bt = bounds_tuple(node["tap_bounds"])
            if bt and bt[1] < height * 0.25 \
                    and (bt[2] - bt[0]) <= width * 0.45 \
                    and (bt[3] - bt[1]) <= 280:
                targets.append(("overflow_content_desc", node))
                break
        for index, candidate in enumerate(
                self._toolbar_candidates(nodes, "right")[:2]):
            targets.append(
                (f"top_right_clickable_bounds_{index}", candidate))
        screen = _pre
        if self.overflow_failed_at is not None and \
                time.monotonic() - self.overflow_failed_at \
                < HEALTH_RECOVERY_COOLDOWN_S:
            attempts.append({
                "strategy": "overflow_failure_cooldown",
                "verified": False, "menu_labels": [],
                "reason": "all strategies failed recently"})
            targets = []
        for method, target in targets:
            if time.monotonic() > deadline:
                attempts.append({
                    "strategy": method, "verified": False,
                    "menu_labels": [],
                    "reason": "overflow_budget_exceeded"})
                break
            self.tap_node(target, settle_s=2.5)
            screen, nodes = self._cheap_capture(
                screen_label, context="menu")
            found = verify(nodes)
            attempts.append({"strategy": method,
                             "verified": bool(found),
                             "menu_labels": found})
            if found:
                self.overflow_failed_at = None
                self.report.setdefault(
                    "overflow_open_attempts", []).append({
                        "screen_label": screen_label,
                        "method": method, "attempts": attempts,
                        "duration_s": round(
                            time.monotonic() - t0, 2),
                        "budget_s": OVERFLOW_BUDGET_S})
                self.report["screens"].append(screen)
                self.edge(screen_label,
                          f"open overflow ({method})", True)
                return screen, nodes, method
            nodes = self._recover_home_if_needed(
                "overflow-retry", nodes)
        if not any(a.get("strategy")
                   == "overflow_failure_cooldown" for a in attempts):
            self.overflow_failed_at = time.monotonic()
        self.report.setdefault("overflow_open_attempts", []).append({
            "screen_label": screen_label, "method": None,
            "attempts": attempts,
            "duration_s": round(time.monotonic() - t0, 2),
            "budget_s": OVERFLOW_BUDGET_S,
            "budget_exceeded": time.monotonic() > deadline})
        self.edge(screen_label, "open overflow", False,
                  "no verified overflow menu")
        return screen, nodes, None

    def labelled_clickables(self, nodes, context):
        """Enumerate distinct labelled clickable rows (drawer/settings
        items): emitted label + switch/checked shape. Unknown labels
        are returned as shape placeholders, never verbatim, except in
        label-safe contexts."""
        items = []
        seen = set()
        for node in nodes:
            if node["package"] != self.package or not node["clickable"]:
                continue
            bt = bounds_tuple(node["bounds"])
            if not bt or (bt[2] - bt[0]) < 160 or (bt[3] - bt[1]) < 40:
                continue
            labels = [v for v in self._descendant_labels(node) if v]
            if not labels:
                continue
            primary = labels[0]
            shown = emit_label(primary, context)
            key = norm_label(primary)
            if key in seen:
                continue
            seen.add(key)
            has_switch = any(
                child["class_tail"] in ("Switch", "ToggleButton",
                                        "CheckBox")
                or child["checkable"]
                for child in self._walk(node))
            items.append({
                "label": shown,
                "label_known": shown is not None,
                "match_text": primary,   # internal only, stripped later
                "has_switch": has_switch,
                "checked": node["checked"],
                "bounds": node["bounds"],
                "y": bt[1],
            })
        items.sort(key=lambda item: item["y"])
        return items

    def _walk(self, node):
        stack = [node]
        while stack:
            cur = stack.pop()
            yield cur
            stack.extend(cur["children"])


    # -- exploration: home / filters / search / tabs ----------------------

    def cold_launch_home(self):
        record = self.launch("cold-launch")
        screen, nodes, _c = self.dump_screen("home", context="app")
        # CI 50059339312: this first home was the 34-node launcher
        # until a later Refresh. Gate it now so no leg inherits a
        # degraded screen.
        check = self._health_assessment(screen, nodes)
        record["home_health_initial"] = check
        if not check["navigable"]:
            # Cheap gate reusing this capture; its post-recovery
            # recheck screen is the freshest home census, so no
            # extra dump_screen here (fix round 2).
            gate_screen, nodes, gate = self.ensure_healthy_home(
                "cold-launch", initial=(screen, nodes))
            record["home_health_gate"] = {
                "healthy": gate["healthy"],
                "degraded": gate["degraded"],
                "actions": gate["actions"],
                "final": gate["final"]}
            if gate["actions"]:
                screen = dict(gate_screen)
                screen["label"] = "home-after-health-gate"
                self.report["screens"].append(screen)
                if screen.get("top_activity"):
                    record["top_activity"] = \
                        screen["top_activity"]
        record["home_node_count"] = screen.get("node_count")
        record["home_app_node_count"] = screen.get("app_node_count")
        record["home_row_candidates"] = \
            screen.get("controls", {}).get("row_candidates")
        record["home_known_labels"] = screen.get("known_labels", [])
        record["ad_gate_present"] = \
            screen.get("ad_gate", {}).get("present")
        record["update_prompt_present"] = \
            screen.get("update_prompt", {}).get("present")
        self.report["launch"] = record
        self.current_screen = "home"
        self.verdict("cold_launch",
                     "proved" if record.get("top_activity", "")
                     .startswith(self.package + "/") else "partial",
                     {"top_activity": record.get("top_activity"),
                      "total_time_ms": record.get("total_time_ms")})
        self.verdict("update_prompt_on_launch",
                     "present" if record["update_prompt_present"]
                     else "absent")
        self.verdict("ad_gate_on_launch",
                     "present" if record["ad_gate_present"] else "absent")
        return {"ok": bool(screen.get("known_labels")),
                "top_activity": record.get("top_activity"),
                "rows": record["home_row_candidates"]}

    _FILTER_VARIANTS = {
        "All": {"all", "all events", "everything"},
        "Live": {"live", "live now", "on air", "playing now"},
        "Today": {"today", "today's", "todays"},
        "Finished": {"finished", "completed", "ended", "results",
                     "past"},
        "Tomorrow": {"tomorrow", "tomorrow's", "tomorrows"},
        "Upcoming": {"upcoming", "scheduled", "fixtures",
                     "coming up"},
        "Recent": {"recent", "recently", "latest"},
    }
    _FILTER_CANONICAL_ORDER = ("All", "Live", "Today", "Finished",
                               "Tomorrow")

    @staticmethod
    def _norm_chip_label(value):
        text = norm_label(value)
        text = re.sub(r"[\s•·|/-]*\(?\d+\)?$", "", text).strip()
        return text.strip(" •·|/-")

    def _find_filter_chip(self, nodes, name):
        """Filter chip by text/content-desc variants (case-insensitive,
        count suffixes stripped, 'Filter: Live'-style descs allowed).
        HARD GUARD: tap bounds must be chip-sized in the upper screen
        -- a 'Live' badge inside an event card resolves to the card
        row as tap ancestor and must never be tapped (playback)."""
        variants = self._FILTER_VARIANTS[name]
        width, height = self._display_size(nodes)
        row_bounds = [bounds_tuple(row["bounds"])
                      for row in self._chip_row_candidates(nodes)]
        candidates = []
        for node in nodes:
            if node["package"] != self.package or not node["enabled"]:
                continue
            bt = bounds_tuple(node["tap_bounds"])
            if not bt or (bt[2] - bt[0]) > width * 0.45 \
                    or not 32 <= (bt[3] - bt[1]) <= 220 \
                    or bt[1] > height * 0.5 or bt[3] > height * 0.85:
                continue
            for field in ("text", "desc"):
                value = node[field]
                if not value:
                    continue
                norm = self._norm_chip_label(value)
                if norm in ("live events", "sports", "categories"):
                    continue
                if norm in variants:
                    score, via = 0, f"{field}_exact"
                elif any(re.search(rf"\b{re.escape(variant)}\b", norm)
                         for variant in variants) \
                        and len(norm) <= 32:
                    score, via = 1, f"{field}_variant"
                else:
                    continue
                in_row = any(rb and rb[0] <= bt[0] and rb[1] <= bt[1]
                             and rb[2] >= bt[2] and rb[3] >= bt[3]
                             for rb in row_bounds)
                area = (bt[2] - bt[0]) * (bt[3] - bt[1])
                candidates.append(
                    ((score, 0 if in_row else 1, bt[1], area),
                     node, value, via))
                break
        if not candidates:
            return None, None, None
        candidates.sort(key=lambda item: item[0])
        _key, node, value, via = candidates[0]
        return node, value, via

    def _positional_filter_chip(self, nodes, name):
        """Last resort: canonical-order position inside a horizontal
        chip row (>=4 chips, not a sport-category row, no chip
        already label-matched to a different filter). A chip tap is
        a filter change only; the assumption is recorded, and such a
        find does not count toward a 'proved' verdict."""
        if name not in self._FILTER_CANONICAL_ORDER:
            return None, None
        index = self._FILTER_CANONICAL_ORDER.index(name)
        all_variants = set().union(*self._FILTER_VARIANTS.values())
        for row in self._chip_row_candidates(nodes):
            chips = row["chips"]
            if len(chips) < 4 or index >= len(chips):
                continue
            chip_norms = [self._norm_chip_label(v)
                          for chip in chips for v in chip["labels"]]
            if sum(1 for v in chip_norms
                   if v in CATEGORY_LABELS) >= 2:
                continue
            if any(v in all_variants for v in chip_norms):
                continue
            return chips[index]["node"], {
                "chip_index": index, "chip_count": len(chips),
                "row_y": row["y"], "row_h": row["h"]}
        return None, None

    def explore_filters_refresh(self):
        _s, _n, gate = self.ensure_healthy_home("filters")
        counts = {}
        census_shape = None
        for name in ("All", "Live", "Today", "Finished", "Tomorrow",
                     "Upcoming", "Recent"):
            if self.past_core_deadline():
                counts[name] = {"found": False,
                                "skipped": "core deadline"}
                continue
            _pre, nodes, _c = self.dump_screen(
                f"pre:filter-{name.lower()}", context="app",
                record_screen=False)
            node, matched, via = self._find_filter_chip(nodes, name)
            scroll_attempts = 0
            positional = None
            # Chip may be off-screen right in a scrollable chip row:
            # swipe the row itself (never a card row) and retry.
            while node is None and scroll_attempts < 2:
                rows = self._chip_row_candidates(nodes)
                if not rows:
                    break
                width, _height = self._display_size(nodes)
                row = rows[0]
                y = row["y"] + row["h"] // 2
                self._swipe(width * 0.82, y, width * 0.25, y,
                            duration_ms=300, settle_s=1.8)
                scroll_attempts += 1
                _pre, nodes, _c = self.dump_screen(
                    f"pre:filter-{name.lower()}-scroll",
                    context="app", record_screen=False)
                node, matched, via = self._find_filter_chip(nodes,
                                                            name)
            if node is None and scroll_attempts == 0:
                node, positional = self._positional_filter_chip(
                    nodes, name)
                if node is not None:
                    via = "positional_chip_row"
                    matched = None
            if node is None:
                counts[name] = {"found": False,
                                "chip_row_scroll_attempts":
                                    scroll_attempts}
                if census_shape is None:
                    census_shape = self._labels_census_shape(nodes)
                continue
            self.tap_node(node, settle_s=3.0)
            screen, after, _c = self.dump_screen(
                f"home-filter-{name.lower()}", context="app")
            selected = [emit_label(v, "app")
                        for n in after
                        if n["selected"] or n["checked"]
                        for v in (n["text"], n["desc"]) if v]
            counts[name] = {
                "found": True,
                "found_via": via,
                "matched_safe_label": emit_label(matched, "app")
                if matched else None,
                "chip_row_scroll_attempts": scroll_attempts,
                "positional_shape": positional,
                "row_candidates":
                    screen.get("controls", {}).get("row_candidates"),
                "empty_state": screen.get("empty_state", {}),
                "label_categories": screen.get("label_categories", {}),
                "selected_safe_labels":
                    [v for v in dict.fromkeys(selected) if v][:6],
            }
            self.edge(f"home-filter-{name.lower()}",
                      f"tap filter chip {name} ({via})", True)
        self.report["event_filters"] = counts
        if census_shape is not None:
            self.report["event_filter_census_shape"] = census_shape
        found = [k for k, v in counts.items() if v.get("found")]
        label_matched = [k for k, v in counts.items()
                         if v.get("found")
                         and v.get("found_via")
                         != "positional_chip_row"]
        self.verdict("event_filters",
                     "proved" if len(label_matched) >= 4
                     else "partial",
                     {"found": found,
                      "label_matched": label_matched,
                      "health_gate_healthy": gate["healthy"],
                      "census_shape_recorded":
                          census_shape is not None})
        # Back to All (scroll the chip row back if needed), then the
        # Refresh top action through the guarded tap.
        _s, nodes, _r = self.back_to_home()
        node, _m, _via = self._find_filter_chip(nodes, "All")
        if node is None:
            rows = self._chip_row_candidates(nodes)
            if rows:
                width, _height = self._display_size(nodes)
                row = rows[0]
                y = row["y"] + row["h"] // 2
                self._swipe(width * 0.25, y, width * 0.82, y,
                            duration_ms=300, settle_s=1.8)
                _pre, nodes, _c = self.dump_screen(
                    "pre:filter-all-scrollback", context="app",
                    record_screen=False)
                node, _m, _via = self._find_filter_chip(nodes, "All")
        if node is not None:
            self.tap_node(node, settle_s=2.0)
        _pre, nodes, _c = self.dump_screen(
            "pre:refresh", context="app", record_screen=False)
        refreshed = self._tap_refresh(nodes)
        screen = None
        if refreshed:
            screen, nodes, _c = self.dump_screen(
                "home-after-refresh", context="app")
            self.edge("home-after-refresh",
                      "tap Refresh top action", True,
                      f"top={screen.get('top_activity')}")
        else:
            self.edge("home-after-refresh",
                      "tap Refresh top action", False,
                      "no guarded Refresh affordance")
        self.verdict("refresh_action",
                     "proved" if refreshed else "not_found",
                     {"rows_after": (screen or {}).get(
                         "controls", {}).get("row_candidates"),
                      "node_count_after": (screen or {}).get(
                          "node_count")})
        return {"filters_found": found,
                "filters_label_matched": label_matched,
                "refresh": refreshed}

    def event_card_boundary(self):
        """Probe event-card shape WITHOUT tapping a card (a card tap
        may start catalogue playback / an ad gate). Only an explicit
        detail/info affordance inside a card is tapped."""
        self.ensure_healthy_home("event-card")
        _pre, nodes, _c = self.dump_screen(
            "pre:event-card-probe", context="app", record_screen=False)
        rows = self._row_candidates(nodes)
        shape = {
            "row_candidates": len(rows),
            "rows_clickable": sum(1 for r in rows if r["clickable"]),
            "rows_long_clickable": sum(1 for r in rows
                                       if r["long_clickable"]),
            "row_label_categories": dict(collections.Counter(
                label_category(v) for r in rows[:12]
                for v in self._descendant_labels(r))),
            "row_child_class_tails": dict(collections.Counter(
                child["class_tail"] for r in rows[:12]
                for child in self._walk(r)
                if child["class_tail"]).most_common(12)),
        }
        detail_node = None
        for row in rows[:12]:
            for child in self._walk(row):
                for value in (child["text"], child["desc"]):
                    if value and re.search(
                            r"^(details?|info|event details?|"
                            r"match details?)$", value.strip(),
                            re.IGNORECASE) \
                            and bounds_center(child["tap_bounds"]) \
                            and child["tap_bounds"] != row["bounds"]:
                        detail_node = child
                        break
                if detail_node is not None:
                    break
            if detail_node is not None:
                break
        if detail_node is None:
            shape["verdict"] = "boundary_not_tapped_playback_risk"
            shape["reason"] = ("no detail affordance distinct from "
                               "the card; card tap may start catalogue "
                               "playback or an ad gate, so it was not "
                               "tapped")
            self.report["event_card_probe"] = shape
            self.edge("event-detail", "event card probe", False,
                      "boundary: no distinct detail affordance")
            self.verdict("event_detail", "boundary_not_tapped", shape)
            return shape
        self.tap_node(detail_node)
        screen, _n, _c = self.dump_screen("event-detail",
                                          context="app")
        top = screen.get("top_activity") or ""
        shape["verdict"] = "detail_affordance_tapped"
        shape["resulting_top_activity"] = top
        shape["playback_started"] = "player" in top.lower()
        shape["ad_gate_present"] = screen.get("ad_gate", {}).get(
            "present")
        self.report["event_card_probe"] = shape
        self.edge("event-detail", "tap explicit detail affordance",
                  True, f"top={top}")
        self.verdict("event_detail",
                     "proved" if not shape["playback_started"]
                     else "playback_boundary_crossed_by_detail",
                     shape)
        self.back_to_home()
        return shape

    def _find_search_field(self, nodes):
        """Real text-entry field only: EditText / SearchView /
        AutoCompleteTextView, or a focused node whose rid/hint says
        search. Returns (node, kind) or (None, None). A merely
        search-labelled bar is NOT a field -- typing is gated on
        this, so keystrokes can never land on a catalogue screen."""
        tiers = []
        for node in nodes:
            if node["package"] != self.package or not node["enabled"]:
                continue
            if not bounds_center(node["bounds"]):
                continue
            cls = node["class_tail"]
            rid = node["rid_tail"].lower()
            hint = norm_label(node["text"] or node["desc"])
            if cls in ("EditText", "TextInputEditText",
                       "AutoCompleteTextView"):
                tiers.append((0, node, "edit_text"))
            elif "SearchView" in cls:
                tiers.append((1, node, "search_view"))
            elif node["focused"] and (
                    "search" in rid or "query" in rid
                    or "search" in hint):
                tiers.append((2, node, "focused_search_node"))
            elif node["focusable"] and ("search" in rid
                                        or "query" in rid) \
                    and cls not in ("Button", "ImageButton",
                                    "ImageView", "TextView"):
                tiers.append((3, node, "focusable_search_rid"))
        if not tiers:
            return None, None
        tiers.sort(key=lambda item: item[0])
        return tiers[0][1], tiers[0][2]

    def explore_search(self):
        _s, _n, gate = self.ensure_healthy_home("search")
        screen, nodes, matched = self.goto(
            [r"search channels", r"^search$", r"search"],
            "search-open", context="app", prefer="top",
            action="tap Search Channels top action")
        if matched is None:
            self.report["search"] = {
                "found": False,
                "health_gate_healthy": gate["healthy"]}
            self.verdict("search", "not_found")
            return {"ok": False, "found": False}
        record = {"found": True,
                  "health_gate_healthy": gate["healthy"],
                  "query_shape": "harmless sport word",
                  "field_wait_attempts": 0}
        # CI 50059339312: search tap found, no EditText on the first
        # census. Wait longer (bounded re-dumps); if only a
        # search-labelled bar appeared, tap it once to focus, then
        # re-check. Type ONLY into a real field.
        field, field_kind = self._find_search_field(nodes)
        bar_tapped = False
        for attempt in range(5):
            if field is not None:
                break
            record["field_wait_attempts"] = attempt + 1
            time.sleep(2.5)
            _s, nodes, _c = self.dump_screen(
                "search-field-wait", context="app",
                record_screen=False)
            field, field_kind = self._find_search_field(nodes)
            if field is None and not bar_tapped:
                bar, _m = self.find_node(
                    nodes, [r"search channels", r"^search$",
                            r"search"], prefer="top")
                width, height = self._display_size(nodes)
                bt = bounds_tuple(bar["tap_bounds"]) if bar else None
                if bt and bt[1] < height * 0.3 \
                        and (bt[3] - bt[1]) <= 280:
                    bar_tapped = True
                    record["search_bar_tapped_to_focus"] = True
                    self.tap_node(bar, settle_s=2.0)
                    _s, nodes, _c = self.dump_screen(
                        "search-field-after-bar-tap", context="app",
                        record_screen=False)
                    field, field_kind = self._find_search_field(nodes)
        record["edit_fields_on_open"] = sum(
            1 for n in nodes if n["class_tail"] == "EditText"
            and n["package"] == self.package)
        if field is not None:
            record["field_kind"] = field_kind
            record["field_shape"] = {
                "class_tail": field["class_tail"],
                "rid_tail": field["rid_tail"]
                if SAFE_NAME_RE.match(field["rid_tail"] or "")
                else None,
                "focused": field["focused"],
                "hint_safe_label": emit_label(
                    field["text"] or field["desc"], "form"),
            }
            self.tap_node(field, settle_s=1.5)
            record["typed"] = self.type_text(SEARCH_QUERY)
            time.sleep(3)
            screen, nodes, _c = self.dump_screen(
                "search-results", context="app")
            record["result_row_candidates"] = \
                screen.get("controls", {}).get("row_candidates")
            record["result_label_categories"] = \
                screen.get("label_categories", {})
            record["empty_state"] = screen.get("empty_state", {})
            record["category_examples"] = \
                screen.get("category_examples", [])
            self.edge("search-results", "type harmless query", True,
                      "result count shape only")
        else:
            record["typed"] = False
            record["note"] = ("no EditText/SearchView/focused search "
                              "field after bounded wait; nothing "
                              "typed")
            record["census_shape"] = self._labels_census_shape(nodes)
        self.report["search"] = record
        self.verdict("search",
                     "proved" if record.get("typed") else "partial",
                     record)
        self.back_to_home()
        return record

    def open_favourites(self, label):
        self.ensure_healthy_home("favourites")
        screen, nodes, matched = self.goto(
            [r"favourite channels", r"^favourites?$", r"^favorites?$"],
            label, context="app", prefer="top",
            action="tap Favourite Channels")
        if matched is None:
            # Drawer route.
            _ds, dnodes, method = self.open_drawer()
            if method:
                screen, nodes, matched = self.goto(
                    [r"^favourites?$", r"^favorites?$"], label,
                    context="app", from_nodes=dnodes,
                    action="drawer Favourites")
        return screen, nodes, matched

    def explore_favourites_empty(self):
        screen, _nodes, matched = self.open_favourites(
            "favourites-initial")
        if matched is None:
            self.verdict("favourites", "not_found")
            return {"ok": False, "found": False}
        record = {
            "found": True,
            "row_candidates":
                screen.get("controls", {}).get("row_candidates"),
            "empty_state": screen.get("empty_state", {}),
            "known_labels": screen.get("known_labels", []),
        }
        self.report["favourites_initial"] = record
        self.back_to_home()
        return record

    def explore_sports_categories(self):
        """Sports + Categories tabs; open one known category channel
        list; long-press a channel row for the favourite menu (row
        itself never tapped)."""
        result = {}
        self.ensure_healthy_home("sports-categories")
        screen, nodes, matched = self.goto(
            [r"^sports$"], "sports-tab", context="app",
            prefer="bottom", action="tap Sports bottom tab")
        result["sports"] = {
            "found": matched is not None,
            "category_examples": (screen or {}).get(
                "category_examples", []),
            "row_candidates": (screen or {}).get(
                "controls", {}).get("row_candidates"),
        }
        if matched is not None:
            # One known sport card -> list shape (never a channel tap
            # beyond the category card itself).
            sport_node, sport_label = self.find_node(
                nodes, [r"^cricket$", r"^football$"], prefer="small")
            if sport_node is not None \
                    and sport_node["tap_bounds"] != sport_node["bounds"] \
                    or (sport_node is not None
                        and sport_node["clickable"]):
                self.tap_node(sport_node, settle_s=3.0)
                s2, _n2, _c = self.dump_screen(
                    "sports-category-list", context="app")
                result["sports"]["category_opened"] = \
                    emit_label(sport_label, "app")
                result["sports"]["category_list_rows"] = \
                    s2.get("controls", {}).get("row_candidates")
                self.edge("sports-category-list",
                          "tap known sport category", True)
                self.back()
        self.back_to_home()
        screen, nodes, matched = self.goto(
            [r"^categories$"], "categories-tab", context="app",
            prefer="bottom", action="tap Categories bottom tab")
        result["categories"] = {
            "found": matched is not None,
            "category_examples": (screen or {}).get(
                "category_examples", []),
            "row_candidates": (screen or {}).get(
                "controls", {}).get("row_candidates"),
        }
        fav = {"attempted": False}
        if matched is not None:
            cat_node, cat_label = self.find_node(
                nodes, [r"^cricket$", r"^football$", r"^live tv$"],
                prefer="small")
            if cat_node is None:
                rows = self._row_candidates(nodes)
                cat_node = rows[0] if rows else None
                cat_label = None
            if cat_node is not None:
                self.tap_node(cat_node, settle_s=3.5)
                s2, n2, _c = self.dump_screen(
                    "category-channel-list", context="app")
                result["categories"]["category_opened"] = \
                    emit_label(cat_label, "app") if cat_label \
                    else "first_category_card_shape"
                result["categories"]["channel_list_rows"] = \
                    s2.get("controls", {}).get("row_candidates")
                self.edge("category-channel-list",
                          "tap category card", True)
                fav = self._favourite_add_via_long_press(n2)
                self.back_to_home()
        result["favourite_add"] = fav
        self.report["sports_categories"] = result
        self.verdict("sports_tab",
                     "proved" if result["sports"]["found"]
                     else "not_found", result["sports"])
        self.verdict("categories_tab",
                     "proved" if result["categories"]["found"]
                     else "not_found", result["categories"])
        self.verdict("favourite_add_long_press",
                     "proved" if fav.get("added") else
                     "infeasible_or_not_found", fav)
        return result

    def _favourite_add_via_long_press(self, channel_nodes):
        record = {"attempted": True, "added": False}
        rows = self._row_candidates(channel_nodes)
        record["channel_rows"] = len(rows)
        if not rows:
            record["reason"] = "no channel row candidates to long-press"
            return record
        # Explicit favourite star affordance is also menu-equivalent
        # (never the row): only if its label says add-to-favourite.
        star, _m = self.find_node(
            channel_nodes,
            [r"add to favourites?", r"add to favorites?"],
            prefer="small")
        if star is not None and star["tap_bounds"] != rows[0]["bounds"]:
            self.tap_node(star)
            record["method"] = "explicit_add_to_favourite_affordance"
            record["added"] = True
            return record
        self.long_press_node(rows[0])
        screen, nodes, _c = self.dump_screen(
            "channel-long-press-menu", context="menu")
        record["method"] = "long_press_channel_row"
        record["menu_known_labels"] = screen.get("known_labels", [])
        record["menu_top_activity"] = screen.get("top_activity")
        add_node, _m = self.find_node(
            nodes, [r"add to favourites?", r"add to favorites?",
                    r"^favourite$", r"^favorite$"], prefer="small")
        if add_node is None:
            record["reason"] = ("long-press produced no add-to-"
                                "favourite menu item")
            self.back()
            return record
        self.tap_node(add_node)
        record["added"] = True
        self.edge("channel-long-press-menu",
                  "long-press channel, tap add-to-favourite", True)
        return record

    def explore_favourites_add_remove(self):
        add = (self.report.get("sports_categories", {})
               .get("favourite_add", {}))
        screen, nodes, matched = self.open_favourites(
            "favourites-after-add")
        record = {"found": matched is not None,
                  "add_attempt": add,
                  "row_candidates": (screen or {}).get(
                      "controls", {}).get("row_candidates"),
                  "empty_state": (screen or {}).get("empty_state", {}),
                  "removed": False}
        if matched is not None and add.get("added"):
            rows = self._row_candidates(nodes)
            if rows:
                self.long_press_node(rows[0])
                s2, n2, _c = self.dump_screen(
                    "favourite-long-press-menu", context="menu")
                record["remove_menu_labels"] = \
                    s2.get("known_labels", [])
                rm_node, _m = self.find_node(
                    n2, [r"remove from favourites?",
                         r"remove from favorites?", r"^remove$",
                         r"^delete$", r"^unfavourite$"],
                    prefer="small")
                if rm_node is not None:
                    self.tap_node(rm_node)
                    # Possible confirm dialog: only confirm a removal
                    # of our own just-added favourite.
                    s3, n3, _c = self.dump_screen(
                        "favourites-after-remove", context="app")
                    confirm, _m2 = self.find_node(
                        n3, [r"^remove$", r"^delete$", r"^yes$",
                             r"^ok$"], prefer="small")
                    if confirm is not None and s3.get(
                            "controls", {}).get("edit_text", 0) == 0 \
                            and record["row_candidates"] == \
                            s3.get("controls", {}).get(
                                "row_candidates"):
                        self.tap_node(confirm)
                        s3, n3, _c = self.dump_screen(
                            "favourites-after-remove-confirm",
                            context="app")
                    record["removed"] = True
                    record["rows_after_remove"] = \
                        s3.get("controls", {}).get("row_candidates")
                    record["empty_after_remove"] = \
                        s3.get("empty_state", {})
                else:
                    record["remove_reason"] = \
                        "no remove item in long-press menu"
                    self.back()
            else:
                record["remove_reason"] = \
                    "added favourite not visible as a row"
        self.report["favourites_add_remove"] = record
        self.verdict("favourites",
                     "proved" if record["found"] else "not_found",
                     {"rows_after_add": record["row_candidates"],
                      "empty_state": record["empty_state"]})
        self.verdict("favourite_remove_long_press",
                     "proved" if record["removed"] else
                     "infeasible_or_not_found",
                     {"removed": record["removed"]})
        self.back_to_home()
        return record


    # -- exploration: playlists / forms -----------------------------------
    # Only the legal test HLS is entered, under our own names. Xtream
    # fields are censused and abandoned -- no credentials, no submit.
    # File-picker option is censused; no file is picked.

    def _field_kind(self, node, nearby_labels):
        hay = " ".join([node["rid_tail"], node["text"], node["desc"]]
                       + nearby_labels).lower()
        if node["password"] or "password" in hay:
            return "password"
        if "username" in hay or "user_name" in hay:
            return "username"
        if "licence" in hay or "license" in hay or "drm" in hay:
            return "licence"
        if "referer" in hay:
            return "referer"
        if "origin" in hay:
            return "origin"
        if "ua_" in hay or "user-agent" in hay or "user agent" in hay:
            return "user_agent"
        if "url" in hay or "path" in hay or "server" in hay \
                or "host" in hay or "link" in hay:
            return "url"
        if "name" in hay or "title" in hay:
            return "name"
        return "other"

    def _form_fields(self, nodes):
        fields = []
        edits = [n for n in nodes if n["class_tail"] == "EditText"
                 and n["package"] == self.package]
        # Nearby label = closest known/safe label above the field.
        labels = [(bounds_tuple(n["bounds"]), v)
                  for n in nodes for v in (n["text"], n["desc"])
                  if v and n["class_tail"] != "EditText"]
        for node in edits:
            bt = bounds_tuple(node["bounds"]) or (0, 0, 0, 0)
            nearby = []
            for lbt, value in labels:
                if lbt and lbt[3] <= bt[1] + 8 \
                        and bt[1] - lbt[3] < 220:
                    nearby.append(value)
            kind = self._field_kind(node, nearby)
            shown = emit_label(node["text"], "form") \
                or emit_label(node["desc"], "form")
            fields.append({
                "node": node, "kind": kind,
                "rid_tail": node["rid_tail"]
                if SAFE_NAME_RE.match(node["rid_tail"] or "") else None,
                "label_or_hint": shown,
                "masked_input": node["password"],
            })
        return fields

    @staticmethod
    def _public_fields(fields):
        return [{k: v for k, v in f.items() if k != "node"}
                for f in fields]

    def _fill_field(self, field, value):
        node = field["node"]
        if not self.tap_node(node, settle_s=1.2):
            return False
        # Clear any prefilled content (bounded deletes).
        self.shell("input keyevent 123", timeout=10)   # MOVE_END
        for _ in range(3):
            self.shell("input keyevent --longpress 67", timeout=10)
        return self.type_text(value)

    def _submit_form(self, nodes, screen_label):
        node, matched = self.find_node(
            nodes, [r"^add$", r"^save$", r"^submit$", r"^create$",
                    r"^import$", r"^ok$", r"^add playlist$",
                    r"^connect$"], prefer="bottom")
        if node is None:
            return None, nodes, None
        self.tap_node(node, settle_s=4.0)
        screen, nodes2, _c = self.dump_screen(screen_label,
                                              context="playlists")
        return screen, nodes2, matched

    def _dismiss_form(self):
        for _ in range(3):
            _s, nodes, _c = self.dump_screen(
                "form-dismiss-check", context="form",
                record_screen=False)
            node, _m = self.find_node(
                nodes, [r"^cancel$", r"^close$"], prefer="small")
            if node is not None:
                self.tap_node(node)
                return "cancel"
            edits = [n for n in nodes
                     if n["class_tail"] == "EditText"]
            if not edits:
                return "already_closed"
            self.back()   # keyboard first, then dialog
        return "back_bounded"

    def _goto_via_drawer(self, patterns, label, context, action):
        """Drawer route with bounded drawer scrolls (item may sit
        below the fold). Returns (screen, nodes, matched, detail)."""
        detail = {"drawer_method": None, "drawer_scrolls": 0}
        _ds, dnodes, method = self.open_drawer()
        detail["drawer_method"] = method
        if not method:
            return None, dnodes, None, detail
        node, _m = self.find_node(dnodes, patterns, prefer="small")
        while node is None and detail["drawer_scrolls"] < 2:
            width, height = self._display_size(dnodes)
            self._swipe(width * 0.39, height * 0.62,
                        width * 0.39, height * 0.29,
                        duration_ms=350, settle_s=1.5)
            detail["drawer_scrolls"] += 1
            _s, dnodes, _c = self.dump_screen(
                "drawer-scroll-search", context="drawer",
                record_screen=False)
            node, _m = self.find_node(dnodes, patterns,
                                      prefer="small")
        if node is None:
            return None, dnodes, None, detail
        screen, nodes, matched = self.goto(
            patterns, label, context=context, from_nodes=dnodes,
            action=action)
        return screen, nodes, matched, detail

    def open_playlists(self, label="playlists-home"):
        """Playlists via drawer items once the drawer opens (ONE
        cheap health gate at entry + multi-strategy drawer + drawer
        scroll), then via the overflow menu, then a direct home
        affordance. Fix round 2: no re-gating between routes (that
        tripled gate cost per branch); cheap back_to_home between
        routes, degraded state recorded, routes proceed anyway.
        Route tried/taken is recorded; branch submissions stay
        legal-test-only and Xtream stays credential-free."""
        patterns = [r"^playlists(/iptv)?$", r"^my playlists$",
                    r"^playlist$", r"^iptv$", r"playlists"]
        route = {"label": label, "routes_tried": []}
        _s, _n, gate = self.ensure_healthy_home("playlists")
        route["health_gate_healthy"] = gate["healthy"]
        route["health_gate_degraded"] = gate["degraded"]
        screen, nodes, matched, detail = self._goto_via_drawer(
            patterns, label, "playlists", "drawer Playlists/IPTV")
        route["routes_tried"].append(
            {"route": "drawer", "found": matched is not None,
             **detail})
        if matched is not None:
            route["route_taken"] = "drawer"
            self.playlists_route = route
            self.report.setdefault(
                "playlists_route_attempts", []).append(route)
            return screen, nodes, matched
        # Overflow / menu route (cheap return home first; the
        # drawer route may have left a sub-screen behind).
        self.back_to_home()
        _os, onodes, omethod = self._open_overflow_menu(
            "playlists-overflow-menu")
        route["routes_tried"].append(
            {"route": "overflow", "overflow_method": omethod,
             "found": False})
        if omethod:
            node, _m = self.find_node(onodes, patterns,
                                      prefer="small")
            if node is not None:
                screen, nodes, matched = self.goto(
                    patterns, label, context="playlists",
                    from_nodes=onodes,
                    action="overflow Playlists/IPTV")
                route["routes_tried"][-1]["found"] = \
                    matched is not None
                if matched is not None:
                    route["route_taken"] = "overflow"
                    self.playlists_route = route
                    self.report.setdefault(
                        "playlists_route_attempts", []).append(route)
                    return screen, nodes, matched
            self.back()
        # Direct home affordance (guarded: never a catalogue row),
        # searched on the freshest cheap home capture.
        _s, nodes, _home = self.back_to_home()
        route["direct_home_degraded"] = _home.get("degraded")
        width, height = self._display_size(nodes)
        node, matched_label = self.find_node(nodes, patterns,
                                             prefer="top")
        bt = bounds_tuple(node["tap_bounds"]) if node else None
        direct_ok = bool(bt and (bt[2] - bt[0]) <= width * 0.6
                         and (bt[3] - bt[1]) <= 240
                         and bt[3] < height * 0.85)
        route["routes_tried"].append(
            {"route": "direct_home", "found": direct_ok})
        if direct_ok:
            self.tap_node(node, settle_s=3.0)
            screen, nodes, _c = self.dump_screen(
                label, context="playlists")
            self.edge(label, "direct home Playlists affordance",
                      True, f"top={screen.get('top_activity')}")
            route["route_taken"] = "direct_home"
            self.playlists_route = route
            self.report.setdefault(
                "playlists_route_attempts", []).append(route)
            return screen, nodes, matched_label or "playlists"
        route["route_taken"] = None
        route["census_shape"] = self._labels_census_shape(nodes)
        self.playlists_route = route
        self.report.setdefault(
            "playlists_route_attempts", []).append(route)
        self.edge(label, "open playlists (drawer/overflow/direct)",
                  False, "no route reached playlists")
        return None, nodes, None

    def _open_add_dialog(self, label):
        _pre, nodes, _c = self.dump_screen(
            f"pre:{label}", context="playlists", record_screen=False)
        node, matched = self.find_node(
            nodes, [r"add playlist", r"^add$", r"^\+$",
                    r"add new"], prefer="bottom")
        method = "labelled_add"
        if node is None:
            # Unlabelled FAB shape: bottom-right clickable.
            fabs = []
            for cand in nodes:
                if cand["package"] != self.package \
                        or not cand["clickable"]:
                    continue
                bt = bounds_tuple(cand["bounds"])
                if bt and bt[0] > 700 and bt[1] > 1400 \
                        and (bt[2] - bt[0]) <= 260 \
                        and (bt[3] - bt[1]) <= 260:
                    fabs.append(cand)
            node = fabs[-1] if fabs else None
            method = "fab_shape"
        if node is None:
            return None, nodes, None
        self.tap_node(node)
        screen, nodes2, _c = self.dump_screen(label, context="form")
        self.edge(label, f"tap add playlist ({method})", True)
        return screen, nodes2, method

    def _playlist_branch(self, kind, option_patterns, fill_map,
                         require_option=False):
        """One add-playlist branch: open dialog, choose option,
        census form, optionally fill legal values + submit."""
        record = {"kind": kind, "attempted": True}
        if self.past_core_deadline():
            record["attempted"] = False
            record["skipped"] = "core deadline"
            return record
        screen, nodes, matched = self.open_playlists(
            f"playlists-before-{kind}")
        if matched is None:
            record["reason"] = "playlists screen not reachable"
            return record
        record["rows_before"] = screen.get("controls", {}).get(
            "row_candidates")
        dialog, dnodes, method = self._open_add_dialog(
            f"add-playlist-dialog-{kind}")
        if method is None:
            record["reason"] = "no add affordance on playlists screen"
            return record
        record["dialog_known_labels"] = dialog.get("known_labels", [])
        record["dialog_fields"] = dialog.get("edit_fields", [])
        fields = self._form_fields(dnodes)
        # If the dialog is already a form with the fields we need,
        # there may be no option step.
        option_node, option_label = (None, None)
        if option_patterns:
            option_node, option_label = self.find_node(
                dnodes, option_patterns, prefer="small")
        if option_node is not None:
            record["option"] = emit_label(option_label, "form") \
                or "option_shape"
            self.tap_node(option_node, settle_s=3.0)
            screen, nodes, _c = self.dump_screen(
                f"playlist-form-{kind}", context="form")
            top = screen.get("top_activity") or ""
            record["form_top_activity"] = top
            record["form_known_labels"] = screen.get("known_labels", [])
            if top and not top.startswith(self.package + "/"):
                record["left_app_package"] = True
                record["note"] = ("option opened an external surface "
                                  "(e.g. file picker); recorded and "
                                  "backed out, nothing picked")
                self.back()
                self.back_to_home()
                return record
            fields = self._form_fields(nodes)
        elif require_option and not (
                (kind == "xtream"
                 and {"username", "password"}
                 <= {f["kind"] for f in fields})
                or (kind == "manual-stream"
                    and "url" in {f["kind"] for f in fields}
                    and {"user_agent", "referer", "origin",
                         "licence"} & {f["kind"] for f in fields})):
            # Never mislabel the generic add dialog as the Xtream /
            # manual / file form when its option is absent -- unless
            # the dialog fields themselves prove the branch (Xtream
            # username+password, manual advanced header fields).
            record["option"] = None
            record["reason"] = "branch option not present in add dialog"
            record["dialog_fields"] = self._public_fields(fields)
            record["dismiss"] = self._dismiss_form()
            self.back_to_home()
            return record
        else:
            screen, nodes = dialog, dnodes
            record["option"] = None
            record["note"] = "no option step; dialog treated as form"
        record["fields"] = self._public_fields(fields)
        if fill_map is None:
            record["submitted"] = False
            record["dismiss"] = self._dismiss_form()
            self.back_to_home()
            return record
        filled = {}
        for field in fields:
            value = fill_map.get(field["kind"])
            if value is None:
                continue
            filled[field["kind"]] = self._fill_field(field, value)
        record["filled_kinds"] = filled
        _pre, nodes, _c = self.dump_screen(
            f"pre:submit-{kind}", context="form", record_screen=False)
        result, rnodes, submit_label = self._submit_form(
            nodes, f"playlist-after-add-{kind}")
        record["submitted"] = submit_label is not None
        if result is not None:
            labels = {norm_label(v) for n in rnodes
                      for v in (n["text"], n["desc"]) if v}
            record["result_top_activity"] = result.get("top_activity")
            record["result_rows"] = result.get("controls", {}).get(
                "row_candidates")
            record["legal_name_visible"] = \
                norm_label(LEGAL_PLAYLIST_NAME) in labels \
                or norm_label(LEGAL_STREAM_NAME) in labels
            record["result_known_labels"] = \
                result.get("known_labels", [])
            record["result_empty_state"] = result.get("empty_state", {})
            record["still_on_form"] = bool(
                result.get("controls", {}).get("edit_text"))
        if record.get("still_on_form"):
            record["dismiss_after_submit"] = self._dismiss_form()
        self.back_to_home()
        return record

    def explore_playlists(self):
        record = {}
        screen, _nodes, matched = self.open_playlists()
        record["reachable"] = matched is not None
        record["route"] = self.playlists_route
        record["drawer_strategy"] = self.last_drawer_strategy
        if matched is None:
            self.verdict("playlists", "not_found", record)
            self.report["playlists"] = record
            return record
        record["initial_rows"] = screen.get("controls", {}).get(
            "row_candidates")
        record["initial_known_labels"] = screen.get("known_labels", [])
        record["initial_empty_state"] = screen.get("empty_state", {})
        self.back_to_home()
        # Legal M3U URL add (public test HLS as the playlist URL).
        record["m3u_url"] = self._playlist_branch(
            "m3u-url",
            [r"add from url", r"from url", r"m3u.*url", r"^url$",
             r"playlist url"],
            {"name": LEGAL_PLAYLIST_NAME, "url": TEST_STREAM_URL})
        # Manual legal HLS: add-dialog manual option, else drawer
        # Network Stream (handled in drawer leg if absent here).
        record["manual_stream"] = self._playlist_branch(
            "manual-stream",
            [r"manual", r"network stream", r"single stream",
             r"add stream", r"stream url"],
            {"name": LEGAL_STREAM_NAME, "url": TEST_STREAM_URL},
            require_option=True)
        # Xtream form census only: NO credentials, NO submit. If the
        # Xtream entry lives elsewhere (drawer/settings), the drawer
        # leg censuses that surface; here absence is recorded.
        record["xtream_form"] = self._playlist_branch(
            "xtream", [r"xtream"], None, require_option=True)
        # File option census only: nothing picked.
        record["file_option"] = self._playlist_branch(
            "file", [r"add from file", r"from file",
                     r"pick playlist file", r"^file$"], None,
            require_option=True)
        # Delete-affordance shape on our own legal entry (not deleted,
        # so persistence can be verified after restart).
        record["legal_entry_menu"] = self._legal_entry_menu()
        self.report["playlists"] = record
        m3u = record["m3u_url"]
        manual = record["manual_stream"]
        self.verdict("playlists", "proved",
                     {"initial_rows": record["initial_rows"]})
        self.verdict("playlist_add_m3u_url_legal",
                     "proved" if m3u.get("submitted")
                     and (m3u.get("legal_name_visible")
                          or not m3u.get("still_on_form"))
                     else "partial", m3u)
        self.verdict("playlist_add_manual_legal_hls",
                     "proved" if manual.get("submitted")
                     and (manual.get("legal_name_visible")
                          or not manual.get("still_on_form"))
                     else "partial", manual)
        self.verdict("xtream_form_shape",
                     "proved" if record["xtream_form"].get("fields")
                     else "partial", record["xtream_form"])
        return record

    def _legal_entry_menu(self):
        record = {"attempted": True}
        if self.past_core_deadline():
            record["attempted"] = False
            record["skipped"] = "core deadline"
            return record
        screen, nodes, matched = self.open_playlists(
            "playlists-legal-entry")
        if matched is None:
            record["reason"] = "playlists not reachable"
            return record
        labels = {norm_label(v) for n in nodes
                  for v in (n["text"], n["desc"]) if v}
        record["legal_name_visible"] = \
            norm_label(LEGAL_PLAYLIST_NAME) in labels \
            or norm_label(LEGAL_STREAM_NAME) in labels
        record["rows"] = screen.get("controls", {}).get(
            "row_candidates")
        rows = self._row_candidates(nodes)
        # Our legal row may carry only our known name (not counted as
        # a catalogue row); fall back to any wide clickable row.
        target = rows[0] if rows else None
        if target is not None:
            self.long_press_node(target)
            s2, _n2, _c = self.dump_screen(
                "playlist-entry-long-press-menu", context="menu")
            record["menu_known_labels"] = s2.get("known_labels", [])
            self.back()
        self.back_to_home()
        return record


    # -- exploration: drawer (every item) + settings ----------------------

    @staticmethod
    def _slug(label, fallback):
        if not label:
            return fallback
        slug = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")
        return slug[:40] or fallback

    def _drawer_items_only(self, nodes):
        # Hierarchy still contains the underlying screen (bottom
        # tabs etc.) behind the drawer scrim; drawer rows live in
        # the left panel (pixel_6 width 1080, drawer ~864 px).
        items = []
        for item in self.labelled_clickables(nodes, "drawer"):
            bt = bounds_tuple(item["bounds"])
            if bt and bt[0] < 320 and bt[2] <= 940:
                items.append(item)
        return items

    def _enumerate_drawer(self):
        # Dedicated drawer leg: retry strategies even if a recent
        # playlists/settings attempt failed (state may have moved).
        screen, nodes, method = self.open_drawer(
            "drawer-enumerate", bypass_cooldown=True)
        if not method:
            return [], screen, nodes
        items = self._drawer_items_only(nodes)
        # Drawer may scroll: two bounded swipes, merge new items.
        for _ in range(2):
            self.shell("input swipe 420 1500 420 700 350", timeout=15)
            time.sleep(1.5)
            s2, n2, _c = self.dump_screen(
                "drawer-enumerate-scroll", context="drawer")
            before = len(items)
            known = {norm_label(i["match_text"]) for i in items}
            for item in self._drawer_items_only(n2):
                if norm_label(item["match_text"]) not in known:
                    items.append(item)
                    known.add(norm_label(item["match_text"]))
            if len(items) == before:
                break
        self.back()
        time.sleep(1)
        return items[:MAX_DRAWER_ITEMS], screen, nodes

    @staticmethod
    def _public_items(items):
        return [{k: v for k, v in item.items()
                 if k not in ("match_text", "bounds", "y")}
                for item in items]

    def explore_drawer(self):
        # Explicit re-check before the drawer leg (open_drawer also
        # gates): CI 50059339312 reached the drawer on a degraded
        # 34-node screen and every downstream leg inherited it.
        _s, _n, gate = self.ensure_healthy_home("drawer-leg")
        items, _screen, _nodes = self._enumerate_drawer()
        record = {"items_enumerated": self._public_items(items),
                  "item_results": [],
                  "health_gate_healthy": gate["healthy"],
                  "drawer_strategy": self.last_drawer_strategy}
        if not items:
            self.verdict("drawer", "not_found", record)
            self.report["drawer"] = record
            return record
        # Exit last (it may close the app); everything else in order.
        ordered = sorted(
            items, key=lambda i: norm_label(i["match_text"]) == "exit")
        for index, item in enumerate(ordered):
            if self.past_core_deadline():
                record["item_results"].append({
                    "label": item["label"],
                    "skipped": "core deadline"})
                continue
            try:
                result = self._explore_drawer_item(item, index)
            except Exception as exc:
                result = {"label": item["label"], "error": cap(repr(exc))}
                self.back_to_home()
            record["item_results"].append(result)
        self.report["drawer"] = record
        explored = [r for r in record["item_results"]
                    if r.get("tapped")]
        self.verdict("drawer_every_item",
                     "proved" if len(explored) >= max(1, len(items) - 1)
                     else "partial",
                     {"enumerated": len(items),
                      "tapped": len(explored),
                      "labels": [i["label"] for i in items]})
        return record

    def _explore_drawer_item(self, item, index):
        label = item["label"]
        slug = self._slug(label, f"item-{index}")
        result = {"label": label, "has_switch": item["has_switch"],
                  "checked_before": item["checked"], "tapped": False}
        self.back_to_home()
        _ds, dnodes, method = self.open_drawer()
        if not method:
            result["reason"] = "drawer would not reopen"
            return result
        node, _m = self.find_node(
            dnodes, [rf"^{re.escape(item['match_text'])}$"],
            prefer="small")
        if node is None:
            # Item may be below the fold: scroll drawer once, retry.
            self.shell("input swipe 420 1500 420 700 350", timeout=15)
            time.sleep(1.5)
            _s, dnodes, _c = self.dump_screen(
                "drawer-scroll-retry", context="drawer",
                record_screen=False)
            node, _m = self.find_node(
                dnodes, [rf"^{re.escape(item['match_text'])}$"],
                prefer="small")
        if node is None:
            result["reason"] = "item not found on reopened drawer"
            self.back()
            return result
        low = norm_label(item["match_text"])
        self.tap_node(node, settle_s=3.0)
        result["tapped"] = True
        screen, nodes, _c = self.dump_screen(
            f"drawer-item-{slug}", context="drawer")
        top = screen.get("top_activity") or ""
        result["resulting_top_activity"] = top
        result["title_known"] = screen.get("title_known")
        result["known_labels"] = screen.get("known_labels", [])[:30]
        result["controls"] = screen.get("controls", {})
        result["empty_state"] = screen.get("empty_state", {})
        result["ad_gate_present"] = screen.get("ad_gate", {}).get(
            "present")
        result["update_prompt_present"] = \
            screen.get("update_prompt", {}).get("present")
        result["left_app_package"] = bool(
            top and not top.startswith(self.package + "/"))
        self.edge(f"drawer-item-{slug}", f"drawer tap {label or slug}",
                  True, f"top={top}")
        # Boundary classes: recorded, never interacted further.
        if low in ("telegram", "contact", "contact us", "email",
                   "share"):
            result["boundary"] = ("external destination recorded; "
                                  "backed out without interacting")
            self.back_to_home()
            return result
        if low in ("update app", "update"):
            result["boundary"] = ("update surface recorded; no "
                                  "download/install affordance tapped")
            self.back_to_home()
            return result
        if low == "exit":
            if result["left_app_package"]:
                result["boundary"] = "app exited; relaunched"
                self.launch("after-exit-relaunch")
                self.dump_screen("home-after-exit", context="app")
            else:
                result["boundary"] = ("exit confirm/dialog recorded; "
                                      "cancelled via BACK")
                self.back()
            self.back_to_home()
            return result
        if low == "floating player":
            result["boundary"] = ("floating-player surface censused; "
                                  "overlay enable/start not tapped, "
                                  "no permission granted")
            self.back_to_home()
            return result
        if low == "network stream":
            result["form"] = self._network_stream_form(nodes)
            self.back_to_home()
            return result
        if low == "settings":
            result["settings_items"] = self._explore_settings(nodes)
            self.back_to_home()
            return result
        if low in ("notifications", "notification"):
            result["delete_all_present"] = any(
                norm_label(v) in ("delete all", "clear all")
                for n in nodes for v in (n["text"], n["desc"]) if v)
            result["boundary"] = "delete-all recorded, not tapped"
            self.back_to_home()
            return result
        # Toggle items (e.g. Enable Low Quality): restore prior state.
        if item["has_switch"]:
            result["toggle_restore"] = self._restore_drawer_toggle(
                item)
        self.back_to_home()
        return result

    def _restore_drawer_toggle(self, item):
        self.back_to_home()
        _ds, dnodes, method = self.open_drawer()
        if not method:
            return {"restored": False, "reason": "drawer reopen failed"}
        current = None
        for cand in self.labelled_clickables(dnodes, "drawer"):
            if norm_label(cand["match_text"]) == \
                    norm_label(item["match_text"]):
                current = cand
                break
        if current is None:
            self.back()
            return {"restored": False, "reason": "item not re-found"}
        changed = current["checked"] != item["checked"]
        record = {"checked_after_tap": current["checked"],
                  "changed": changed, "restored": not changed}
        if changed:
            node, _m = self.find_node(
                dnodes, [rf"^{re.escape(item['match_text'])}$"],
                prefer="small")
            if node is not None:
                self.tap_node(node)
                record["restored"] = True
        self.back()
        return record

    def _network_stream_form(self, nodes):
        fields = self._form_fields(nodes)
        record = {"fields": self._public_fields(fields),
                  "known_labels": []}
        manual = (self.report.get("playlists", {})
                  .get("manual_stream", {}))
        if manual.get("submitted"):
            record["note"] = ("manual legal HLS already submitted via "
                              "playlists; form censused only here")
            record["dismiss"] = self._dismiss_form()
            return record
        filled = {}
        for field in fields:
            value = {"name": LEGAL_STREAM_NAME,
                     "url": TEST_STREAM_URL}.get(field["kind"])
            if value is not None:
                filled[field["kind"]] = self._fill_field(field, value)
        record["filled_kinds"] = filled
        _pre, nodes2, _c = self.dump_screen(
            "pre:submit-network-stream", context="form",
            record_screen=False)
        result, rnodes, submit_label = self._submit_form(
            nodes2, "network-stream-after-add")
        record["submitted"] = submit_label is not None
        if result is not None:
            labels = {norm_label(v) for n in rnodes
                      for v in (n["text"], n["desc"]) if v}
            record["legal_name_visible"] = \
                norm_label(LEGAL_STREAM_NAME) in labels
            record["result_top_activity"] = result.get("top_activity")
            record["still_on_form"] = bool(
                result.get("controls", {}).get("edit_text"))
        if record.get("still_on_form"):
            record["dismiss_after_submit"] = self._dismiss_form()
        if record["submitted"]:
            self.verdict("playlist_add_manual_legal_hls", "proved",
                         {"via": "drawer Network Stream",
                          "legal_name_visible":
                              record.get("legal_name_visible")})
        return record

    def _explore_settings(self, settings_nodes):
        items = self.labelled_clickables(settings_nodes, "settings")
        items = items[:MAX_SETTINGS_ITEMS]
        record = {"items_enumerated": self._public_items(items),
                  "item_results": []}
        skip_re = re.compile(
            r"delete|clear|reset|sign out|log ?out|update|download|"
            r"install|rate|share|navigate up|^back$", re.IGNORECASE)
        for index, item in enumerate(items):
            if self.past_core_deadline():
                record["item_results"].append(
                    {"label": item["label"],
                     "skipped": "core deadline"})
                continue
            if skip_re.search(item["match_text"]):
                record["item_results"].append({
                    "label": item["label"], "tapped": False,
                    "boundary": "destructive/external settings item "
                                "recorded, not tapped"})
                continue
            result = {"label": item["label"],
                      "has_switch": item["has_switch"],
                      "checked_before": item["checked"],
                      "tapped": False}
            # Re-enter settings fresh for each item.
            self.back_to_home()
            _ds, dnodes, method = self.open_drawer()
            if not method:
                result["reason"] = "drawer reopen failed"
                record["item_results"].append(result)
                continue
            sscreen, snodes, smatched = self.goto(
                [r"^settings$"], "settings-reenter", context="settings",
                from_nodes=dnodes, action="drawer Settings")
            if smatched is None:
                result["reason"] = "settings not re-enterable"
                record["item_results"].append(result)
                continue
            node, _m = self.find_node(
                snodes, [rf"^{re.escape(item['match_text'])}$"],
                prefer="small")
            if node is None:
                result["reason"] = "settings item not re-found"
                record["item_results"].append(result)
                continue
            self.tap_node(node, settle_s=2.5)
            result["tapped"] = True
            slug = self._slug(item["label"], f"setting-{index}")
            screen, _n, _c = self.dump_screen(
                f"settings-item-{slug}", context="settings")
            result["resulting_top_activity"] = \
                screen.get("top_activity")
            result["known_labels"] = screen.get("known_labels", [])[:30]
            result["controls"] = screen.get("controls", {})
            result["switches"] = screen.get("switches", [])
            self.edge(f"settings-item-{slug}",
                      f"settings tap {item['label'] or slug}", True)
            if item["has_switch"]:
                # Toggle back if it flipped (same screen if still
                # there, else via settings re-entry is overkill:
                # record state and restore on the spot).
                _s2, n2, _c2 = self.dump_screen(
                    "settings-toggle-check", context="settings",
                    record_screen=False)
                for cand in self.labelled_clickables(n2, "settings"):
                    if norm_label(cand["match_text"]) == \
                            norm_label(item["match_text"]) \
                            and cand["checked"] != item["checked"]:
                        node2, _m2 = self.find_node(
                            n2,
                            [rf"^{re.escape(item['match_text'])}$"],
                            prefer="small")
                        if node2 is not None:
                            self.tap_node(node2)
                            result["toggle_restored"] = True
                        break
            record["item_results"].append(result)
        self.verdict("settings_items",
                     "proved" if items else "empty",
                     {"enumerated": len(items)})
        return record

    def explore_settings_presence(self):
        """Settings may live behind an overflow instead of the drawer;
        the drawer leg already covers a drawer Settings item. This
        records presence/absence honestly either way."""
        drawer = self.report.get("drawer", {})
        labels = [norm_label(i.get("label") or "")
                  for i in drawer.get("items_enumerated", [])]
        if "settings" in labels:
            self.verdict("settings", "proved",
                         {"via": "drawer item"})
            return {"present": True, "via": "drawer"}
        # Drawer may not have enumerated (or Settings sits below the
        # fold): retry the drawer route with scrolls, then overflow.
        _s, _n, gate = self.ensure_healthy_home("settings")
        screen, nodes, matched, detail = self._goto_via_drawer(
            [r"^settings$"], "settings-drawer", "settings",
            "drawer Settings")
        if matched is not None:
            result = self._explore_settings(nodes)
            self.report["settings_drawer"] = result
            self.verdict("settings", "proved",
                         {"via": "drawer item (scroll search)",
                          "drawer_detail": detail})
            self.back_to_home()
            return {"present": True, "via": "drawer",
                    "drawer_detail": detail}
        self.back_to_home()   # cheap; no second gate (fix round 2)
        _os, onodes, omethod = self._open_overflow_menu(
            "settings-overflow-menu")
        if omethod:
            snode, _sm = self.find_node(onodes, [r"^settings$"],
                                        prefer="small")
            if snode is not None:
                self.tap_node(snode)
                sscreen, snodes, _c = self.dump_screen(
                    "settings-overflow", context="settings")
                result = self._explore_settings(snodes)
                self.report["settings_overflow"] = result
                self.verdict("settings", "proved",
                             {"via": "overflow menu",
                              "overflow_method": omethod})
                self.back_to_home()
                return {"present": True, "via": "overflow"}
            self.back()
        self.verdict("settings", "absent",
                     {"note": "no Settings in drawer (scroll "
                              "searched) or overflow; drawer "
                              "toggles are the settings shape",
                      "health_gate_healthy": gate["healthy"],
                      "drawer_detail": detail,
                      "overflow_method": omethod})
        self.back_to_home()
        return {"present": False}


    # -- rotation / PiP (legal stream) / persistence ----------------------

    def _orientation_shape(self):
        """Display/window orientation SHAPE from dumpsys: rotation
        integers and orientation words only, no window titles."""
        shape = {}
        win = self.shell("dumpsys window windows", timeout=20)["stdout"]
        for key, pattern in (
                ("m_rotation", r"mRotation=(\d+)"),
                ("rotation", r"\brotation=(\d+)"),
                ("m_orientation", r"mOrientation=([A-Za-z_]+)"),
                ("orientation", r"\borientation=(\d+)"),
                ("display_rotation",
                 r"DisplayRotation[^\n]*?rotation=(\d+)"),
                ("user_rotation_locked",
                 r"mUserRotationMode=(\d+)")):
            values = re.findall(pattern, win)
            if values:
                shape[key] = values[:4]
        disp = self.shell("dumpsys display", timeout=20)["stdout"]
        for key, pattern in (
                ("display_m_rotation", r"mRotation=(\d+)"),
                ("display_orientation",
                 r"mOrientation=([A-Za-z_]+)")):
            values = re.findall(pattern, disp)
            if values:
                shape[key] = values[:4]
        wm = self.shell("wm user-rotation", timeout=15)
        shape["wm_user_rotation_rc"] = wm["rc"]
        shape["wm_user_rotation"] = cap(
            (wm["stdout"] + wm["stderr"]).strip().splitlines()[0], 80) \
            if (wm["stdout"] + wm["stderr"]).strip() else None
        rotations = [int(v) for key in ("m_rotation", "rotation",
                                        "display_rotation",
                                        "display_m_rotation")
                     for v in shape.get(key, []) if v.isdigit()]
        shape["landscape_rotation_seen"] = any(
            v in (1, 3) for v in rotations)
        return shape

    def explore_rotation(self):
        """Landscape via BOTH wm user-rotation lock and settings
        user_rotation (settings alone left bounds unchanged in CI
        50059339312), verified by bounds AND dumpsys window
        orientation shape; original values restored after. If the
        display rotates but app bounds stay portrait, that is the
        finding (app portrait lock), recorded as partial."""
        _s, _n, gate = self.ensure_healthy_home("rotation")
        record = {"health_gate_healthy": gate["healthy"]}
        orig_accel = self.shell(
            "settings get system accelerometer_rotation",
            timeout=15)["stdout"].strip()
        orig_rot = self.shell(
            "settings get system user_rotation", timeout=15
        )["stdout"].strip()
        record["original"] = {
            "accelerometer_rotation": orig_accel,
            "user_rotation": orig_rot,
            "orientation_shape": self._orientation_shape()}
        record["attempts"] = []
        try:
            self.shell("settings put system accelerometer_rotation 0",
                       timeout=15)
            for rotation in (1, 3):
                wm_lock = self.shell(
                    f"wm user-rotation lock {rotation}", timeout=15)
                put = self.shell(
                    f"settings put system user_rotation {rotation}",
                    timeout=15)
                time.sleep(3.5)
                screen, nodes, _c = self.dump_screen(
                    f"home-landscape-rot{rotation}", context="app")
                bounds = [bounds_tuple(n["bounds"]) for n in nodes
                          if bounds_tuple(n["bounds"])]
                max_x = max((b[2] for b in bounds), default=0)
                max_y = max((b[3] for b in bounds), default=0)
                attempt = {
                    "rotation": rotation,
                    "wm_lock_rc": wm_lock["rc"],
                    "settings_put_rc": put["rc"],
                    "max_bounds_x": max_x, "max_bounds_y": max_y,
                    "bounds_landscape": max_x > max_y,
                    "orientation_shape": self._orientation_shape(),
                    "top_activity": screen.get("top_activity"),
                    "known_labels":
                        screen.get("known_labels", [])[:20],
                    "row_candidates": screen.get("controls", {}).get(
                        "row_candidates"),
                    "home_tabs_visible": self.home_visible(nodes),
                }
                attempt["is_landscape"] = bool(
                    attempt["bounds_landscape"]
                    or attempt["orientation_shape"].get(
                        "landscape_rotation_seen"))
                record["attempts"].append(attempt)
                record["landscape"] = attempt
                if attempt["bounds_landscape"]:
                    break
            self.edge("home-landscape", "rotate to landscape",
                      bool(record.get("landscape", {}).get(
                          "is_landscape")))
        finally:
            free = self.shell("wm user-rotation free", timeout=15)
            record["restore"] = {"wm_free_rc": free["rc"]}
            self.shell(
                "settings put system user_rotation "
                f"{orig_rot if orig_rot.isdigit() else '0'}",
                timeout=15)
            self.shell(
                "settings put system accelerometer_rotation "
                f"{orig_accel if orig_accel.isdigit() else '1'}",
                timeout=15)
            time.sleep(3)
        screen, nodes, _c = self.dump_screen("home-portrait-restored",
                                             context="app")
        bounds = [bounds_tuple(n["bounds"]) for n in nodes
                  if bounds_tuple(n["bounds"])]
        record["portrait_restored"] = {
            "max_bounds_x": max((b[2] for b in bounds), default=0),
            "max_bounds_y": max((b[3] for b in bounds), default=0),
            "home_tabs_visible": self.home_visible(nodes),
            "orientation_shape": self._orientation_shape(),
            "settings_user_rotation_after": self.shell(
                "settings get system user_rotation",
                timeout=15)["stdout"].strip(),
            "settings_accelerometer_after": self.shell(
                "settings get system accelerometer_rotation",
                timeout=15)["stdout"].strip(),
        }
        landscape = record.get("landscape", {})
        if landscape.get("bounds_landscape"):
            status = "proved"
        elif landscape.get("is_landscape"):
            status = "display_rotated_app_bounds_portrait"
        else:
            status = "partial"
        record["verdict_note"] = (
            "bounds landscape" if status == "proved" else
            "display rotation seen in dumpsys but app bounds stayed "
            "portrait (app portrait lock shape)"
            if status != "partial" else
            "neither bounds nor dumpsys orientation rotated")
        self.report["rotation"] = record
        self.verdict("rotation", status, record)
        return record

    def explore_legal_playback_pip(self):
        """Legal test HLS via ExternalPlayback (round-4 proved), then
        HOME for PiP shape. No catalogue stream involved."""
        record = {"intent_shape": "VIEW + application/x-mpegURL + "
                                  "legal test HLS (mux.dev)"}
        if not self.external_component:
            self.package_info()
        record["external_playback_component"] = self.external_component
        base = ("am start -W -a android.intent.action.VIEW "
                f"-d {shlex.quote(TEST_STREAM_URL)} "
                "-t application/x-mpegURL")
        cmd = base + (f" -n {shlex.quote(self.external_component)}"
                      if self.external_component else "")
        res = self.shell(cmd, timeout=45)
        record["rc"] = res["rc"]
        m = re.search(r"Status:\s*(\S+)", res["stdout"] + res["stderr"])
        record["status"] = m.group(1) if m else None
        time.sleep(6)
        screen, _nodes, _c = self.dump_screen(
            "legal-player", context="app", recover=False)
        top = screen.get("top_activity") or ""
        record["player_top_activity"] = top
        record["player_known_labels"] = screen.get("known_labels", [])
        record["player_ad_gate_present"] = \
            screen.get("ad_gate", {}).get("present")
        self.edge("legal-player", "legal test HLS VIEW intent", True,
                  f"top={top}")
        pip = {"attempted": False}
        if top.startswith(self.package + "/"):
            pip["attempted"] = True
            self.keyevent(3)   # HOME: PiP entry gesture shape
            time.sleep(3)
            pip["top_after_home"] = self.top_activity()
            acts = self.shell("dumpsys activity activities",
                              timeout=20)["stdout"]
            pip["pip_mentions"] = len(re.findall(
                r"(?i)pictureInPicture|mPictureInPicture", acts))
            pip["app_activity_still_present"] = \
                self.package in acts
            win = self.shell("dumpsys window windows",
                             timeout=20)["stdout"]
            pip["window_pip_mentions"] = len(re.findall(
                r"(?i)picture-in-picture|pip", win))
            screen2, _n2, _c2 = self.dump_screen(
                "after-home-pip-check", context="system",
                expect_app=False, recover=False)
            pip["foreground_packages"] = \
                screen2.get("packages_present", {})
            pip["verdict"] = (
                "pip_shape_present"
                if pip["pip_mentions"] or pip["window_pip_mentions"]
                else "no_pip_evidence_after_home")
            self.edge("after-home-pip-check", "HOME from legal player",
                      True, pip["verdict"])
        record["pip"] = pip
        self.report["legal_playback_pip"] = record
        self.verdict("legal_external_playback",
                     "proved" if top.startswith(self.package + "/")
                     else "partial",
                     {"top_activity": top})
        self.verdict("pip_legal_stream",
                     pip.get("verdict", "not_attempted"), pip)
        self.back_to_home()
        return record

    def explore_persistence_restart(self):
        record = {}
        self.shell(f"am force-stop {self.package}", timeout=20)
        time.sleep(1.5)
        record["relaunch"] = self.launch("persistence-relaunch")
        screen, nodes, matched = self.open_playlists(
            "playlists-after-restart")
        labels = {norm_label(v) for n in nodes
                  for v in (n["text"], n["desc"]) if v}
        record["playlists_reachable"] = matched is not None
        record["legal_name_visible_after_restart"] = \
            norm_label(LEGAL_PLAYLIST_NAME) in labels \
            or norm_label(LEGAL_STREAM_NAME) in labels
        record["playlist_rows_after_restart"] = \
            (screen or {}).get("controls", {}).get("row_candidates")
        fscreen, _fnodes, fmatched = self.open_favourites(
            "favourites-after-restart")
        record["favourites_reachable"] = fmatched is not None
        record["favourite_rows_after_restart"] = \
            (fscreen or {}).get("controls", {}).get("row_candidates")
        record["favourites_empty_after_restart"] = \
            (fscreen or {}).get("empty_state", {})
        self.report["persistence_restart"] = record
        self.verdict("persistence_across_restart",
                     "proved" if record["legal_name_visible_after_restart"]
                     else "partial", record)
        self.back_to_home()
        return record

    def explore_offline(self):
        record = {}
        try:
            wifi_off = self.shell("svc wifi disable", timeout=20)
            data_off = self.shell("svc data disable", timeout=20)
            self.connectivity_disabled = True
            record["disable"] = {"wifi_rc": wifi_off["rc"],
                                 "data_rc": data_off["rc"]}
            time.sleep(2)
            self.shell(f"am force-stop {self.package}", timeout=20)
            time.sleep(1)
            record["launch"] = self.launch("offline-relaunch",
                                           wait_past_splash=False)
            screen, nodes, _c = self.dump_screen(
                "offline-relaunch", context="app")
            labels = {norm_label(v) for n in nodes
                      for v in (n["text"], n["desc"]) if v}
            record["offline_labels"] = screen.get("known_labels", [])
            record["offline_panel_present"] = bool(
                {"open wifi settings", "open mobile data settings",
                 "no internet connection", "offline"} & labels)
            record["home_tabs_visible_offline"] = \
                self.home_visible(nodes)
            record["top_activity"] = screen.get("top_activity")
            self.edge("offline-relaunch", "offline relaunch", True,
                      f"top={record['top_activity']}")
        finally:
            wifi_on = self.shell("svc wifi enable", timeout=20)
            data_on = self.shell("svc data enable", timeout=20)
            self.connectivity_disabled = False
            record["reenable"] = {"wifi_rc": wifi_on["rc"],
                                  "data_rc": data_on["rc"]}
            time.sleep(5)
        self.report["offline"] = record
        self.verdict("offline_behaviour",
                     "gated_splash" if record.get(
                         "offline_panel_present")
                     and not record.get("home_tabs_visible_offline")
                     else "partial", record)
        # Back online to a known state for storage leg.
        self.launch("online-after-offline")
        self.dump_screen("home-online-restored", context="app")
        self.current_screen = "home"
        return record


    # -- storage forensics (shape only) ------------------------------------
    # File-tree categories/sizes/types, SharedPreferences KEY NAMES +
    # value-type counts (values dropped), SQLite table/column NAMES
    # only. Access: adb root (google_apis image) else run-as; denial
    # recorded honestly. No rows, no values, no file contents emitted.

    def _storage_access(self):
        record = {"adb_root_attempted": True}
        root = self.adb(["root"], timeout=30)
        record["adb_root_rc"] = root["rc"]
        record["adb_root_lines"] = [cap(ln, 160) for ln in
                                    (root["stdout"] + root["stderr"])
                                    .strip().splitlines()[-2:]]
        self.adb(["wait-for-device"], timeout=60)
        ident = self.shell("id", timeout=15)
        record["shell_id_shape"] = (
            "uid=0(root)" if "uid=0" in ident["stdout"]
            else cap(ident["stdout"], 80))
        self.root_mode = "uid=0" in ident["stdout"]
        run_as = self.shell(f"run-as {self.package} id", timeout=20)
        self.run_as_ok = run_as["rc"] == 0
        record["run_as"] = {
            "accessible": self.run_as_ok, "rc": run_as["rc"],
            "detail": cap((run_as["stdout"] + run_as["stderr"])
                          .strip().splitlines()[0], 160)
            if (run_as["stdout"] + run_as["stderr"]).strip() else None,
        }
        record["mode"] = ("root" if self.root_mode else
                          "run-as" if self.run_as_ok else "denied")
        return record

    def _app_shell(self, inner, timeout=30):
        """Run a shell snippet inside app-data scope: root shell with
        absolute paths, or run-as sh -c with paths relative to the
        app data dir (callers pass root-relative inner commands via
        _scoped_path)."""
        if self.root_mode:
            return self.shell(inner, timeout=timeout)
        if self.run_as_ok:
            return self.shell(
                f"run-as {self.package} sh -c {shlex.quote(inner)}",
                timeout=timeout)
        return {"rc": None, "stdout": "", "stderr": "access denied",
                "timed_out": False, "error": "denied",
                "duration_s": 0}

    def _scoped_root(self, which):
        if which == "app_data":
            return f"/data/user/0/{self.package}" if self.root_mode \
                else "."
        if which == "external_data":
            return f"/sdcard/Android/data/{self.package}"
        if which == "external_cache":
            return f"/sdcard/Android/data/{self.package}/cache"
        return which

    @staticmethod
    def _safe_name(name):
        if name and SAFE_NAME_RE.match(name) \
                and not re.fullmatch(r"[0-9a-fA-F]{24,}", name) \
                and "@" not in name:
            return name
        return None

    def _file_type_bucket(self, rel_path):
        base = rel_path.rsplit("/", 1)[-1].lower()
        if base.endswith(("-wal", "-shm", "-journal")):
            return "sqlite_sidecar"
        ext = base.rsplit(".", 1)[-1] if "." in base else ""
        if ext in ("db", "sqlite", "sqlite3"):
            return "database_ext"
        if ext == "xml":
            return "xml"
        if ext == "json":
            return "json"
        if ext in ("jpg", "jpeg", "png", "webp", "gif"):
            return "image"
        if ext in ("mp4", "ts", "m4s", "aac", "mp3"):
            return "media"
        if ext in ("so",):
            return "native_lib"
        if ext in ("dex", "jar", "apk"):
            return "code"
        if ext in ("txt", "log"):
            return "text_log"
        if ext in ("dat", "bin", "data"):
            return "binary_data"
        if not ext:
            return "no_extension"
        return "other_ext"

    def _census_tree(self, which):
        root = self._scoped_root(which)
        record = {"root_category": which, "accessible": False}
        if which.startswith("external"):
            res = self.shell(
                f"find {shlex.quote(root)} -type f "
                "-exec stat -c '%s|%n' {} + 2>/dev/null",
                timeout=60)
            dirs = self.shell(
                f"find {shlex.quote(root)} -type d 2>/dev/null",
                timeout=30)
        else:
            res = self._app_shell(
                f"find {shlex.quote(root)} -type f "
                "-exec stat -c '%s|%n' {} + 2>/dev/null",
                timeout=90)
            dirs = self._app_shell(
                f"find {shlex.quote(root)} -type d 2>/dev/null",
                timeout=45)
        entries = []
        for line in res["stdout"].splitlines():
            m = re.match(r"^(\d+)\|(.+)$", line.strip())
            if m:
                entries.append((int(m.group(1)), m.group(2).strip()))
        record["accessible"] = res["rc"] == 0 or bool(entries)
        record["find_rc"] = res["rc"]
        if not entries and res["rc"] != 0:
            record["detail"] = cap(
                (res["stdout"] + res["stderr"]).strip()
                .splitlines()[0], 160) \
                if (res["stdout"] + res["stderr"]).strip() else None
        prefix = root.rstrip("/") + "/"
        by_category = {}
        by_type = collections.Counter()
        by_type_bytes = collections.Counter()
        samples = []
        total = 0
        for size, path in entries[:MAX_STORAGE_FILES]:
            rel = path[len(prefix):] if path.startswith(prefix) \
                else path.lstrip("./")
            parts = [p for p in rel.split("/") if p not in ("", ".")]
            category = parts[0] if len(parts) > 1 else "(root files)"
            bucket = self._file_type_bucket(rel)
            by_type[bucket] += 1
            by_type_bytes[bucket] += size
            cat = by_category.setdefault(
                category if self._safe_name(category) else
                "other_category",
                {"files": 0, "bytes": 0, "types": collections.Counter()})
            cat["files"] += 1
            cat["bytes"] += size
            cat["types"][bucket] += 1
            total += size
            if len(samples) < 80:
                safe_parts = [self._safe_name(p) for p in parts]
                if all(safe_parts):
                    samples.append({"path": "/".join(safe_parts),
                                    "bytes": size, "type": bucket})
                else:
                    samples.append({
                        "path_shape": f"depth={len(parts)} "
                                      f"ext={bucket}",
                        "bytes": size, "type": bucket})
        dir_categories = collections.Counter()
        for line in dirs["stdout"].splitlines():
            path = line.strip()
            rel = path[len(prefix):] if path.startswith(prefix) \
                else path.lstrip("./")
            parts = [p for p in rel.split("/") if p not in ("", ".")]
            if parts:
                dir_categories[
                    parts[0] if self._safe_name(parts[0])
                    else "other_category"] += 1
        record.update({
            "file_count": len(entries),
            "truncated": len(entries) > MAX_STORAGE_FILES,
            "total_bytes": total,
            "by_category": {
                k: {"files": v["files"], "bytes": v["bytes"],
                    "types": dict(v["types"])}
                for k, v in sorted(by_category.items())},
            "by_type": dict(by_type),
            "by_type_bytes": dict(by_type_bytes),
            "directory_categories": dict(dir_categories),
            "sample_files": samples,
            "_entries": entries,   # internal, stripped before report
            "_root": root,
        })
        return record

    def _read_app_file_text(self, rel_path, timeout=30):
        if self.root_mode:
            res = self.shell(
                f"cat {shlex.quote('/data/user/0/' + self.package
                                   + '/' + rel_path)}",
                timeout=timeout)
        elif self.run_as_ok:
            res = self._app_shell(f"cat {shlex.quote(rel_path)}",
                                  timeout=timeout)
        else:
            return None
        return res["stdout"] if res["rc"] == 0 else None

    def _shared_prefs_census(self, tree):
        prefs = []
        for size, path in tree.get("_entries", []):
            rel = path.split(f"/{self.package}/", 1)[-1] \
                if f"/{self.package}/" in path else path.lstrip("./")
            if not rel.startswith("shared_prefs/") \
                    or not rel.endswith(".xml"):
                continue
            entry = {"file": self._safe_name(
                        rel.rsplit("/", 1)[-1]) or "prefs_file_shape",
                     "bytes": size, "keys": [], "value_types": {},
                     "parse_ok": False}
            text = self._read_app_file_text(rel)
            if text:
                try:
                    root_el = ET.fromstring(text)
                    keys = []
                    types = collections.Counter()
                    string_lengths = collections.Counter()
                    for child in root_el:
                        types[child.tag] += 1
                        name = child.get("name") or ""
                        if SAFE_KEY_RE.match(name):
                            keys.append(name)
                        else:
                            keys.append(
                                f"key_shape_len{len(name)}")
                        if child.tag == "string":
                            length = len(child.text or "")
                            string_lengths[
                                "0" if length == 0 else
                                "1-16" if length <= 16 else
                                "17-64" if length <= 64 else
                                "65-256" if length <= 256 else
                                "257+"] += 1
                        # Values are dropped here, never recorded.
                    entry["keys"] = keys[:MAX_PREF_KEYS_PER_FILE]
                    entry["key_count"] = len(keys)
                    entry["value_types"] = dict(types)
                    entry["string_value_length_buckets"] = \
                        dict(string_lengths)
                    entry["parse_ok"] = True
                except ET.ParseError as exc:
                    entry["error"] = cap(repr(exc), 120)
            prefs.append(entry)
        return prefs

    @staticmethod
    def _parse_sqlite_schema(sql_text):
        tables = []
        for match in re.finditer(
                r"CREATE\s+(TABLE|VIEW|INDEX|TRIGGER)\s+"
                r"(?:IF\s+NOT\s+EXISTS\s+)?"
                r"[\"'`\[]?([A-Za-z0-9_]+)[\"'`\]]?\s*(\((.*?)\))?\s*;",
                sql_text, re.IGNORECASE | re.DOTALL):
            kind, name, _paren, body = match.groups()
            columns = []
            if kind.upper() == "TABLE" and body:
                depth = 0
                parts, current = [], ""
                for ch in body:
                    if ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth -= 1
                    if ch == "," and depth == 0:
                        parts.append(current)
                        current = ""
                    else:
                        current += ch
                if current.strip():
                    parts.append(current)
                for part in parts:
                    token = part.strip().split()[0].strip("\"'`[]") \
                        if part.strip() else ""
                    if token and token.upper() not in (
                            "PRIMARY", "FOREIGN", "UNIQUE", "CHECK",
                            "CONSTRAINT") and SAFE_KEY_RE.match(token):
                        columns.append(token)
            tables.append({
                "kind": kind.lower(),
                "name": name if SAFE_KEY_RE.match(name)
                else "name_shape",
                "columns": columns[:80],
            })
        return tables

    def _sqlite_census(self, tree):
        dbs = []
        device_sqlite = self.shell("command -v sqlite3",
                                   timeout=15)["stdout"].strip()
        for size, path in tree.get("_entries", []):
            rel = path.split(f"/{self.package}/", 1)[-1] \
                if f"/{self.package}/" in path else path.lstrip("./")
            if not rel.startswith("databases/"):
                continue
            base = rel.rsplit("/", 1)[-1]
            if base.endswith(("-wal", "-shm", "-journal")):
                continue
            entry = {"file": self._safe_name(base) or "db_file_shape",
                     "bytes": size, "schema": [],
                     "schema_method": None}
            schema_sql = None
            if device_sqlite:
                if self.root_mode:
                    target = f"/data/user/0/{self.package}/{rel}"
                    res = self.shell(
                        f"sqlite3 -readonly "
                        f"{shlex.quote('file:' + target + '?mode=ro')} "
                        f"{shlex.quote('.schema')}", timeout=30)
                elif self.run_as_ok:
                    res = self._app_shell(
                        f"sqlite3 -readonly "
                        f"{shlex.quote('file:' + rel + '?mode=ro')} "
                        f"{shlex.quote('.schema')}", timeout=30)
                else:
                    res = None
                if res is not None and res["rc"] == 0 \
                        and "CREATE" in res["stdout"].upper():
                    schema_sql = res["stdout"]
                    entry["schema_method"] = "device_sqlite3_readonly"
            if schema_sql is None and size <= MAX_DB_PULL_BYTES \
                    and (self.root_mode or self.run_as_ok):
                # Fallback: stream a copy to the CI workspace, read
                # schema only via immutable URI, delete immediately.
                if self.root_mode:
                    cmd = ["adb"] + (["-s", self.serial]
                                     if self.serial else []) + [
                        "exec-out", "cat",
                        f"/data/user/0/{self.package}/{rel}"]
                else:
                    cmd = ["adb"] + (["-s", self.serial]
                                     if self.serial else []) + [
                        "exec-out", "run-as", self.package,
                        "cat", rel]
                rc, data, truncated = self.run_bytes(
                    cmd, timeout=60, max_bytes=MAX_DB_PULL_BYTES)
                if rc == 0 and data and not truncated \
                        and data[:16].startswith(b"SQLite format 3"):
                    tmp = self.out_dir / ".ui5-tmp-schema.db"
                    try:
                        tmp.write_bytes(data)
                        conn = sqlite3.connect(
                            f"file:{tmp}?mode=ro&immutable=1",
                            uri=True)
                        try:
                            rows = conn.execute(
                                "SELECT sql FROM sqlite_master "
                                "WHERE sql IS NOT NULL").fetchall()
                        finally:
                            conn.close()
                        schema_sql = ";\n".join(
                            row[0] for row in rows) + ";"
                        entry["schema_method"] = \
                            "host_sqlite3_immutable_copy_deleted"
                    except (OSError, sqlite3.Error) as exc:
                        entry["schema_error"] = cap(repr(exc), 120)
                    finally:
                        try:
                            tmp.unlink()
                        except OSError:
                            pass
                elif data and not data[:16].startswith(
                        b"SQLite format 3"):
                    entry["schema_method"] = "not_sqlite_magic"
            entry["schema"] = self._parse_sqlite_schema(schema_sql) \
                if schema_sql else []
            entry["table_count"] = sum(
                1 for t in entry["schema"] if t["kind"] == "table")
            dbs.append(entry)
        return {"device_sqlite3_present": bool(device_sqlite),
                "databases": dbs}

    def explore_storage(self):
        access = self._storage_access()
        record = {"access": access}
        app_tree = self._census_tree("app_data")
        ext_tree = self._census_tree("external_data")
        prefs = self._shared_prefs_census(app_tree) \
            if app_tree["accessible"] else []
        sqlite = self._sqlite_census(app_tree) \
            if app_tree["accessible"] else {
                "device_sqlite3_present": False, "databases": []}
        for tree in (app_tree, ext_tree):
            tree.pop("_entries", None)
            tree.pop("_root", None)
        record["app_data"] = app_tree
        record["external_data"] = ext_tree
        record["shared_prefs"] = prefs
        record["sqlite"] = sqlite
        cache = {}
        for tree_name, tree in (("app_data", app_tree),
                                ("external_data", ext_tree)):
            for category, stats in tree.get("by_category", {}).items():
                if "cache" in category.lower():
                    cache[f"{tree_name}:{category}"] = stats
        record["cache_shape"] = cache
        # Offline persistence verdict: what is on disk vs what the
        # offline UI exposes (round-4 gated splash + this run).
        offline = self.report.get("offline", {})
        restart = self.report.get("persistence_restart", {})
        record["offline_persistence"] = {
            "legal_entry_on_disk_evidence": bool(
                restart.get("legal_name_visible_after_restart")),
            "shared_prefs_files": len(prefs),
            "database_files": len(sqlite["databases"]),
            "offline_panel_present": offline.get(
                "offline_panel_present"),
            "home_visible_offline": offline.get(
                "home_tabs_visible_offline"),
            "verdict": (
                "persisted_on_disk_but_offline_ui_gated"
                if restart.get("legal_name_visible_after_restart")
                and offline.get("offline_panel_present")
                and not offline.get("home_tabs_visible_offline")
                else "partial_evidence"),
        }
        self.report["storage"] = record
        self.verdict("storage_access", access["mode"], access)
        self.verdict("storage_file_tree",
                     "proved" if app_tree["accessible"] else "denied",
                     {"files": app_tree["file_count"],
                      "bytes": app_tree["total_bytes"],
                      "categories": list(
                          app_tree.get("by_category", {}))})
        self.verdict("shared_prefs_keys",
                     "proved" if prefs else "none_or_denied",
                     {"files": len(prefs),
                      "key_counts": [p.get("key_count")
                                     for p in prefs]})
        self.verdict("sqlite_schema",
                     "proved" if sqlite["databases"] else
                     "none_or_denied",
                     {"databases": len(sqlite["databases"]),
                      "tables": [d.get("table_count")
                                 for d in sqlite["databases"]]})
        self.verdict("offline_persistence",
                     record["offline_persistence"]["verdict"],
                     record["offline_persistence"])
        return {"access_mode": access["mode"],
                "app_files": app_tree["file_count"],
                "prefs_files": len(prefs),
                "databases": len(sqlite["databases"])}


    # -- aggregates + orchestration ----------------------------------------

    def aggregates(self):
        screens = [s for s in self.report["screens"]
                   if "a11y" in s]
        totals = collections.Counter()
        for screen in screens:
            totals.update(screen["a11y"])
        clickable = totals.get("clickable", 0)
        images = totals.get("images", 0)
        a11y = dict(totals)
        a11y["screens_censused"] = len(screens)
        a11y["clickable_label_coverage"] = (
            round(totals.get("clickable_with_label", 0) / clickable, 3)
            if clickable else None)
        a11y["image_desc_coverage"] = (
            round(totals.get("images_with_desc", 0) / images, 3)
            if images else None)
        a11y["content_desc_coverage"] = (
            round(totals.get("with_content_desc", 0)
                  / totals.get("nodes", 1), 3)
            if totals.get("nodes") else None)
        self.report["accessibility"] = a11y
        self.verdict("accessibility_labels", "censused", a11y)
        ad_screens = [s["label"] for s in screens
                      if s.get("ad_gate", {}).get("present")]
        update_screens = [s["label"] for s in screens
                          if s.get("update_prompt", {}).get("present")]
        self.report["ad_gate_summary"] = {
            "screens_with_ad_gate": ad_screens,
            "count": len(ad_screens),
            "policy": "presence recorded; no ad tap ever issued",
        }
        self.report["update_prompt_summary"] = {
            "screens_with_update_prompt": update_screens,
            "count": len(update_screens),
            "policy": "presence recorded; update never accepted",
        }
        self.verdict("ad_gate_presence",
                     "present" if ad_screens else "absent",
                     {"screens": ad_screens})
        self.verdict("update_prompt_presence",
                     "present" if update_screens else "absent",
                     {"screens": update_screens})
        return {"screens": len(screens), "ad_screens": len(ad_screens),
                "update_screens": len(update_screens)}

    def run_all(self):
        # Fix round 2 ordering: CORE legs first (filters, tabs,
        # favourites, search, playlists, drawer, settings,
        # event-card boundary) under the core deadline; OPTIONAL
        # legs (rotation, PiP playback, persistence, offline) only
        # start before the earlier optional cutoff; storage +
        # aggregates always run. Playlists precedes the long
        # drawer-every-item leg so neither can starve the other:
        # playlists proves drawer opening early, drawer items are
        # individually core-deadline checked.
        self.step("device_facts", self.device_facts)
        self.step("install", self.install)
        self.step("package_info", self.package_info)
        self.step("system_prep", self.prepare_for_cold_launch)
        self.step("cold_launch_home", self.cold_launch_home)
        self.step("filters_refresh", self.explore_filters_refresh,
                  tier="core")
        self.step("favourites_empty", self.explore_favourites_empty,
                  tier="core")
        self.step("sports_categories", self.explore_sports_categories,
                  tier="core")
        self.step("favourites_add_remove",
                  self.explore_favourites_add_remove, tier="core")
        self.step("search", self.explore_search, tier="core")
        self.step("playlists", self.explore_playlists, tier="core")
        self.step("drawer_every_item", self.explore_drawer,
                  tier="core")
        self.step("settings_presence", self.explore_settings_presence,
                  tier="core")
        self.step("event_card_boundary", self.event_card_boundary,
                  tier="core")
        self.step("rotation", self.explore_rotation, tier="optional")
        self.step("legal_playback_pip", self.explore_legal_playback_pip,
                  tier="optional")
        self.step("persistence_restart",
                  self.explore_persistence_restart, tier="optional")
        self.step("offline", self.explore_offline, tier="optional")
        self.step("storage_forensics", self.explore_storage,
                  tier="always")
        self.step("aggregates", self.aggregates, tier="always")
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
    lines = [
        "# Cricfy UI exploration + storage forensics (round 5, slice B)",
        "",
        f"- Package: `{meta.get('package')}`; APK "
        f"`{meta.get('apk', {}).get('name')}` "
        f"({meta.get('apk', {}).get('size_bytes')} B, sha256 prefix "
        f"`{meta.get('apk', {}).get('sha256_prefix16')}`, "
        f"hash gate {meta.get('apk', {}).get('hash_gate')})",
        f"- Emulator: SDK {emu.get('sdk')} (Android "
        f"{emu.get('android_release')}), {emu.get('model')}, "
        f"{emu.get('abi')}; run {meta.get('duration_s')} s",
        "- Shape only: no catalogue playback, no ad clicks, no update "
        "acceptance, legal test HLS (mux.dev) only, event/channel "
        "names counted not listed, raw hierarchy XML never written.",
        "",
        "## Verdicts",
        "",
        "| feature | status |",
        "|---|---|",
    ]
    for feature, entry in report.get("verdicts", {}).items():
        lines.append(f"| {feature} | {entry.get('status')} |")
    lines += ["", "## Steps", "",
              "| step | tier | ok | seconds | elapsed_s |",
              "|---|---|---|---|---|"]
    for entry in report.get("steps", []):
        lines.append(f"| {entry['name']} | {entry.get('tier')} | "
                     f"{entry['ok']} | {entry['duration_s']} | "
                     f"{entry.get('elapsed_s')} |")
    lines += ["", "## Screen inventory (hierarchy text census)", ""]
    for screen in report.get("screens", []):
        controls = screen.get("controls", {})
        lines.append(
            f"- **{screen['label']}** ctx={screen.get('context')} "
            f"top=`{screen.get('top_activity')}` "
            f"title={screen.get('title_known')} "
            f"nodes={screen.get('node_count')} "
            f"clickable={controls.get('clickable')} "
            f"rows={controls.get('row_candidates')} "
            f"edits={controls.get('edit_text')} "
            f"webview={controls.get('webview_present')} "
            f"ad={screen.get('ad_gate', {}).get('present')} "
            f"update={screen.get('update_prompt', {}).get('present')}")
        if screen.get("error"):
            lines.append(f"  - error: {screen['error']}")
        if screen.get("known_labels"):
            lines.append("  - known labels: "
                         + " | ".join(screen["known_labels"][:40]))
        if screen.get("category_examples"):
            lines.append("  - categories: "
                         + " | ".join(screen["category_examples"][:20]))
        lines.append(
            f"  - unknown texts={screen.get('unknown_text_count')} "
            f"unknown descs={screen.get('unknown_desc_count')} "
            f"label categories={screen.get('label_categories')}")
        if screen.get("edit_fields"):
            lines.append(f"  - edit fields: {screen['edit_fields']}")
        if screen.get("switches"):
            lines.append(f"  - switches: {screen['switches']}")
    lines += ["", "## Navigation map", ""]
    for edge in report.get("navigation_map", []):
        lines.append(f"- {edge['from']} -> {edge['to']} "
                     f"[{edge['action']}] found={edge['found']} "
                     f"{edge.get('detail') or ''}")
    lines += ["", "## Health gates / navigation robustness", "",
              "Cheap gates (fix round 2): one capture, at most one "
              "recovery, degraded recorded and leg proceeds; core "
              "legs before optional, storage always.", ""]
    for gate in report.get("health_gates", []):
        final = gate.get("final") or {}
        lines.append(
            f"- {gate.get('label')}: healthy={gate.get('healthy')} "
            f"degraded={gate.get('degraded')} "
            f"actions={gate.get('actions')} "
            f"dumps={gate.get('dumps')} "
            f"launches={gate.get('launches')} "
            f"duration_s={gate.get('duration_s')} "
            f"check_only={gate.get('check_only')} "
            f"skip_reason={gate.get('recovery_skipped_reason')} "
            f"final nodes={final.get('node_count')} "
            f"app_nodes={final.get('app_node_count')} "
            f"reasons={final.get('reasons')} "
            f"quality={final.get('quality_notes')}")
    for attempt in report.get("drawer_open_attempts", []):
        lines.append(
            f"- drawer open ({attempt.get('screen_label')}): "
            f"method={attempt.get('method')} "
            f"duration_s={attempt.get('duration_s')} "
            f"budget_exceeded={attempt.get('budget_exceeded')} "
            f"strategies="
            f"{[(a.get('strategy'), a.get('verified')) for a in attempt.get('attempts', [])]}")
    if report.get("event_filter_census_shape"):
        lines.append(
            "- event filter census shape (safe labels only): "
            f"{report['event_filter_census_shape']}")
    lines.append(f"- event filters: {report.get('event_filters')}")
    lines.append(f"- search field: "
                 f"{(report.get('search') or {}).get('field_kind')} "
                 f"typed={(report.get('search') or {}).get('typed')}")
    lines.append(f"- rotation: {report.get('rotation')}")
    drawer = report.get("drawer", {})
    lines += ["", "## Drawer items", "",
              f"Strategy: {drawer.get('drawer_strategy')}; "
              f"enumerated: {[i.get('label') for i in drawer.get('items_enumerated', [])]}"]
    for result in drawer.get("item_results", []):
        lines.append(f"- {result.get('label')}: tapped="
                     f"{result.get('tapped')} top="
                     f"`{result.get('resulting_top_activity')}` "
                     f"boundary={result.get('boundary')}")
    playlists = report.get("playlists", {})
    lines += ["", "## Playlists", "",
              f"Reachable: {playlists.get('reachable')}; "
              f"route: {playlists.get('route')}"]
    for kind in ("m3u_url", "manual_stream", "xtream_form",
                 "file_option"):
        branch = playlists.get(kind, {})
        lines.append(f"- {kind}: fields={branch.get('fields')} "
                     f"submitted={branch.get('submitted')} "
                     f"legal visible={branch.get('legal_name_visible')} "
                     f"still on form={branch.get('still_on_form')}")
    storage = report.get("storage", {})
    app_data = storage.get("app_data", {})
    lines += ["", "## Storage forensics (shape only)", "",
              f"- Access mode: "
              f"{storage.get('access', {}).get('mode')}",
              f"- App data: {app_data.get('file_count')} files, "
              f"{app_data.get('total_bytes')} B, categories "
              f"{app_data.get('by_category')}",
              f"- External data: "
              f"{storage.get('external_data', {}).get('file_count')} "
              f"files",
              f"- Cache shape: {storage.get('cache_shape')}"]
    for prefs in storage.get("shared_prefs", []):
        lines.append(f"- SharedPrefs `{prefs.get('file')}` "
                     f"({prefs.get('bytes')} B): keys "
                     f"{prefs.get('keys')} types "
                     f"{prefs.get('value_types')}")
    for db in storage.get("sqlite", {}).get("databases", []):
        lines.append(f"- SQLite `{db.get('file')}` ({db.get('bytes')} "
                     f"B, {db.get('schema_method')}): "
                     f"{db.get('schema')}")
    lines += [f"- Offline persistence: "
              f"{storage.get('offline_persistence')}",
              "", "## Accessibility census", "",
              f"{report.get('accessibility')}",
              "", "## Residual scan (final)", "",
              f"{report.get('residual_final')}",
              f"Dropped fields: {report.get('residual_dropped_fields')}",
              ""]
    return "\n".join(lines) + "\n"


def hash_gate(apk_path):
    """Exact round-4 workflow values. Returns (ok, record); the
    record carries size + digest prefix only, never the full digest
    (long-hex redaction would eat it anyway)."""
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
    record.update({
        "name": apk_path.name, "size_bytes": size,
        "sha256_prefix16": sha[:16],
        "size_match": size == EXPECTED_APK_SIZE,
        "sha256_match": sha == EXPECTED_APK_SHA256,
    })
    record["ok"] = record["size_match"] and record["sha256_match"]
    record["hash_gate"] = "pass" if record["ok"] else "FAIL"
    return record["ok"], record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", required=True)
    parser.add_argument("--out-dir", default="out")
    parser.add_argument("--package", default=DEFAULT_PACKAGE)
    parser.add_argument("--serial", default=None,
                        help="adb serial (default: only device)")
    args = parser.parse_args(argv)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ok, gate = hash_gate(Path(args.apk))
    if not ok:
        report = {
            "meta": {"tool": "re/ui5.py (round 5 slice B)",
                     "package": args.package,
                     "started_utc": utc_now(), "apk": gate},
            "verdicts": {"hash_gate": {"status": "FAIL",
                                       "evidence": gate}},
            "steps": [], "screens": [], "navigation_map": [],
        }
        report = redact_obj(report)
        report["residual_final"] = residual_scan(report)
        (out_dir / "ui5.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8")
        (out_dir / "ui5.md").write_text(
            "# Cricfy UI exploration (round 5, slice B)\n\n"
            "Hash gate FAIL: APK does not match the round-4 workflow "
            "size/SHA-256. Nothing was installed or run. See "
            "ui5.json.\n", encoding="utf-8")
        print("::error::ui5: APK hash gate failed", file=sys.stderr)
        return 3

    runner = Runner(Path(args.apk), out_dir, args.package, args.serial)
    runner.report["meta"]["apk"] = gate
    report = runner.run_all()

    report = redact_obj(report)
    scan = residual_scan(report)
    dropped = []
    if scan["total"] > 0:
        # Drop every label/name-bearing field, keep counts/shape.
        for screen in report.get("screens", []):
            for key in ("known_labels", "category_examples",
                        "resource_id_tails", "edit_fields",
                        "switches"):
                if screen.get(key):
                    screen[key] = []
            dropped.append(f"screens[{screen.get('label')}].labels")
        storage = report.get("storage", {})
        for prefs in storage.get("shared_prefs", []):
            prefs["keys"] = []
        for db in storage.get("sqlite", {}).get("databases", []):
            db["schema"] = []
        for tree_key in ("app_data", "external_data"):
            tree = storage.get(tree_key, {})
            tree["sample_files"] = []
        dropped.append("storage.names")
        report = redact_obj(report)
        scan = residual_scan(report)
    report["residual_final"] = scan
    report["residual_dropped_fields"] = dropped

    (out_dir / "ui5.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8")
    md = redact_text(render_md(report))
    if residual_scan(md)["total"] > 0:
        md = ("# Cricfy UI exploration (round 5, slice B)\n\n"
              "Markdown dropped: residual secret-shaped content after "
              "redaction. See ui5.json headline fields.\n")
    (out_dir / "ui5.md").write_text(md, encoding="utf-8")
    print(f"ui5: wrote {out_dir / 'ui5.json'} and "
          f"{out_dir / 'ui5.md'} "
          f"(screens={len(report.get('screens', []))}, "
          f"verdicts={len(report.get('verdicts', {}))}, "
          f"residual_total={scan['total']})", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
