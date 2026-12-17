#!/usr/bin/env python3
"""Dynamic shape census (round 5, slice A) for the Cricfy TV APK. CI only.

Round 4 spawned the app under Frida and timed out at 21 s, with
anti-instrumentation vs emulator friction undistinguished, and fell
back to a logcat census: no crypto/network API census was obtained.
Round 5 changes the route, not the boundary.

Fix round (CI 50059339312): frida-server started and enumerated,
then died on the control attach (ServerNotRunningError); the app
launched (am start -W 3709 ms) and died ~2 s into settle, after
which activity/input/window services were gone ("Can't find
service") for the immediate attempt and every fallback (monkey
rc 252/253), yet a later leg in the same boot launched the app
fine (3237 ms). So: no frida-server process exists while the app
launches/settles (started fresh, per attempt, only at attach
time); the control attach runs on its own fresh server instance
and is retried once on a different server start mode if the
server dies on attach; server start modes rotate
(daemonize / nohup-loopback / nohup-default / nohup-all) and a
mode that dies on attach is never reused; every launch is
preceded by a bounded wait-for-system-services recovery loop
(`service check activity/window/input`, which talks to
servicemanager and works while system_server is down); monkey
runs only when am start fails AND services are alive; fallbacks
each wait for service recovery independently, so a transient
system_server restart no longer burns every remaining technique.
Server/app death shape is captured as logcat/dmesg category
counts only.

  1. ATTACH-after-launch instead of spawn. The app is launched
     normally (launcher intent via am, monkey fallback), then Frida
     attaches by pid. Two windows are tried, each a fresh launch:
       a. after-splash: settle ~20 s on home, then attach;
       b. immediate: attach as soon as the pid appears.
     A control attach to a benign `sleep` process runs first, so a
     server/attach-mechanics failure is distinguishable from an
     app-specific refusal. Every Frida call that can block (device
     connect, enumerate, attach, script load, RPC) runs in a daemon
     thread with a hard join timeout; a wedged call yields a
     `*_timeout` verdict, never a hung leg.
  2. Fallbacks only if no attach attempt produced a census:
     ART method tracing (am profile start/stop; trace size +
     method-name census parsed on host, trace deleted, never
     uploaded), strace summary census (-c: syscall names + counts,
     no paths), simpleperf stat shape. Perfetto is an availability
     probe only. strace/simpleperf/perfetto availability probes run
     regardless (they do not touch the app); their censuses do not.
  3. Logcat census + redacted logcat text, UI hierarchy SHAPE
     (class/resource-id census, text presence/length buckets; raw
     XML and UI text never written), dumpsys gfxinfo/meminfo numbers.

Session flow: hash-gated install, launch, settle on home, census
window, force-stop. No catalogue/event/ad clicks, no stream
playback, no screenshots.

Outputs in --out-dir:
  dynamic5.json                  verdicts + census + step record
  dynamic5.md                    human summary of the same
  dynamic5-logcat-redacted.txt   redacted, capped logcat (or a
                                 dropped-stream placeholder)
  dynamic5-hierarchy-shape.txt   hierarchy shape census text

HARD BOUNDARY: shape only. Crypto algorithm names/counts and
input/output LENGTHS; network counts, methods, status-code classes
and byte volumes (no hosts/URLs); JNI verifier d/e/f call counts,
argument lengths and return shape; file/SharedPrefs/SQLite access
shape (categories/sizes; SharedPreferences key names only, values
never); player/Media3 event shape. No keys, plaintext, URLs, tokens
or hostnames are ever emitted. No TLS interception, no pinning
defeat, no anti-tamper bypass, no repackaging.

Redaction: re/redact4.py gates EVERY output. JSON/MD/text are
redacted, residual-scanned, and any leaf/stream still failing is
dropped (path/count recorded). If redact4.py cannot be imported the
gate degrades to a strict local scan and text streams are dropped;
that degradation is recorded in the output, never silent.

Exit codes: 0 whenever evidence was produced, even if Frida and all
fallbacks failed (verdicts are inside the JSON). Nonzero (2) only
when the APK hash gate fails (missing APK, size or SHA-256
mismatch against the pinned round-4 values, overridable by flag).

Pinned Frida route (coordinator wires the workflow):
  frida-server asset  frida-server-16.7.19-android-x86_64.xz
                      (SHA-256 recorded by the workflow and
                      re-recorded here as a 16-hex prefix)
  pip                 frida==16.7.19 (client and server versions
                      must match exactly; 16.x bundles the Java
                      bridge Frida 17 removed from GumJS)
Stdlib only, plus the workflow-installed frida package.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

EXPECTED_FRIDA_VERSION = "16.7.19"
# APK hash gate values pinned in .github/workflows/re4.yml (v7.5/54).
EXPECTED_APK_SIZE = 20168036
EXPECTED_APK_SHA256 = (
    "43293f09dcd1a7090b9469305f90b46944fffaf440329c1b9e7876698b31b8ba")
DEFAULT_PACKAGE = "app.cricfy.tv"
# Basename <= 15 chars: kernel comm truncation breaks `pidof` beyond
# that (round-4 lesson). Path and pidof derive from this constant.
REMOTE_SERVER_NAME = "frida-census"
REMOTE_SERVER_PATH = f"/data/local/tmp/{REMOTE_SERVER_NAME}"
REMOTE_TRACE_PATH = "/data/local/tmp/dynamic5.trace"
REMOTE_HIERARCHY_PATH = "/sdcard/dynamic5_dump.xml"
MAX_LOGCAT_TEXT_LINES = 2000
MAX_LOGCAT_TEXT_BYTES = 512 * 1024
MAX_TRACE_PULL_BYTES = 20 * 1024 * 1024
MAX_HIERARCHY_BYTES = 2 * 1024 * 1024

# --------------------------------------------------------------------------
# Redaction gate: re/redact4.py must gate every output. A strict local
# scan runs in union (this slice forbids hosts outright); if redact4
# is unimportable, the local scan is the only gate and text streams
# are dropped outright. Residual counts are reported either way.
# --------------------------------------------------------------------------

_LOCAL_URL_RE = re.compile(r"https?://[^\s\"'<>\)\]\}]+")
_LOCAL_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_LOCAL_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b")
_LOCAL_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{8,}")
_LOCAL_TOKEN_ASSIGN_RE = re.compile(
    r"(?i)\b(token|secret|password|passwd|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|client[_-]?secret|auth|cookie|session)\b\s*[:=]\s*[^\s\"',;]{4,}")
_LOCAL_LONG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{40,}\b")
_LOCAL_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")


def _local_residual_counts(text):
    counts = {
        "local_url": len(_LOCAL_URL_RE.findall(text)),
        "local_email": len(_LOCAL_EMAIL_RE.findall(text)),
        "local_jwt": len(_LOCAL_JWT_RE.findall(text)),
        "local_bearer": len(_LOCAL_BEARER_RE.findall(text)),
        "local_token_assignment": len(_LOCAL_TOKEN_ASSIGN_RE.findall(text)),
        "local_long_hex": len(_LOCAL_LONG_HEX_RE.findall(text)),
        "local_ipv4": len(_LOCAL_IPV4_RE.findall(text)),
    }
    counts["total"] = sum(counts.values())
    return counts


class RedactionGate:
    def __init__(self):
        self.source = "local-fallback-only"
        self.import_error = None
        self._module = None
        try:
            import redact4  # noqa: PLC0415  (same directory, required)
            if callable(getattr(redact4, "redact_text", None)) and \
                    callable(getattr(redact4, "redact_obj", None)) and \
                    callable(getattr(redact4, "residual_scan", None)):
                self._module = redact4
                self.source = "re/redact4.py (+strict local union scan)"
            else:
                self.import_error = "redact4 present but API surface incomplete"
        except Exception as exc:
            self.import_error = type(exc).__name__

    @property
    def available(self):
        return self._module is not None

    def redact_text(self, text):
        if not isinstance(text, str):
            text = str(text)
        if self._module is not None:
            try:
                return str(self._module.redact_text(text))
            except Exception:
                pass
        # Degraded path: blank anything secret-shaped wholesale.
        text = _LOCAL_URL_RE.sub("{redacted-url}", text)
        text = _LOCAL_EMAIL_RE.sub("{redacted-email}", text)
        text = _LOCAL_JWT_RE.sub("{redacted-jwt}", text)
        text = _LOCAL_BEARER_RE.sub("Bearer {redacted}", text)
        text = _LOCAL_TOKEN_ASSIGN_RE.sub(
            lambda m: f"{m.group(1)}={{redacted}}", text)
        text = _LOCAL_LONG_HEX_RE.sub("{redacted-hex}", text)
        return _LOCAL_IPV4_RE.sub("{ip}", text)

    def redact_obj(self, obj):
        if self._module is not None:
            try:
                return self._module.redact_obj(obj)
            except Exception:
                pass
        return json.loads(self.redact_text(
            json.dumps(obj, ensure_ascii=False, default=str)))

    def residual_counts(self, obj):
        """Union residual counts for text or a JSON-able object."""
        text = obj if isinstance(obj, str) else json.dumps(
            obj, ensure_ascii=False, default=str)
        counts = {}
        if self._module is not None:
            try:
                found = self._module.residual_scan(text)
                if isinstance(found, dict):
                    for key, value in found.items():
                        if key != "total" and isinstance(value, (int, float)):
                            counts[f"redact4:{key}"] = int(value)
            except Exception:
                counts["redact4:scan_error"] = 1
        for key, value in _local_residual_counts(text).items():
            if key != "total":
                counts[key] = value
        counts["total"] = sum(counts.values())
        return counts

    def prune(self, obj, path="", dropped=None):
        """Drop any leaf failing the residual scan; recurse so one
        bad leaf does not nuke a section. Returns (obj, dropped)."""
        if dropped is None:
            dropped = []
        if self.residual_counts(obj)["total"] == 0:
            return obj, dropped
        if isinstance(obj, dict):
            kept = {}
            for key, value in obj.items():
                child = f"{path}.{key}" if path else str(key)
                if self.residual_counts(key)["total"] > 0:
                    dropped.append(child + " (key)")
                    continue
                if self.residual_counts(value)["total"] == 0:
                    kept[key] = value
                elif isinstance(value, (dict, list)):
                    kept[key], _ = self.prune(value, child, dropped)
                else:
                    dropped.append(child)
            return kept, dropped
        if isinstance(obj, list):
            kept = []
            for index, value in enumerate(obj):
                child = f"{path}[{index}]"
                if self.residual_counts(value)["total"] == 0:
                    kept.append(value)
                elif isinstance(value, (dict, list)):
                    pruned, _ = self.prune(value, child, dropped)
                    kept.append(pruned)
                else:
                    dropped.append(child)
            return kept, dropped
        dropped.append(path or "(root)")
        return None, dropped

    def gate_text_stream(self, text, label):
        """Redact a text stream; drop it if residue remains or the
        redact4 gate is unavailable. Returns (text, record)."""
        if not self.available:
            return (f"# {label} dropped: redact4.py unavailable "
                    f"({self.import_error}); stream cannot be assured\n",
                    {"stream": label, "dropped": True,
                     "reason": "redact4 unavailable",
                     "residual_counts": None})
        redacted = self.redact_text(text)
        counts = self.residual_counts(redacted)
        if counts["total"] > 0:
            return (f"# {label} dropped: residual scan failed after "
                    f"redaction (total={counts['total']}); counts only "
                    f"in dynamic5.json\n",
                    {"stream": label, "dropped": True,
                     "reason": "residual scan failed",
                     "residual_counts": counts})
        return redacted, {"stream": label, "dropped": False,
                          "reason": None, "residual_counts": counts}


GATE = RedactionGate()


def redact_text(text):
    return GATE.redact_text(text)


def sha256_prefix16(data_or_path):
    """First 16 hex chars of SHA-256. redact4 redacts hex >= 32 with
    no digest exception, so full digests never enter outputs; the
    workflow records full hashes."""
    digest = hashlib.sha256()
    if isinstance(data_or_path, (bytes, bytearray)):
        digest.update(bytes(data_or_path))
    else:
        with open(data_or_path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    return digest.hexdigest()[:16]


# --------------------------------------------------------------------------
# Step + technique-verdict recording, subprocess plumbing. Raw
# stdout/stderr are never emitted: records carry return codes, byte
# counts and parsed facts only.
# --------------------------------------------------------------------------


class Steps:
    def __init__(self):
        self.records = []

    def add(self, step, ok, seconds, detail=None, error=None):
        record = {"step": step, "ok": bool(ok),
                  "seconds": round(seconds, 2)}
        if detail is not None:
            record["detail"] = detail
        if error:
            record["error"] = redact_text(str(error))[:500]
        self.records.append(record)
        return record


class Techniques:
    """One honest verdict per technique, in ladder order."""

    def __init__(self):
        self.records = []

    def add(self, technique, verdict, seconds, detail=None):
        record = {"technique": technique, "verdict": verdict,
                  "seconds": round(seconds, 2)}
        if detail:
            record["detail"] = detail
        self.records.append(record)
        return record


def run_cmd(argv, timeout=60):
    """(returncode_or_None, stdout, stderr, seconds, error).
    Callers parse facts out of stdout; it is never written raw."""
    started = time.time()
    try:
        proc = subprocess.run(
            argv, timeout=timeout, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, errors="replace")
        return (proc.returncode, proc.stdout or "", proc.stderr or "",
                time.time() - started, None)
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", "replace") if isinstance(
            exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", "replace") if isinstance(
            exc.stderr, bytes) else (exc.stderr or "")
        return None, out, err, time.time() - started, \
            f"timeout after {timeout}s"
    except OSError as exc:
        return None, "", "", time.time() - started, repr(exc)


def call_with_timeout(fn, timeout):
    """Run a potentially wedging call (Frida attach/load/RPC) in a
    daemon thread. Returns (status, value, seconds) where status is
    'ok', 'timeout', or 'error:<ExceptionClass>'. The wedged thread,
    if any, is abandoned; the caller records the verdict and moves
    on. Exception messages are never returned (they can embed
    process/host details); class name only."""
    box = {}

    def target():
        try:
            box["value"] = fn()
        except Exception as exc:  # noqa: BLE001 - verdict, not crash
            box["error"] = type(exc).__name__

    started = time.time()
    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(timeout=timeout)
    seconds = time.time() - started
    if thread.is_alive():
        return "timeout", None, seconds
    if "error" in box:
        return f"error:{box['error']}", None, seconds
    return "ok", box.get("value"), seconds


class Adb:
    def __init__(self, adb_path, serial, steps):
        self.adb = adb_path
        self.serial = serial  # internal only; never emitted
        self.steps = steps

    def argv(self, *args):
        base = [self.adb]
        if self.serial:
            base += ["-s", self.serial]
        return base + list(args)

    def run(self, step, args, timeout=60, detail_fn=None):
        rc, out, err, seconds, error = run_cmd(self.argv(*args), timeout)
        detail = {"returncode": rc, "stdout_bytes": len(out),
                  "stderr_bytes": len(err)}
        if detail_fn is not None:
            try:
                detail.update(detail_fn(out, err, rc) or {})
            except Exception as exc:
                detail["detail_parse_error"] = type(exc).__name__
        ok = rc == 0 and error is None
        self.steps.add(step, ok, seconds, detail,
                       error or (err.strip().splitlines() or [None])[0]
                       if not ok else None)
        return rc, out, err

    def shell(self, step, command, timeout=60, detail_fn=None):
        return self.run(step, ["shell", command], timeout, detail_fn)

    def prop(self, name):
        rc, out, _err = self.shell(
            f"getprop {name}", f"getprop {name}", timeout=20,
            detail_fn=lambda o, e, r: {
                "value": o.strip()[:96]
                if re.fullmatch(r"[A-Za-z0-9_.\-,]{0,96}", o.strip())
                else "(other)"})
        value = out.strip() if rc == 0 else ""
        return value[:96] if re.fullmatch(
            r"[A-Za-z0-9_.\-,]{0,96}", value) else ""

    def pidof(self, name):
        rc, out, _err, _seconds, _error = run_cmd(
            self.argv("shell", f"pidof {name}"), timeout=20)
        if rc != 0:
            return None
        match = re.search(r"\b(\d+)\b", out)
        return int(match.group(1)) if match else None

    def wait_pid(self, package, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            pid = self.pidof(package)
            if pid is not None:
                return pid
            time.sleep(0.5)
        return None


def find_adb(explicit):
    candidates = []
    if explicit:
        candidates.append(explicit)
    if os.environ.get("ADB"):
        candidates.append(os.environ["ADB"])
    found = shutil.which("adb")
    if found:
        candidates.append(found)
    for root in (os.environ.get("ANDROID_HOME"),
                 os.environ.get("ANDROID_SDK_ROOT")):
        if root:
            candidates.append(str(Path(root) / "platform-tools" / "adb"))
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return candidate
    return candidates[0] if candidates else None


# --------------------------------------------------------------------------
# APK hash gate (the only nonzero-exit path), environment, install
# --------------------------------------------------------------------------


def apk_hash_gate(args, report, steps):
    """True when the APK matches pinned size + SHA-256 exactly."""
    started = time.time()
    apk = Path(args.apk) if args.apk else None
    gate = {"expected_size": args.expected_size,
            "expected_sha256_prefix16": args.expected_sha256[:16],
            "apk_supplied": apk is not None}
    report["apk_hash_gate"] = gate
    if apk is None or not apk.is_file():
        gate["verdict"] = "failed_apk_missing"
        steps.add("apk hash gate", False, time.time() - started,
                  gate, "APK missing")
        return False
    size = apk.stat().st_size
    digest = hashlib.sha256()
    with open(apk, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    actual_sha = digest.hexdigest()
    gate.update({
        "basename": apk.name,
        "actual_size": size,
        "actual_sha256_prefix16": actual_sha[:16],
        "size_match": size == args.expected_size,
        "sha256_match": actual_sha == args.expected_sha256.lower(),
    })
    gate["verdict"] = "ok" if gate["size_match"] and \
        gate["sha256_match"] else "failed_mismatch"
    steps.add("apk hash gate", gate["verdict"] == "ok",
              time.time() - started, dict(gate))
    report["apk"] = {"basename": apk.name, "size": size,
                     "sha256_prefix16": actual_sha[:16]}
    return gate["verdict"] == "ok"


def probe_environment(adb, steps, report):
    env = report["environment"]
    if not adb.adb:
        steps.add("locate adb", False, 0, error="adb not found")
        env["adb_found"] = False
        return False
    env["adb_found"] = True
    rc, out, _err, seconds, error = run_cmd([adb.adb, "devices"],
                                            timeout=30)
    devices = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2:
            devices.append((parts[0], parts[1]))
    states = Counter(state for _serial, state in devices)
    env["device_count"] = len(devices)
    env["device_states"] = dict(states)
    steps.add("adb devices", rc == 0, seconds,
              {"device_count": len(devices), "states": dict(states)},
              error)
    ready = [serial for serial, state in devices if state == "device"]
    if not adb.serial and ready:
        adb.serial = ready[0]
    if not ready:
        env["device_ready"] = False
        return False
    env["device_ready"] = True
    adb.run("adb wait-for-device", ["wait-for-device"], timeout=60)
    env["abi"] = adb.prop("ro.product.cpu.abi")
    env["abi_list"] = adb.prop("ro.product.cpu.abilist")
    env["sdk"] = adb.prop("ro.build.version.sdk")
    env["android_release"] = adb.prop("ro.build.version.release")
    env["build_type"] = adb.prop("ro.build.type")
    env["build_tags"] = adb.prop("ro.build.tags")

    # adb root: works on google_apis/userdebug, refused on
    # google_apis_playstore/user. frida-server needs root to attach.
    rc, out, err, seconds, error = run_cmd(adb.argv("root"), timeout=60)
    reply = (out + err).strip()
    env["adb_root_reply_category"] = (
        "restarting-as-root" if "restarting adbd as root" in reply else
        "already-root" if "already running as root" in reply else
        "refused" if "cannot run as root" in reply else "other")
    steps.add("adb root", rc == 0, seconds,
              {"reply_category": env["adb_root_reply_category"]}, error)
    adb.run("adb wait-for-device after root", ["wait-for-device"],
            timeout=60)
    _rc, out, _err = adb.shell(
        "adb shell id", "id", timeout=20,
        detail_fn=lambda o, e, r: {
            "uid": (re.search(r"uid=(\d+)", o) or [None, None])[1]})
    uid_match = re.search(r"uid=(\d+)", out)
    env["shell_uid"] = int(uid_match.group(1)) if uid_match else None
    env["adb_root_ok"] = env["shell_uid"] == 0
    return True


def ensure_installed(adb, steps, args, report):
    package = args.package
    _rc, out, _err = adb.shell(
        "pm path (pre-install)", f"pm path {package}", timeout=30,
        detail_fn=lambda o, e, r: {"installed": bool(o.strip())})
    report["environment"]["package_installed_before"] = bool(out.strip())

    def install_detail(out_text, err_text, _rc_value):
        failure = re.search(r"INSTALL_FAILED_[A-Z_]+", out_text + err_text)
        return {"success": "Success" in out_text,
                "failure_code": failure.group(0) if failure else None}

    rc, out, err = adb.run(
        "adb install", ["install", "-r", str(args.apk)], timeout=300,
        detail_fn=install_detail)
    report["environment"]["install_ok"] = "Success" in out
    if "Success" not in out:
        failure = re.search(r"INSTALL_FAILED_[A-Z_]+", out + err)
        report["environment"]["install_failure_code"] = (
            failure.group(0) if failure else None)
    _rc, out, _err = adb.shell(
        "pm path (post-install)", f"pm path {package}", timeout=30,
        detail_fn=lambda o, e, r: {"installed": bool(o.strip())})
    installed = bool(out.strip())
    report["environment"]["package_installed"] = installed
    if installed:
        _rc, dump, _e = adb.shell(
            "dumpsys package (version)", f"dumpsys package {package}",
            timeout=60)
        version_name = re.search(r"versionName=([A-Za-z0-9_.\-]+)", dump)
        version_code = re.search(r"versionCode=(\d+)", dump)
        report["environment"]["package_version_name"] = (
            version_name.group(1) if version_name else None)
        report["environment"]["package_version_code"] = (
            int(version_code.group(1)) if version_code else None)
    return installed


# --------------------------------------------------------------------------
# System-service health. CI 50059339312: after the app died ~2 s
# into settle, activity/input/window were gone ("Can't find
# service") and every later attempt/fallback burned itself against
# dead services (monkey rc 252/253); a later leg in the same boot
# launched fine, i.e. system_server restarted and recovered.
# `service check` talks to servicemanager directly, so it answers
# truthfully while system_server itself is down -- unlike am/input/
# wm/monkey, which need the very services that vanished.
# --------------------------------------------------------------------------

SERVICE_NAMES = ("activity", "window", "input")


def service_state(adb):
    """{name: True/False/None} from `service check <name>`; None
    when the probe itself failed. No step spam: callers record."""
    state = {}
    for name in SERVICE_NAMES:
        rc, out, _err, _secs, _error = run_cmd(
            adb.argv("shell", f"service check {name}"), timeout=20)
        text = out.strip().lower()
        if rc != 0 or not text:
            state[name] = None
        elif "not found" in text:
            state[name] = False
        elif "found" in text:
            state[name] = True
        else:
            state[name] = None
    return state


def services_alive(state):
    return all(state.get(name) is True for name in SERVICE_NAMES)


def wait_for_services(adb, steps, label, timeout=90, deadline=None,
                      records=None):
    """Bounded recovery loop before any launch. Returns True when
    activity+window+input are all found. One step + one record per
    wait, however many polls it took. Never waits past the soft
    deadline (minus a small reserve so verdicts still get written).
    """
    started = time.time()
    budget = max(0, min(timeout, 180))
    if deadline is not None:
        budget = min(budget, max(0, deadline - time.time() - 20))
    initial = service_state(adb)
    state = initial
    polls = 1
    while not services_alive(state) and time.time() - started < budget:
        time.sleep(3)
        state = service_state(adb)
        polls += 1
    alive = services_alive(state)
    record = {
        "label": label,
        "alive": alive,
        "already_alive": services_alive(initial),
        "recovered": alive and not services_alive(initial),
        "initial": initial,
        "final": state,
        "polls": polls,
        "waited_seconds": round(time.time() - started, 1),
        "budget_seconds": round(budget, 1),
    }
    if records is not None:
        records.append(record)
    steps.add(f"wait-for-services ({label})", alive,
              time.time() - started,
              {"already_alive": record["already_alive"],
               "recovered": record["recovered"],
               "polls": polls, "final": state})
    return alive


def wake_device(adb, services_ok=None):
    """input/wm need the input/window services; firing them at dead
    services only adds noise (and monkey-shaped failures)."""
    if services_ok is None:
        services_ok = services_alive(service_state(adb))
    if not services_ok:
        adb.steps.add("wake device", False, 0,
                      {"skipped": "system services down"})
        return False
    adb.shell("wake keyevent", "input keyevent KEYCODE_WAKEUP", timeout=20)
    adb.shell("dismiss keyguard", "wm dismiss-keyguard", timeout=20)
    return True


def force_stop(adb, package, services_ok=None):
    if services_ok is None:
        services_ok = service_state(adb).get("activity") is True
    if not services_ok:
        adb.steps.add("am force-stop", False, 0,
                      {"skipped": "activity service down"})
        return False
    adb.shell("am force-stop", f"am force-stop {package}", timeout=30)
    return True


def resolve_launcher(adb, package):
    _rc, out, _err = adb.shell(
        "resolve launcher activity",
        "cmd package resolve-activity --brief "
        "-a android.intent.action.MAIN "
        f"-c android.intent.category.LAUNCHER {package}",
        timeout=30)
    component = None
    for line in out.splitlines():
        line = line.strip()
        if "/" in line and " " not in line:
            component = line
    if component and component.startswith(package + "/"):
        activity = component.split("/", 1)[1]
        if activity.startswith("."):
            activity = package + activity
        if re.fullmatch(r"[A-Za-z0-9_.$]+", activity):
            return component, activity
    return None, None


def _launch_error_category(out, err):
    text = (out + "\n" + err).lower()
    if "can't find service" in text or "cant find service" in text \
            or "cannot find service" in text:
        return "services_down"
    if "error" in text or "exception" in text:
        return "am_error"
    return None


def launch_app(adb, package, component):
    """Normal launcher launch only. No taps, no deep links.
    Returns (launched, method, total_time_ms, detail). Monkey is a
    fallback ONLY when am start fails AND system services are
    alive: monkey itself needs activity/input, and against dead
    services it just returns rc 252/253 (CI 50059339312) while
    telling us nothing about the app."""
    detail = {"am_attempted": component is not None,
              "am_error_category": None,
              "monkey_attempted": False,
              "monkey_skipped_reason": None,
              "monkey_rc": None,
              "services_alive_before_monkey": None}
    if component:
        rc, out, err = adb.shell(
            "am start -W", f"am start -W -n {component}", timeout=60,
            detail_fn=lambda o, e, r: {
                "status_complete": "Status: ok" in o or "Complete" in o,
                "error_category": _launch_error_category(o, e),
                "total_time_ms": (re.search(r"TotalTime:\s*(\d+)", o)
                                  or [None, None])[1]})
        total = re.search(r"TotalTime:\s*(\d+)", out)
        detail["am_rc"] = rc
        detail["am_error_category"] = _launch_error_category(out, err)
        if rc == 0 and "Error" not in out and \
                detail["am_error_category"] is None:
            return True, "am start -W", \
                int(total.group(1)) if total else None, detail
    state = service_state(adb)
    detail["services_alive_before_monkey"] = services_alive(state)
    detail["services_before_monkey"] = state
    if not detail["services_alive_before_monkey"]:
        detail["monkey_skipped_reason"] = "system services down"
        adb.steps.add("monkey launch", False, 0,
                      {"skipped": "system services down",
                       "services": state})
        return False, "none_services_down", None, detail
    detail["monkey_attempted"] = True
    rc, _out, _err = adb.shell(
        "monkey launch",
        f"monkey -p {package} -c android.intent.category.LAUNCHER 1",
        timeout=60)
    detail["monkey_rc"] = rc
    return rc == 0, "monkey", None, detail


def settle(adb, package, seconds):
    """Wait on home, polling liveness. Returns
    (alive, died_after_seconds, services_alive_at_death). The third
    value discriminates app self-exit (services alive) from a
    system_server collapse taking the app with it (services gone),
    which is exactly the ambiguity CI 50059339312 left behind."""
    started = time.time()
    while time.time() - started < seconds:
        time.sleep(min(2.0, max(0.1, seconds - (time.time() - started))))
        if adb.pidof(package) is None:
            return False, round(time.time() - started, 1), \
                services_alive(service_state(adb))
    alive = adb.pidof(package) is not None
    return alive, None, (None if alive else
                         services_alive(service_state(adb)))


def dumpsys_shape(adb, package):
    shape = {}
    if not services_alive(service_state(adb)):
        return {"verdict": "unavailable_services_down"}
    _rc, out, _err = adb.shell(
        "dumpsys gfxinfo", f"dumpsys gfxinfo {package}", timeout=60)
    gfx = {}
    for label, pattern in (
            ("total_frames", r"Total frames rendered:\s*(\d+)"),
            ("janky_frames", r"Janky frames:\s*(\d+)"),
            ("p50_ms", r"50th percentile:\s*(\d+)ms"),
            ("p90_ms", r"90th percentile:\s*(\d+)ms"),
            ("p95_ms", r"95th percentile:\s*(\d+)ms"),
            ("p99_ms", r"99th percentile:\s*(\d+)ms")):
        match = re.search(pattern, out)
        if match:
            gfx[label] = int(match.group(1))
    if gfx:
        shape["gfxinfo"] = gfx
    _rc, out, _err = adb.shell(
        "dumpsys meminfo", f"dumpsys meminfo {package}", timeout=60)
    mem = {}
    for label, pattern in (
            ("total_pss_kb", r"TOTAL PSS:\s*(\d+)"),
            ("total_rss_kb", r"TOTAL RSS:\s*(\d+)"),
            ("java_heap_pss_kb", r"Java Heap:\s*(\d+)"),
            ("native_heap_pss_kb", r"Native Heap:\s*(\d+)"),
            ("code_pss_kb", r"Code:\s*(\d+)"),
            ("graphics_pss_kb", r"Graphics:\s*(\d+)")):
        match = re.search(pattern, out)
        if match:
            mem[label] = int(match.group(1))
    if mem:
        shape["meminfo"] = mem
    return shape


# --------------------------------------------------------------------------
# Frida: server bring-up, control attach, attach-after-launch attempts
# --------------------------------------------------------------------------


def stop_frida_server(adb, steps, quiet=False):
    """Kill any server instance and wait until it is actually gone,
    so the next launch/attach never races a dying server (or a
    zombie holding the listen port)."""
    pid = adb.pidof(REMOTE_SERVER_NAME)
    if not pid:
        if not quiet:
            steps.add("frida-server kill", True, 0,
                      {"pid_present": False})
        return True
    adb.shell("frida-server kill", f"kill {pid}", timeout=20)
    deadline = time.time() + 5
    while time.time() < deadline and adb.pidof(REMOTE_SERVER_NAME):
        time.sleep(0.5)
    if adb.pidof(REMOTE_SERVER_NAME):
        adb.shell("frida-server kill -9",
                  f"kill -9 {adb.pidof(REMOTE_SERVER_NAME)}", timeout=20)
        deadline = time.time() + 5
        while time.time() < deadline and adb.pidof(REMOTE_SERVER_NAME):
            time.sleep(0.5)
    gone = adb.pidof(REMOTE_SERVER_NAME) is None
    steps.add("frida-server gone", gone, 0, {"pid_present": not gone})
    return gone


# Server start modes, tried in this order across fresh instances.
# CI 50059339312 used nohup-default: the server started and
# enumerated, then died on the first attach. A mode whose server
# dies on attach is never reused in the same run; the next fresh
# instance rotates to the next mode. Mode LABELS only are emitted
# (listen addresses would trip the local IPv4 residual scan).
#   daemonize:       frida-server -D (proper daemon, no shell
#                    session/process-group coupling; `timeout`
#                    bounds it if -D is unsupported or blocks)
#   nohup_loopback:  explicit loopback listen (adb-forward path)
#   nohup_default:   the original CI-50059339312 shape
#   nohup_all:       explicit all-interfaces listen
FRIDA_SERVER_MODES = ("daemonize", "nohup_loopback", "nohup_default",
                      "nohup_all")


def _frida_server_start_command(mode):
    if mode == "daemonize":
        return (f"timeout 10 {REMOTE_SERVER_PATH} -D "
                ">/dev/null 2>&1 </dev/null; echo daemonize_rc=$?")
    if mode == "nohup_loopback":
        return (f"nohup {REMOTE_SERVER_PATH} -l 127.0.0.1:27042 "
                ">/dev/null 2>&1 </dev/null & echo started")
    if mode == "nohup_all":
        return (f"nohup {REMOTE_SERVER_PATH} -l 0.0.0.0:27042 "
                ">/dev/null 2>&1 </dev/null & echo started")
    return (f"nohup {REMOTE_SERVER_PATH} >/dev/null 2>&1 "
            "</dev/null & echo started")


def push_frida_server(adb, steps, args, report):
    """Push + chmod + --version ONCE. Starting is per-attach
    (start_frida_server_instance): no server process exists while
    the app launches/settles, and a server that died on one attach
    is never the server the next attach talks to."""
    info = report["frida"]
    if not args.frida_server:
        steps.add("frida-server push", False, 0,
                  error="no --frida-server supplied")
        info["server_supplied"] = False
        return False
    server = Path(args.frida_server)
    info["server_supplied"] = True
    info["server_basename"] = server.name
    if not server.is_file():
        steps.add("frida-server push", False, 0,
                  error=f"frida-server file not found: {server.name}")
        return False
    info["server_size"] = server.stat().st_size
    info["server_sha256_prefix16"] = sha256_prefix16(server)
    stop_frida_server(adb, steps, quiet=True)
    rc, _out, _err = adb.run(
        "frida-server push", ["push", str(server), REMOTE_SERVER_PATH],
        timeout=120)
    if rc != 0:
        return False
    adb.shell("frida-server chmod", f"chmod 755 {REMOTE_SERVER_PATH}",
              timeout=30)
    _rc, out, _err = adb.shell(
        "frida-server --version", f"{REMOTE_SERVER_PATH} --version",
        timeout=30, detail_fn=lambda o, e, r: {"version": o.strip()[:32]})
    version = out.strip()
    info["server_version_on_device"] = (
        version if re.fullmatch(r"\d+\.\d+\.\d+", version) else None)
    info["server_version_match_expected"] = (
        info["server_version_on_device"] == EXPECTED_FRIDA_VERSION)
    return True


def start_frida_server_instance(adb, steps, report, label, mode):
    """Start ONE fresh server instance in `mode`; verify it is
    still alive after a short settle (an instance that exits
    during start is a different verdict from one that dies on
    attach). Returns the instance record (also appended to
    report['frida']['server_instances'])."""
    started = time.time()
    stop_frida_server(adb, steps, quiet=True)
    rc, out, _err = adb.shell(
        f"frida-server start ({label}/{mode})",
        _frida_server_start_command(mode), timeout=30)
    daemonize_rc = None
    match = re.search(r"daemonize_rc=(\d+)", out)
    if match:
        daemonize_rc = int(match.group(1))
    pid = None
    deadline = time.time() + 15
    while time.time() < deadline:
        pid = adb.pidof(REMOTE_SERVER_NAME)
        if pid:
            break
        time.sleep(0.5)
    alive_after_settle = False
    if pid:
        time.sleep(2)
        alive_after_settle = adb.pidof(REMOTE_SERVER_NAME) is not None
    record = {
        "label": label,
        "mode": mode,
        "start_rc": rc,
        "daemonize_rc": daemonize_rc,
        "pid_present": pid is not None,
        "alive_after_2s_settle": alive_after_settle,
        "seconds": round(time.time() - started, 2),
    }
    report["frida"].setdefault("server_instances", []).append(record)
    report["frida"]["server_pid_present"] = alive_after_settle
    steps.add(f"frida-server running ({label}/{mode})",
              alive_after_settle, time.time() - started,
              {"pid_present": pid is not None,
               "alive_after_2s_settle": alive_after_settle,
               "daemonize_rc": daemonize_rc})
    return record


# Death-shape categories: counts only, over a bounded logcat tail
# and a bounded dmesg tail. Raw lines are never emitted (they can
# carry paths/hosts); the shape is what discriminates SELinux/ptrace
# refusal, native crash, OOM kill and system_server collapse.
_FAILURE_SHAPE_CATEGORIES = {
    "frida_named": ("frida",),
    "avc_denied": ("avc: denied", "avc denied"),
    "signal_or_segv": ("sigsegv", "sigabrt", "signal 11", "signal 6",
                       "fatal signal"),
    "ptrace": ("ptrace",),
    "helper_or_agent": ("frida-helper", "frida-agent", "gum-js",
                        "re.frida"),
    "permission_denied": ("permission denied", "operation not "
                          "permitted"),
    "system_server": ("system_server", "systemserver"),
    "zygote": ("zygote",),
    "oom_or_killed": ("out of memory", "oom", "killed process",
                      "lowmemorykiller", "lmkd"),
    "tombstone": ("tombstone", "native crash"),
    "services_missing": ("can't find service", "cant find service"),
}


def _failure_category_counts(text):
    counts = Counter()
    lines = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        lines += 1
        lower = line.lower()
        for category, needles in _FAILURE_SHAPE_CATEGORIES.items():
            if any(needle in lower for needle in needles):
                counts[category] += 1
    return lines, {name: counts.get(name, 0)
                   for name in _FAILURE_SHAPE_CATEGORIES}


def capture_failure_shape(adb, steps, label):
    """Logcat-tail + dmesg-tail category counts after a server or
    app death. dmesg is often unavailable (permission/shape only:
    rc, byte count, category counts -- never text)."""
    shape = {"label": label}
    rc, out, _err, seconds, error = run_cmd(
        adb.argv("logcat", "-d", "-t", "1000", "-v", "threadtime"),
        timeout=60)
    lines, counts = _failure_category_counts(out)
    shape["logcat_tail"] = {"rc": rc, "lines": lines,
                            "bytes": len(out), "categories": counts}
    steps.add(f"failure-shape logcat tail ({label})", rc == 0, seconds,
              {"lines": lines, "categories": counts}, error)
    rc, out, err, seconds, error = run_cmd(
        adb.argv("shell", "dmesg 2>/dev/null | tail -200"), timeout=30)
    lines, counts = _failure_category_counts(out)
    shape["dmesg_tail"] = {
        "rc": rc,
        "available": bool(out.strip()),
        "lines": lines,
        "bytes": len(out),
        "stderr_bytes": len(err),
        "categories": counts,
        "note": "counts only; dmesg text never emitted; "
                "available=false is the expected shape when "
                "kernel-log access is refused",
    }
    steps.add(f"failure-shape dmesg tail ({label})", True, seconds,
              {"available": shape["dmesg_tail"]["available"],
               "lines": lines, "categories": counts}, error)
    shape["services"] = service_state(adb)
    shape["services_alive"] = services_alive(shape["services"])
    shape["frida_server_pid_present"] = \
        adb.pidof(REMOTE_SERVER_NAME) is not None
    return shape


class _AttemptDone(Exception):
    """Internal control flow: attach attempt verdict already set."""


class FridaClient:
    """Import + device handle, each step thread-bounded."""

    def __init__(self, adb, steps, args, report, techniques, deadline):
        self.adb = adb
        self.steps = steps
        self.args = args
        self.report = report
        self.techniques = techniques
        self.deadline = deadline
        self.module = None
        self.device = None
        self.agent_source = None
        # Server-instance state: a fresh instance per attach, mode
        # rotation, and a mode that dies on attach is never reused.
        self.mode_cursor = 0
        self.current_mode = None
        self.successful_mode = None
        self.modes_failed_on_attach = set()
        self.last_server_verdict = None
        self.service_records = report.setdefault(
            "system_services", [])

    def prepare(self):
        """Returns True when attach attempts may proceed."""
        info = self.report["frida"]
        started = time.time()
        try:
            import frida  # noqa: PLC0415  (workflow-installed, pinned)
        except Exception as exc:
            self.steps.add("import frida", False, 0, error=repr(exc))
            self.techniques.add(
                "frida_client_import", "unavailable",
                time.time() - started,
                {"error_class": type(exc).__name__})
            return False
        self.module = frida
        try:
            from importlib import metadata as importlib_metadata
            info["python_frida_version"] = importlib_metadata.version(
                "frida")
        except Exception:
            info["python_frida_version"] = getattr(
                frida, "__version__", None)
        info["expected_frida_version"] = EXPECTED_FRIDA_VERSION
        info["version_match_expected"] = (
            info["python_frida_version"] == EXPECTED_FRIDA_VERSION)
        self.steps.add("import frida", True, time.time() - started,
                       {"version": info["python_frida_version"],
                        "expected": EXPECTED_FRIDA_VERSION})
        self.techniques.add(
            "frida_client_import", "ok", time.time() - started,
            {"version": info["python_frida_version"],
             "version_match_expected": info["version_match_expected"]})

        agent_path = Path(args_agent_path(self.args))
        if not agent_path.is_file():
            self.steps.add("load frida agent", False, 0,
                           error=f"agent missing: {agent_path.name}")
            self.techniques.add("frida_agent_load", "unavailable", 0,
                                {"agent_basename": agent_path.name})
            return False
        self.agent_source = agent_path.read_text(encoding="utf-8")
        info["agent_basename"] = agent_path.name
        info["agent_script_bytes"] = len(self.agent_source.encode())
        info["agent_script_sha256_prefix16"] = sha256_prefix16(
            self.agent_source.encode())

        # Push only. NO server is started here: the control attach
        # and each app attempt start (and stop) their own fresh
        # instance, and no server process exists while the app
        # launches/settles (CI 50059339312 fix round).
        started = time.time()
        if not push_frida_server(self.adb, self.steps, self.args,
                                 self.report):
            self.techniques.add("frida_server_push", "failed",
                                time.time() - started)
            return False
        self.techniques.add(
            "frida_server_push", "ok", time.time() - started,
            {"server_version_on_device":
             info.get("server_version_on_device"),
             "server_version_match_expected":
             info.get("server_version_match_expected")})
        info["server_start_modes"] = list(FRIDA_SERVER_MODES)
        return True

    def _candidate_modes(self):
        ordered = [FRIDA_SERVER_MODES[
            (self.mode_cursor + offset) % len(FRIDA_SERVER_MODES)]
            for offset in range(len(FRIDA_SERVER_MODES))]
        candidates = [mode for mode in ordered
                      if mode not in self.modes_failed_on_attach]
        if self.successful_mode in candidates:
            # A mode proven by the control attach goes first, but
            # the rest remain as rotation if it now fails to start.
            candidates.remove(self.successful_mode)
            candidates.insert(0, self.successful_mode)
        return candidates

    def start_fresh_server(self, label):
        """Start a fresh server instance for one attach, reconnect
        the client device handle (a handle to a dead server is
        useless), and verify responsiveness via enumerate (count
        only). Start/enumerate failures rotate to the next mode
        within this call, bounded by the mode list. Returns True
        when self.device is usable; verdict in
        self.last_server_verdict otherwise."""
        started = time.time()
        candidates = self._candidate_modes()
        if not candidates:
            self.last_server_verdict = "all_modes_failed_on_attach"
            self.techniques.add(f"frida_server_start_{label}",
                                self.last_server_verdict, 0,
                                {"modes_failed_on_attach": sorted(
                                    self.modes_failed_on_attach)})
            return False
        for mode in candidates:
            if time.time() > self.deadline:
                self.last_server_verdict = "skipped_deadline"
                break
            record = start_frida_server_instance(
                self.adb, self.steps, self.report, label, mode)
            self.current_mode = mode
            self.mode_cursor = (FRIDA_SERVER_MODES.index(mode) + 1) \
                % len(FRIDA_SERVER_MODES)
            if not record["alive_after_2s_settle"]:
                self.last_server_verdict = \
                    f"server_start_failed_{mode}"
                record["instance_verdict"] = self.last_server_verdict
                continue
            status, device, _secs = call_with_timeout(
                lambda: self.module.get_usb_device(timeout=5),
                timeout=30)
            if status != "ok" or device is None:
                self.steps.add(
                    f"frida get_usb_device ({label}/{mode})", False,
                    time.time() - started, error=status)
                self.last_server_verdict = \
                    f"device_connect_failed_{status}"
                record["instance_verdict"] = self.last_server_verdict
                record["server_alive_after"] = \
                    self.adb.pidof(REMOTE_SERVER_NAME) is not None
                if not record["server_alive_after"]:
                    self.modes_failed_on_attach.add(mode)
                    record["failure_shape"] = capture_failure_shape(
                        self.adb, self.steps, f"{label}-{mode}")
                continue
            self.device = device
            status, processes, _secs = call_with_timeout(
                device.enumerate_processes, timeout=20)
            count = len(processes) if status == "ok" and processes \
                else None
            record["enumerate_processes_count"] = count
            record["enumerate_status"] = status
            self.report["frida"]["enumerate_processes_count"] = count
            if status != "ok":
                self.last_server_verdict = \
                    f"enumerate_failed_{status}"
                record["instance_verdict"] = self.last_server_verdict
                record["server_alive_after"] = \
                    self.adb.pidof(REMOTE_SERVER_NAME) is not None
                if not record["server_alive_after"]:
                    self.modes_failed_on_attach.add(mode)
                    record["failure_shape"] = capture_failure_shape(
                        self.adb, self.steps, f"{label}-{mode}")
                continue
            record["instance_verdict"] = "ok"
            self.last_server_verdict = "ok"
            self.techniques.add(
                f"frida_server_start_{label}", "ok",
                time.time() - started,
                {"mode": mode, "enumerate_processes_count": count,
                 "device_type": getattr(device, "type", None)})
            return True
        self.techniques.add(f"frida_server_start_{label}",
                            self.last_server_verdict or "failed",
                            time.time() - started,
                            {"modes_tried": candidates,
                             "modes_failed_on_attach": sorted(
                                 self.modes_failed_on_attach)})
        stop_frida_server(self.adb, self.steps, quiet=True)
        self.device = None
        return False

    def check_server_after_attach(self, label, attach_status):
        """After any attach outcome: is the server still alive? If
        it died, capture the death shape, blacklist the mode, and
        wait for system services before anything else launches.
        Returns detail dict for the attempt/control record."""
        alive = self.adb.pidof(REMOTE_SERVER_NAME) is not None
        detail = {"server_mode": self.current_mode,
                  "attach_status": attach_status,
                  "server_alive_after_attach": alive,
                  "server_died_on_attach": not alive}
        if not alive and self.current_mode:
            self.modes_failed_on_attach.add(self.current_mode)
            if self.successful_mode == self.current_mode:
                self.successful_mode = None
            detail["failure_shape"] = capture_failure_shape(
                self.adb, self.steps, label)
            detail["services_alive_after_death"] = \
                detail["failure_shape"]["services_alive"]
            if not detail["services_alive_after_death"]:
                detail["services_recovered"] = wait_for_services(
                    self.adb, self.steps, f"after-{label}",
                    timeout=90, deadline=self.deadline,
                    records=self.service_records)
        self.report["frida"]["modes_failed_on_attach"] = sorted(
            self.modes_failed_on_attach)
        return detail

    def _control_attach_once(self, label):
        """One control attach on the already-started fresh server.
        Returns (verdict, detail). Always stops the server after:
        no server process may exist while the app launches."""
        _rc, out, _err = self.adb.shell(
            "control sleep start",
            "nohup sleep 180 >/dev/null 2>&1 </dev/null & echo $!",
            timeout=20)
        match = re.search(r"\b(\d+)\b", out)
        sleep_pid = int(match.group(1)) if match else \
            self.adb.pidof("sleep")
        if sleep_pid is None:
            stop_frida_server(self.adb, self.steps, quiet=True)
            return "unavailable", {"reason": "could not start sleep",
                                   "label": label}
        # Never attach to an unverified pid: a mis-parsed $! must
        # not turn the control into an attach to some system
        # process (one candidate explanation for a system-wide
        # collapse must be excluded by construction).
        _rc, comm, _err = self.adb.shell(
            "control sleep comm check",
            f"cat /proc/{sleep_pid}/comm 2>/dev/null", timeout=20)
        if comm.strip() != "sleep":
            self.adb.shell("control sleep kill", f"kill {sleep_pid}",
                           timeout=20)
            stop_frida_server(self.adb, self.steps, quiet=True)
            return "unavailable", {
                "reason": "sleep pid comm mismatch; attach not "
                          "attempted", "label": label}
        verdict = "failed"
        detail = {"label": label, "sleep_comm_verified": True}
        attach_status = None
        session = None
        try:
            status, session, secs = call_with_timeout(
                lambda: self.device.attach(sleep_pid), timeout=30)
            attach_status = status
            detail["attach_seconds"] = round(secs, 2)
            detail["attach_status"] = status
            if status != "ok":
                verdict = f"attach_{status}"
            else:
                script_source = (
                    "rpc.exports = { ping: function () { return 1; } };"
                    "send({type: 'status', status: 'control_loaded'});")
                status, script, secs = call_with_timeout(
                    lambda: session.create_script(script_source),
                    timeout=15)
                if status != "ok":
                    verdict = f"create_script_{status}"
                else:
                    status, _value, secs = call_with_timeout(
                        script.load, timeout=20)
                    detail["load_seconds"] = round(secs, 2)
                    if status != "ok":
                        verdict = f"script_load_{status}"
                    else:
                        def _ping():
                            exports = getattr(
                                script, "exports_sync", None) \
                                or script.exports
                            return exports.ping()
                        status, value, _secs = call_with_timeout(
                            _ping, timeout=10)
                        detail["rpc_ping_ok"] = status == "ok" \
                            and value == 1
                        verdict = "ok" if detail["rpc_ping_ok"] \
                            else f"rpc_{status}"
        finally:
            if session is not None:
                call_with_timeout(session.detach, timeout=10)
            self.adb.shell("control sleep kill", f"kill {sleep_pid}",
                           timeout=20)
        # CI 50059339312 shape: ServerNotRunningError here means
        # the server died ON attach. Record it, blacklist the
        # mode, capture the death shape, check services.
        detail.update(self.check_server_after_attach(
            f"control-{label}", attach_status))
        if verdict == "ok" and detail["server_alive_after_attach"]:
            self.successful_mode = self.current_mode
        stop_frida_server(self.adb, self.steps, quiet=True)
        self.device = None
        return verdict, detail

    def control_attach(self):
        """Control attach on a fresh server instance, retried once
        on the next start mode if the server dies on attach (the
        CI 50059339312 failure). Distinguishes broken
        server/attach mechanics from app-specific refusal; a
        control failure never blocks the app attempts, which get
        their own fresh instances and remaining modes."""
        started = time.time()
        verdict = "failed"
        detail = {}
        for round_no in (1, 2):
            if time.time() > self.deadline:
                verdict = "skipped_deadline"
                break
            wait_for_services(
                self.adb, self.steps, f"pre-control-{round_no}",
                timeout=60, deadline=self.deadline,
                records=self.service_records)
            if not self.start_fresh_server(f"control{round_no}"):
                verdict = f"server_{self.last_server_verdict}"
                detail = {"round": round_no,
                          "modes_failed_on_attach": sorted(
                              self.modes_failed_on_attach)}
                # start_fresh_server already rotated through every
                # untried mode; a second round would repeat them.
                break
            verdict, detail = self._control_attach_once(
                f"control{round_no}")
            detail["round"] = round_no
            self.techniques.add(
                f"frida_attach_control_{round_no}", verdict,
                time.time() - started, detail)
            if verdict == "ok":
                break
            if not detail.get("server_died_on_attach"):
                # Server survived but attach/script/RPC failed:
                # another start mode is not the discriminating
                # variable; keep modes for the app attempts.
                break
        self.techniques.add("frida_attach_control", verdict,
                            time.time() - started,
                            {"successful_mode": self.successful_mode,
                             "modes_failed_on_attach": sorted(
                                 self.modes_failed_on_attach)})
        self.report["frida"]["control_verdict"] = verdict
        self.report["frida"]["successful_server_mode"] = \
            self.successful_mode
        return verdict == "ok"

    def attach_attempt(self, name, settle_seconds, collect_seconds,
                       component, capture_hierarchy=False):
        """One fresh launch + attach window. Returns attempt record;
        record['census'] present only when snapshots were obtained.

        Order (CI 50059339312 fix): wait for system services ->
        ensure NO frida-server process exists -> launch + settle
        the app -> only then start a fresh server instance and
        attach quickly. App death during settle therefore cannot
        be blamed on a running frida-server, and a server that
        died on a previous attach is never reused."""
        package = self.args.package
        attempt = {"attempt": name, "settle_seconds_requested":
                   settle_seconds,
                   "collect_seconds_requested": collect_seconds}
        started = time.time()
        if time.time() > self.deadline:
            attempt["verdict"] = "skipped_deadline"
            self.techniques.add(f"frida_attach_{name}",
                                "skipped_deadline", 0)
            return attempt
        attempt["services_alive_before_launch"] = wait_for_services(
            self.adb, self.steps, f"pre-{name}", timeout=90,
            deadline=self.deadline, records=self.service_records)
        stop_frida_server(self.adb, self.steps, quiet=True)
        attempt["frida_server_running_at_launch"] = \
            self.adb.pidof(REMOTE_SERVER_NAME) is not None
        wake_device(self.adb,
                    services_ok=attempt["services_alive_before_launch"])
        force_stop(self.adb, package,
                   services_ok=attempt["services_alive_before_launch"])
        time.sleep(1)
        launched, method, total_ms, launch_detail = launch_app(
            self.adb, package, component)
        attempt["launch_method"] = method
        attempt["launch_total_time_ms"] = total_ms
        attempt["launched"] = launched
        attempt["launch_detail"] = launch_detail
        if not launched:
            attempt["verdict"] = (
                "launch_failed_services_down"
                if method == "none_services_down" or
                launch_detail.get("am_error_category") ==
                "services_down" else "launch_failed")
            attempt["failure_shape"] = capture_failure_shape(
                self.adb, self.steps, f"{name}-launch-failed")
            if not attempt["failure_shape"]["services_alive"]:
                attempt["services_recovered_after"] = \
                    wait_for_services(
                        self.adb, self.steps, f"after-{name}",
                        timeout=90, deadline=self.deadline,
                        records=self.service_records)
            self.techniques.add(f"frida_attach_{name}",
                                attempt["verdict"],
                                time.time() - started)
            return attempt
        pid = self.adb.wait_pid(package, timeout=30)
        attempt["pid_present"] = pid is not None
        if pid is None:
            attempt["verdict"] = "pid_not_found"
            attempt["services_alive_at_pid_timeout"] = \
                services_alive(service_state(self.adb))
            self.techniques.add(f"frida_attach_{name}", "pid_not_found",
                                time.time() - started)
            force_stop(self.adb, package)
            return attempt
        attempt["_pid"] = pid  # internal: logcat app-pid census only
        if settle_seconds > 0:
            alive, died_after, services_at_death = settle(
                self.adb, package, settle_seconds)
            attempt["app_alive_after_settle"] = alive
            attempt["app_died_during_settle_after_seconds"] = died_after
            attempt["services_alive_at_app_death"] = services_at_death
            if not alive:
                # Discriminated verdict: services gone at death =>
                # system collapse took the app; services alive =>
                # app exited on its own with no frida-server
                # running (root/emulator/file presence only).
                attempt["verdict"] = (
                    "app_died_before_attach_services_down"
                    if services_at_death is False else
                    "app_died_before_attach")
                attempt["failure_shape"] = capture_failure_shape(
                    self.adb, self.steps, f"{name}-app-died-settle")
                if not attempt["failure_shape"]["services_alive"]:
                    attempt["services_recovered_after"] = \
                        wait_for_services(
                            self.adb, self.steps, f"after-{name}",
                            timeout=90, deadline=self.deadline,
                            records=self.service_records)
                self.techniques.add(f"frida_attach_{name}",
                                    attempt["verdict"],
                                    time.time() - started)
                return attempt
            # Pid may have changed across a splash restart.
            pid = self.adb.pidof(package) or pid
            attempt["_pid"] = pid
        # App is up and settled with no server running. Start a
        # fresh instance now and attach immediately after.
        attempt["app_alive_before_server_start"] = \
            self.adb.pidof(package) is not None
        if not attempt["app_alive_before_server_start"]:
            attempt["verdict"] = "app_died_before_attach"
            self.techniques.add(f"frida_attach_{name}",
                                attempt["verdict"],
                                time.time() - started)
            return attempt
        if not self.start_fresh_server(name):
            attempt["verdict"] = f"server_{self.last_server_verdict}"
            attempt["server_mode"] = self.current_mode
            attempt["app_alive_after_server_failure"] = \
                self.adb.pidof(package) is not None
            attempt["services_alive_after_server_failure"] = \
                services_alive(service_state(self.adb))
            self.techniques.add(f"frida_attach_{name}",
                                attempt["verdict"],
                                time.time() - started)
            force_stop(self.adb, package)
            return attempt
        attempt["server_mode"] = self.current_mode
        pid = self.adb.pidof(package) or pid
        attempt["_pid"] = pid

        messages = []
        message_lock = threading.Lock()

        def on_message(message, data):
            record = {"data_bytes": len(data) if data else 0}
            if isinstance(message, dict):
                record["message_type"] = message.get("type")
                payload = message.get("payload")
                if isinstance(payload, dict):
                    record["payload"] = payload
                if message.get("type") == "error":
                    description = str(message.get("description") or "")
                    record["error_description"] = redact_text(
                        description.splitlines()[0]
                        if description else "")[:300]
            with message_lock:
                messages.append(record)

        session = None
        script = None
        attempt["_pid"] = pid  # internal: logcat app-pid census only
        try:
            # No early returns in this block: every path must reach
            # the snapshot/verdict/technique recording below.
            status, session, secs = call_with_timeout(
                lambda: self.device.attach(pid), timeout=30)
            attempt["attach_seconds"] = round(secs, 2)
            attempt["attach_status"] = status
            attempt["app_alive_after_attach_call"] = \
                self.adb.pidof(package) is not None
            if status != "ok":
                attempt["verdict"] = f"attach_{status}"
            if "verdict" not in attempt:
                status, script, secs = call_with_timeout(
                    lambda: session.create_script(self.agent_source),
                    timeout=15)
                if status != "ok":
                    attempt["verdict"] = f"create_script_{status}"
            if "verdict" not in attempt:
                script.on("message", on_message)
                status, _value, secs = call_with_timeout(
                    script.load, timeout=30)
                attempt["script_load_seconds"] = round(secs, 2)
                if status != "ok":
                    attempt["verdict"] = f"script_load_{status}"
            if "verdict" in attempt:
                raise _AttemptDone
            attempt["attached"] = True

            collect_started = time.time()
            died_after_attach = None
            while time.time() - collect_started < collect_seconds:
                if time.time() > self.deadline:
                    break
                time.sleep(1)
                if self.adb.pidof(package) is None:
                    died_after_attach = round(
                        time.time() - collect_started, 1)
                    break
            attempt["collect_seconds_actual"] = round(
                time.time() - collect_started, 1)
            attempt["app_died_after_attach_seconds"] = died_after_attach
            attempt["app_alive_at_collect_end"] = \
                self.adb.pidof(package) is not None
            if died_after_attach is not None:
                attempt["services_alive_at_app_death"] = \
                    services_alive(service_state(self.adb))

            if attempt["app_alive_at_collect_end"]:
                def _snapshot():
                    exports = getattr(script, "exports_sync", None) \
                        or script.exports
                    return exports.snapshot()
                status, value, _secs = call_with_timeout(
                    _snapshot, timeout=10)
                attempt["rpc_snapshot_status"] = status
                if status == "ok" and isinstance(value, dict):
                    with message_lock:
                        messages.append({"message_type": "send",
                                         "payload": value,
                                         "data_bytes": 0})
                if capture_hierarchy:
                    attempt["hierarchy"] = capture_hierarchy_shape(
                        self.adb, self.steps)
                    self.report["dumpsys"] = dumpsys_shape(
                        self.adb, package)
        except _AttemptDone:
            pass  # verdict already recorded above
        except Exception as exc:  # verdict, never crash the leg
            attempt["verdict"] = f"error:{type(exc).__name__}"
            attempt["error"] = redact_text(repr(exc))[:500]
        finally:
            if session is not None:
                call_with_timeout(session.detach, timeout=10)
            # Server death on attach (CI 50059339312 shape) and/or
            # app death after attach: capture shape, blacklist a
            # dead server's mode, wait for service recovery so the
            # next attempt/fallback starts from a live system.
            attempt.update(self.check_server_after_attach(
                f"{name}-attach", attempt.get("attach_status")))
            if attempt.get("app_died_after_attach_seconds") \
                    is not None and \
                    not attempt.get("server_died_on_attach"):
                attempt["failure_shape"] = capture_failure_shape(
                    self.adb, self.steps, f"{name}-app-died-collect")
                if not attempt["failure_shape"]["services_alive"]:
                    attempt["services_recovered_after"] = \
                        wait_for_services(
                            self.adb, self.steps, f"after-{name}",
                            timeout=90, deadline=self.deadline,
                            records=self.service_records)
            stop_frida_server(self.adb, self.steps, quiet=True)
            self.device = None
            force_stop(self.adb, package)
            attempt["seconds"] = round(time.time() - started, 2)

        with message_lock:
            final_messages = list(messages)
        snapshots, statuses, errors = [], [], []
        for record in final_messages:
            payload = record.get("payload") or {}
            if payload.get("type") == "census" and isinstance(
                    payload.get("census"), dict):
                snapshots.append(payload)
            elif payload.get("type") == "status":
                statuses.append(payload)
            if record.get("message_type") == "error":
                errors.append(record.get("error_description"))
        attempt["message_count"] = len(final_messages)
        attempt["snapshot_count"] = len(snapshots)
        attempt["status_messages"] = statuses
        attempt["script_errors"] = [e for e in errors if e][:10]
        hooks_status = next(
            (s for s in statuses if s.get("status") == "hooks_installed"),
            None)
        attempt["hooks_installed_reported"] = hooks_status is not None
        if hooks_status:
            attempt["hooks_installed"] = hooks_status.get(
                "hooks_installed")
            attempt["hooks_absent"] = hooks_status.get("hooks_absent")
            attempt["hooks_failed"] = hooks_status.get("hooks_failed")
            attempt["verifier_discovery"] = hooks_status.get(
                "verifier_discovery")
        bridge_unavailable = any(
            s.get("status") == "java_bridge_unavailable" for s in statuses)
        attempt["java_bridge_unavailable"] = bridge_unavailable
        if snapshots:
            last = max(snapshots, key=lambda s: s.get("elapsed_ms") or 0)
            attempt["census"] = last["census"]
            attempt["census_elapsed_ms"] = last.get("elapsed_ms")
            attempt["census_final_flag"] = bool(last.get("final"))

        if "verdict" not in attempt:
            if bridge_unavailable:
                attempt["verdict"] = "java_bridge_unavailable"
            elif not attempt["hooks_installed_reported"]:
                attempt["verdict"] = "hooks_not_reported"
            elif not snapshots:
                attempt["verdict"] = "hooks_no_snapshot"
            elif attempt.get("app_died_after_attach_seconds") is not None:
                attempt["verdict"] = "partial_app_died"
            else:
                attempt["verdict"] = "ok"
        self.techniques.add(
            f"frida_attach_{name}", attempt["verdict"],
            time.time() - started,
            {"snapshot_count": attempt["snapshot_count"],
             "hooks_installed": attempt.get("hooks_installed"),
             "verifier_discovery": attempt.get("verifier_discovery"),
             "server_mode": attempt.get("server_mode"),
             "server_died_on_attach":
             attempt.get("server_died_on_attach"),
             "frida_server_running_at_launch":
             attempt.get("frida_server_running_at_launch"),
             "app_alive_at_collect_end":
             attempt.get("app_alive_at_collect_end")})
        return attempt


def args_agent_path(args):
    if args.agent:
        return args.agent
    return str(Path(__file__).resolve().parent / "frida_census5.js")


# --------------------------------------------------------------------------
# Logcat census (counts only) + hierarchy shape (no UI text)
# --------------------------------------------------------------------------

LOGCAT_LINE_RE = re.compile(
    r"^\d\d-\d\d \d\d:\d\d:\d\d\.\d+\s+(\d+)\s+(\d+)\s+([VDIWEFA])\s+"
    r"([^:]{1,80}):")
EXCEPTION_RE = re.compile(
    r"\b([a-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_$]+)+"
    r"(?:Exception|Error))\b")
LOGCAT_KEYWORDS = {
    "crypto_algorithm": ("aes", "cipher", "messagedigest", "hmac",
                         "keystore", "secretkey", "sha-256", "sha256"),
    "player": ("exoplayer", "media3", "mediaplayer", "hls", "dash",
               "m3u8", "mpd"),
    "network": ("okhttp", "retrofit", "httpurlconnection", "ssl",
                "tls", "certificate", "dns"),
    "native_datastore": ("libdatastore", "datastore_profile", "jni",
                         "registernatives"),
    "instrumentation": ("frida", "xposed", "substrate", "zygisk"),
    "root_emulator": ("magisk", "supersu", "rooted", "emulator",
                      "goldfish", "ranchu"),
    "crash": ("fatal exception", "androidruntime", "sigsegv",
              "native crash", "tombstone"),
    "anr": ("anr in", "not responding", "input dispatching timed out"),
    "update_config": ("force update", "remote config", "version check",
                      "update available"),
}
TAG_SHAPE_RE = re.compile(r"^[A-Za-z0-9_.$\-]{1,64}$")


def census_logcat(text, app_pid):
    levels, tags, exceptions, keywords = Counter(), Counter(), \
        Counter(), Counter()
    total_lines = app_lines = url_lines = token_lines = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        total_lines += 1
        match = LOGCAT_LINE_RE.match(line)
        if match:
            levels[match.group(3)] += 1
            tag = match.group(4).strip()
            tags[tag if TAG_SHAPE_RE.match(tag) else "(other-tag)"] += 1
            if app_pid is not None and int(match.group(1)) == app_pid:
                app_lines += 1
        else:
            levels["(unparsed)"] += 1
        lower = line.lower()
        for category, needles in LOGCAT_KEYWORDS.items():
            if any(needle in lower for needle in needles):
                keywords[category] += 1
        for exception in EXCEPTION_RE.findall(line):
            exceptions[exception] += 1
        if _LOCAL_URL_RE.search(line):
            url_lines += 1
        if _LOCAL_JWT_RE.search(line) or _LOCAL_BEARER_RE.search(line):
            token_lines += 1
    return {
        "total_lines": total_lines,
        "total_bytes": len(text.encode("utf-8", "replace")),
        "app_pid_lines": app_lines if app_pid is not None else None,
        "levels": dict(levels),
        "top_tags": dict(tags.most_common(40)),
        "unique_tags": len(tags),
        "exception_classes": dict(exceptions.most_common(30)),
        "keyword_categories": dict(keywords),
        "lines_containing_url_count_only": url_lines,
        "lines_containing_token_shape_count_only": token_lines,
        "note": "counts only in JSON; text stream is redacted, "
                "capped and residual-gated separately",
    }


def capture_hierarchy_shape(adb, steps):
    """uiautomator dump parsed in memory into shape only: class and
    resource-id-local-name census, flag counts, text presence/length
    buckets. Raw XML and UI text are never written anywhere."""
    started = time.time()
    if not services_alive(service_state(adb)):
        # uiautomator needs the window service; against dead
        # services it only produces noise.
        steps.add("uiautomator dump", False, 0,
                  {"skipped": "system services down"})
        return {"verdict": "unavailable_services_down",
                "seconds": round(time.time() - started, 2)}
    adb.shell("uiautomator dump",
              f"uiautomator dump {REMOTE_HIERARCHY_PATH}", timeout=30)
    rc, out, _err, seconds, error = run_cmd(
        adb.argv("exec-out", "cat", REMOTE_HIERARCHY_PATH), timeout=30)
    adb.shell("hierarchy delete", f"rm -f {REMOTE_HIERARCHY_PATH}",
              timeout=20)
    steps.add("hierarchy exec-out cat", rc == 0, seconds,
              {"stdout_bytes": len(out)}, error)
    if "<hierarchy" not in out or len(out) > MAX_HIERARCHY_BYTES:
        return {"verdict": "unavailable", "xml_bytes": len(out),
                "seconds": round(time.time() - started, 2)}
    try:
        root = ET.fromstring(out)
    except ET.ParseError:
        return {"verdict": "parse_failed", "xml_bytes": len(out),
                "seconds": round(time.time() - started, 2)}
    classes, resource_ids, packages = Counter(), Counter(), Counter()
    node_count = clickable = focusable = enabled = 0
    text_present = desc_present = 0
    text_len_buckets = Counter()
    for node in root.iter("node"):
        node_count += 1
        cls = node.get("class") or ""
        classes[cls.rsplit(".", 1)[-1] or "(none)"] += 1
        rid = node.get("resource-id") or ""
        if ":id/" in rid:
            local = rid.split(":id/", 1)[1]
            resource_ids[local if re.fullmatch(
                r"[A-Za-z0-9_]{1,64}", local) else "(other-id)"] += 1
            packages[rid.split(":id/", 1)[0]] += 1
        clickable += node.get("clickable") == "true"
        focusable += node.get("focusable") == "true"
        enabled += node.get("enabled") == "true"
        text = node.get("text") or ""
        if text:
            text_present += 1
            n = len(text)
            text_len_buckets[
                "1-9" if n < 10 else "10-29" if n < 30 else
                "30-79" if n < 80 else ">=80"] += 1
        if node.get("content-desc"):
            desc_present += 1
    return {
        "verdict": "ok",
        "xml_bytes": len(out),
        "node_count": node_count,
        "classes": dict(classes.most_common(40)),
        "resource_id_local_names": dict(resource_ids.most_common(60)),
        "resource_id_packages": dict(packages.most_common(10)),
        "clickable_count": clickable,
        "focusable_count": focusable,
        "enabled_count": enabled,
        "text_present_count": text_present,
        "text_length_buckets": dict(text_len_buckets),
        "content_desc_present_count": desc_present,
        "note": "shape only; UI text/content-desc values never emitted",
        "seconds": round(time.time() - started, 2),
    }


# --------------------------------------------------------------------------
# Availability probes (always) + fallback censuses (Frida failed only)
# --------------------------------------------------------------------------


def probe_tool(adb, steps, name, candidates):
    """Presence + size of an on-device tool. Does not run it against
    the app. Returns record dict."""
    for path in candidates:
        _rc, out, _err = adb.shell(
            f"probe {name}", f"ls -l {path} 2>/dev/null", timeout=20)
        if path in out:
            size = re.search(r"\s(\d+)\s+\d{4}-\d\d-\d\d", out)
            return {"tool": name, "present": True, "path": path,
                    "size": int(size.group(1)) if size else None}
    _rc, out, _err = adb.shell(
        f"probe {name} which", f"which {name} 2>/dev/null", timeout=20)
    found = out.strip().splitlines()
    if found and found[0].startswith("/"):
        return {"tool": name, "present": True, "path": found[0][:128],
                "size": None}
    return {"tool": name, "present": False, "path": None, "size": None}


def probe_fallback_tools(adb, steps, report, techniques):
    started = time.time()
    probes = {
        "strace": probe_tool(adb, steps, "strace",
                             ["/system/bin/strace", "/data/local/tmp/strace"]),
        "simpleperf": probe_tool(adb, steps, "simpleperf",
                                 ["/system/bin/simpleperf"]),
        "perfetto": probe_tool(adb, steps, "perfetto",
                               ["/system/bin/perfetto"]),
    }
    # Perfetto: availability probe only (no trace capture by design:
    # a trace would carry process/thread names beyond shape need).
    if probes["perfetto"]["present"]:
        rc, out, err = adb.shell(
            "perfetto --version", "perfetto --version 2>&1 | head -2",
            timeout=20)
        first = (out + err).strip().splitlines()
        probes["perfetto"]["version_line_category"] = (
            "version-reported" if first and re.search(
                r"\d+\.\d+", first[0]) else "other")
        probes["perfetto"]["version_rc"] = rc
    report["tool_probes"] = probes
    techniques.add(
        "fallback_tool_probes", "ok", time.time() - started,
        {name: rec["present"] for name, rec in probes.items()})
    return probes


def _fallback_launch(adb, steps, args, component, settle_seconds=5,
                     deadline=None, records=None, label="fallback"):
    """Fresh launch for a fallback census. Returns
    (pid_or_None, failure_verdict_or_None, detail).

    Each fallback waits for system-service recovery independently
    and retries the launch once after a failure: in CI
    50059339312 every fallback was launch_failed purely because
    services were still dead, and they recovered later in the
    same boot. No frida-server process exists during these
    launches either."""
    detail = {"tries": []}
    failure = "launch_failed"
    for try_no in (1, 2):
        if deadline is not None and time.time() > deadline:
            return None, "skipped_deadline", detail
        services_ok = wait_for_services(
            adb, steps, f"pre-{label}-{try_no}", timeout=90,
            deadline=deadline, records=records)
        stop_frida_server(adb, steps, quiet=True)
        wake_device(adb, services_ok=services_ok)
        force_stop(adb, args.package, services_ok=services_ok)
        time.sleep(1)
        server_at_launch = adb.pidof(REMOTE_SERVER_NAME) is not None
        launched, method, _total, launch_detail = launch_app(
            adb, args.package, component)
        record = {"try": try_no,
                  "services_alive_before_launch": services_ok,
                  "frida_server_running_at_launch": server_at_launch,
                  "launch_method": method,
                  "launch_detail": launch_detail}
        detail["tries"].append(record)
        if not launched:
            failure = ("launch_failed_services_down"
                       if method == "none_services_down" or
                       launch_detail.get("am_error_category") ==
                       "services_down" or not services_ok
                       else "launch_failed")
            record["failure"] = failure
        else:
            pid = adb.wait_pid(args.package, timeout=30)
            record["pid_present"] = pid is not None
            if pid is None:
                failure = "pid_not_found"
                record["failure"] = failure
                record["services_alive_at_pid_timeout"] = \
                    services_alive(service_state(adb))
            else:
                alive, died_after, services_at_death = settle(
                    adb, args.package, settle_seconds)
                record["app_alive_after_settle"] = alive
                record["app_died_during_settle_after_seconds"] = \
                    died_after
                record["services_alive_at_app_death"] = \
                    services_at_death
                if alive:
                    return adb.pidof(args.package), None, detail
                failure = ("app_died_during_settle_services_down"
                           if services_at_death is False else
                           "app_died_during_settle")
                record["failure"] = failure
        if try_no == 1:
            # Capture shape once, then let the retry's
            # wait-for-services ride out a system_server restart.
            detail["failure_shape"] = capture_failure_shape(
                adb, steps, f"{label}-launch-failed")
            force_stop(adb, args.package)
    return None, failure, detail


_METHOD_SHAPE_RE = re.compile(
    r"^[A-Za-z_$][A-Za-z0-9_$]*(?:[./][A-Za-z_$][A-Za-z0-9_$]*){1,12}$")


def parse_trace_method_census(data):
    """Method-name census from an ART .trace file WITHOUT values.
    Printable runs are extracted and kept only when they match a
    class/method name shape; everything else is counted, not kept.
    The host redaction gate re-checks the result."""
    runs = re.findall(rb"[\x20-\x7e]{8,256}", data)
    methods = Counter()
    kept = 0
    for run in runs:
        text = run.decode("ascii", "replace").strip()
        # ART trace headers store dotted class names and method
        # names; signatures may append descriptor fragments.
        candidate = text.split("(")[0].split(";")[0].strip()
        candidate = candidate.replace("/", ".")
        if _METHOD_SHAPE_RE.match(candidate) and \
                not candidate.lower().endswith(
                    (".com", ".net", ".org", ".tv", ".io")):
            methods[candidate] += 1
            kept += 1
    return {
        "printable_runs": len(runs),
        "method_shape_strings": kept,
        "unique_method_shape_names": len(methods),
        "top_method_shape_names": dict(methods.most_common(60)),
        "note": "name-shape strings only; trace file deleted on "
                "device and host, never uploaded",
    }


def art_trace_fallback(adb, steps, args, report, techniques, deadline,
                       component):
    started = time.time()
    record = {"technique": "art_method_tracing"}
    report["fallbacks"]["art_method_tracing"] = record
    if time.time() > deadline:
        record["verdict"] = "skipped_deadline"
        techniques.add("art_method_tracing", "skipped_deadline", 0)
        return
    pid, failure, launch_detail = _fallback_launch(
        adb, steps, args, component, deadline=deadline,
        records=report.setdefault("system_services", []),
        label="art-trace")
    record["app_pid_present"] = pid is not None
    record["launch"] = launch_detail
    if pid is None:
        record["verdict"] = failure or "launch_failed"
        techniques.add("art_method_tracing", record["verdict"],
                       time.time() - started)
        force_stop(adb, args.package)
        return
    collect = max(10, min(args.fallback_seconds, 60))
    started_ok = False
    variant = None
    for label, command in (
            ("plain", f"am profile start {args.package} "
                      f"{REMOTE_TRACE_PATH}"),
            ("sampling-1000us",
             f"am profile start --sampling 1000 {args.package} "
             f"{REMOTE_TRACE_PATH}")):
        rc, out, err = adb.shell(f"am profile start ({label})", command,
                                 timeout=30)
        if rc == 0 and "error" not in (out + err).lower():
            started_ok = True
            variant = label
            break
        record[f"start_{label}_rc"] = rc
        record[f"start_{label}_error_category"] = \
            _launch_error_category(out, err)
    record["profile_started"] = started_ok
    record["profile_variant"] = variant
    if not started_ok:
        services_down = not services_alive(service_state(adb)) or \
            "services_down" in (
                record.get("start_plain_error_category"),
                record.get("start_sampling-1000us_error_category"))
        record["verdict"] = ("unavailable_services_down"
                             if services_down else
                             "unavailable_not_profileable")
        record["note"] = ("activity service down during am profile"
                          if services_down else
                          "am profile refused (app likely not "
                          "profileable/debuggable from shell)")
        techniques.add("art_method_tracing", record["verdict"],
                       time.time() - started)
        force_stop(adb, args.package)
        return
    alive, died_after, services_at_death = settle(
        adb, args.package, collect)
    record["app_alive_at_collect_end"] = alive
    record["app_died_after_seconds"] = died_after
    record["services_alive_at_app_death"] = services_at_death
    adb.shell("am profile stop", f"am profile stop {args.package}",
              timeout=30)
    _rc, out, _err = adb.shell(
        "am profile trace size", f"stat -c %s {REMOTE_TRACE_PATH}",
        timeout=20)
    size_match = re.search(r"\b(\d+)\b", out)
    trace_bytes = int(size_match.group(1)) if size_match else None
    record["trace_bytes"] = trace_bytes
    if trace_bytes and trace_bytes <= MAX_TRACE_PULL_BYTES:
        with tempfile.TemporaryDirectory() as tmp:
            local = Path(tmp) / "dynamic5.trace"
            rc, _out, _err = adb.run(
                "am profile trace pull",
                ["pull", REMOTE_TRACE_PATH, str(local)], timeout=120)
            if rc == 0 and local.is_file():
                try:
                    record["method_census"] = \
                        parse_trace_method_census(local.read_bytes())
                except Exception as exc:
                    record["method_census_error"] = type(exc).__name__
            else:
                record["method_census"] = None
                record["pull_rc"] = rc
    elif trace_bytes:
        record["method_census"] = None
        record["note"] = "trace too large to pull; size only"
    adb.shell("am profile trace delete", f"rm -f {REMOTE_TRACE_PATH}",
              timeout=20)
    force_stop(adb, args.package)
    record["verdict"] = "ok" if record.get("method_census") else \
        "partial_size_only"
    techniques.add("art_method_tracing", record["verdict"],
                   time.time() - started,
                   {"trace_bytes": trace_bytes, "variant": variant})


_STRACE_ROW_RE = re.compile(
    r"^\s*[\d.]+\s+[\d.]+\s+(\d+)\s+(\d+)(?:\s+(\d+))?\s+"
    r"([a-z_][a-z0-9_]*)\s*$")


def strace_fallback(adb, steps, args, report, techniques, deadline,
                    component, probe):
    started = time.time()
    record = {"technique": "strace_syscall_census"}
    report["fallbacks"]["strace"] = record
    if not probe.get("present"):
        record["verdict"] = "unavailable_not_present"
        techniques.add("strace_syscall_census",
                       "unavailable_not_present", 0)
        return
    if time.time() > deadline:
        record["verdict"] = "skipped_deadline"
        techniques.add("strace_syscall_census", "skipped_deadline", 0)
        return
    pid, failure, launch_detail = _fallback_launch(
        adb, steps, args, component, deadline=deadline,
        records=report.setdefault("system_services", []),
        label="strace")
    record["app_pid_present"] = pid is not None
    record["launch"] = launch_detail
    if pid is None:
        record["verdict"] = failure or "launch_failed"
        techniques.add("strace_syscall_census", record["verdict"],
                       time.time() - started)
        force_stop(adb, args.package)
        return
    window = max(5, min(args.fallback_seconds, 30))
    record["window_seconds"] = window
    # -c summary only: syscall names + call/error counts. Raw trace
    # lines (which carry paths) are never requested or emitted.
    rc, out, err, seconds, error = run_cmd(
        adb.argv("shell",
                 f"timeout {window} strace -f -c -p {pid}"),
        timeout=window + 40)
    steps.add("strace -f -c", rc in (0, 124), seconds,
              {"returncode": rc, "stdout_bytes": len(out),
               "stderr_bytes": len(err)}, error)
    syscalls = {}
    for line in (out + "\n" + err).splitlines():
        match = _STRACE_ROW_RE.match(line)
        if match and match.group(4) != "total":
            syscalls[match.group(4)] = {
                "calls": int(match.group(2)),
                "errors": int(match.group(3)) if match.group(3) else 0,
            }
    record["syscall_census"] = dict(
        sorted(syscalls.items(),
               key=lambda kv: -kv[1]["calls"])[:80])
    record["unique_syscalls"] = len(syscalls)
    record["app_alive_after"] = adb.pidof(args.package) is not None
    force_stop(adb, args.package)
    record["verdict"] = "ok" if syscalls else "failed_no_summary"
    techniques.add("strace_syscall_census", record["verdict"],
                   time.time() - started,
                   {"unique_syscalls": len(syscalls),
                    "app_alive_after": record["app_alive_after"]})


_SIMPLEPERF_EVENTS = (
    "cpu-clock", "task-clock", "context-switches", "page-faults",
    "cpu-cycles", "instructions", "cache-references", "cache-misses",
    "branch-instructions", "branch-misses", "minor-faults",
    "major-faults", "sched:sched_switch", "raw_syscalls:sys_enter",
)


def simpleperf_fallback(adb, steps, args, report, techniques, deadline,
                        component, probe):
    started = time.time()
    record = {"technique": "simpleperf_stat"}
    report["fallbacks"]["simpleperf"] = record
    if not probe.get("present"):
        record["verdict"] = "unavailable_not_present"
        techniques.add("simpleperf_stat", "unavailable_not_present", 0)
        return
    if time.time() > deadline:
        record["verdict"] = "skipped_deadline"
        techniques.add("simpleperf_stat", "skipped_deadline", 0)
        return
    pid, failure, launch_detail = _fallback_launch(
        adb, steps, args, component, deadline=deadline,
        records=report.setdefault("system_services", []),
        label="simpleperf")
    record["app_pid_present"] = pid is not None
    record["launch"] = launch_detail
    if pid is None:
        record["verdict"] = failure or "launch_failed"
        techniques.add("simpleperf_stat", record["verdict"],
                       time.time() - started)
        force_stop(adb, args.package)
        return
    window = max(5, min(args.fallback_seconds, 20))
    record["window_seconds"] = window
    rc, out, err, seconds, error = run_cmd(
        adb.argv("shell",
                 f"timeout {window + 15} simpleperf stat "
                 f"--duration {window} -p {pid}"),
        timeout=window + 45)
    steps.add("simpleperf stat", rc in (0, 124), seconds,
              {"returncode": rc, "stdout_bytes": len(out),
               "stderr_bytes": len(err)}, error)
    counters = {}
    for line in (out + "\n" + err).splitlines():
        for event in _SIMPLEPERF_EVENTS:
            if event in line:
                number = re.search(r"([\d,]+(?:\.\d+)?)", line)
                if number:
                    counters[event] = number.group(1).replace(",", "")
    record["event_counters"] = counters
    record["app_alive_after"] = adb.pidof(args.package) is not None
    force_stop(adb, args.package)
    record["verdict"] = "ok" if counters else "failed_no_counters"
    techniques.add("simpleperf_stat", record["verdict"],
                   time.time() - started,
                   {"events_parsed": len(counters),
                    "app_alive_after": record["app_alive_after"]})


# --------------------------------------------------------------------------
# Markdown summary
# --------------------------------------------------------------------------


def _md_table(headers, rows):
    lines = ["| " + " | ".join(headers) + " |",
             "|" + "|".join("---" for _ in headers) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(
            str(cell).replace("|", "\\|") for cell in row) + " |")
    return lines


def render_md(report):
    lines = [
        "# Dynamic shape census (round 5, slice A)",
        "",
        f"- status: **{report.get('status')}**",
        f"- reason: {report.get('status_reason') or 'none'}",
        f"- package: `{report.get('package')}`",
        "- route: attach-after-launch (after-splash + immediate); "
        "app launches/settles with NO frida-server running, a "
        "fresh server instance (rotating start modes) is started "
        "only at attach time; control attach first on its own "
        "fresh instance; every launch waits for system-service "
        "recovery first; fallbacks only if Frida produced no "
        "census. No clicks, no playback, no screenshots.",
        "- boundary: shape only (counts, lengths, volumes, algorithm/"
        "class/method names, status classes, file categories, prefs "
        "key names). No keys/plaintext/URLs/hosts/tokens; no TLS "
        "interception, pinning defeat or anti-tamper bypass.",
        "",
        "## Technique verdicts",
        "",
    ]
    lines += _md_table(
        ["technique", "verdict", "seconds"],
        [[r.get("technique"), r.get("verdict"), r.get("seconds")]
         for r in report.get("techniques") or []])
    lines.append("")
    gate = report.get("apk_hash_gate") or {}
    env = report.get("environment") or {}
    lines += ["## Environment", ""]
    lines += _md_table(
        ["fact", "value"],
        [["apk_hash_gate", gate.get("verdict")],
         ["apk_size", gate.get("actual_size")],
         ["apk_sha256_prefix16", gate.get("actual_sha256_prefix16")]] +
        [[key, env.get(key)] for key in (
            "abi", "sdk", "android_release", "build_type",
            "adb_root_ok", "shell_uid", "package_installed",
            "package_version_name", "package_version_code",
            "install_ok") if key in env])
    lines.append("")

    frida_info = report.get("frida") or {}
    if frida_info:
        lines += ["## Frida server lifecycle", "",
                  f"- control verdict: "
                  f"{frida_info.get('control_verdict')}, successful "
                  f"mode: {frida_info.get('successful_server_mode')}, "
                  f"modes failed on attach: "
                  f"{frida_info.get('modes_failed_on_attach')}"]
        for instance in frida_info.get("server_instances") or []:
            lines.append(
                f"- instance {instance.get('label')}/"
                f"{instance.get('mode')}: "
                f"{instance.get('instance_verdict')}, "
                f"pid_present={instance.get('pid_present')}, "
                f"alive_after_2s="
                f"{instance.get('alive_after_2s_settle')}, "
                f"enumerate="
                f"{instance.get('enumerate_processes_count')}")
        lines.append("")
    service_records = report.get("system_services") or []
    if service_records:
        lines += ["## System-service recovery waits", ""]
        for record in service_records:
            lines.append(
                f"- {record.get('label')}: alive="
                f"{record.get('alive')}, already_alive="
                f"{record.get('already_alive')}, recovered="
                f"{record.get('recovered')}, waited="
                f"{record.get('waited_seconds')}s, polls="
                f"{record.get('polls')}, final={record.get('final')}")
        lines.append("")

    for attempt in report.get("frida_attempts") or []:
        lines += [f"## Frida attach attempt: {attempt.get('attempt')}",
                  ""]
        lines += _md_table(
            ["fact", "value"],
            [[key, attempt.get(key)] for key in (
                "verdict", "launch_method", "launch_total_time_ms",
                "services_alive_before_launch",
                "frida_server_running_at_launch",
                "settle_seconds_requested", "app_alive_after_settle",
                "app_died_during_settle_after_seconds",
                "services_alive_at_app_death",
                "server_mode", "attach_status", "attach_seconds",
                "server_alive_after_attach",
                "server_died_on_attach", "script_load_seconds",
                "collect_seconds_actual", "app_alive_at_collect_end",
                "app_died_after_attach_seconds", "snapshot_count",
                "hooks_installed", "hooks_absent", "hooks_failed",
                "verifier_discovery", "java_bridge_unavailable")
             if key in attempt])
        lines.append("")
        census = attempt.get("census") or {}
        verifier = census.get("verifier") or {}
        if verifier:
            lines += [
                f"- verifier discovery: {verifier.get('discovery')}, "
                f"class `{verifier.get('declaring_class')}`, "
                f"declared methods: "
                f"`{verifier.get('declared_methods')}`, hooked: "
                f"`{verifier.get('hooked_methods')}`", ""]
        counters = census.get("counters") or {}
        if counters:
            lines += ["### Census counters (top 60)", ""]
            lines += _md_table(
                ["counter", "count"],
                [[name, count] for name, count in
                 sorted(counters.items(), key=lambda kv: -kv[1])[:60]])
            lines.append("")
        labels = census.get("labels") or {}
        for group in ("cipher_algorithm", "messagedigest_algorithm",
                      "mac_algorithm", "signature_algorithm",
                      "keystore_type", "httpurlconnection_status_class",
                      "httpsurlconnection_status_class",
                      "okhttp_status_class", "prefs_key_names",
                      "verifier_d_return_kind",
                      "verifier_e_return_int_bucket",
                      "verifier_f_return_bool"):
            if labels.get(group):
                top = sorted(labels[group].items(),
                             key=lambda kv: -kv[1])[:25]
                lines.append(
                    f"- `{group}`: " + ", ".join(
                        f"{label}={count}" for label, count in top))
        if labels:
            lines.append("")
        hook_status = census.get("hook_status") or {}
        if hook_status:
            by_status = Counter(hook_status.values())
            lines += [f"- hook status by outcome: `{dict(by_status)}`",
                      ""]
        native = census.get("native") or {}
        modules = native.get("modules_seen") or {}
        target = modules.get("libdatastore_profile.so")
        if target:
            lines += [f"- libdatastore_profile.so: size "
                      f"{target.get('size')}, exports "
                      f"{target.get('export_count')}, JNI exports "
                      f"`{target.get('jni_exports')}`", ""]

    fallbacks = report.get("fallbacks") or {}
    if fallbacks:
        lines += ["## Fallbacks", ""]
        for name, record in fallbacks.items():
            lines.append(
                f"- {name}: **{record.get('verdict')}** "
                f"(trace_bytes={record.get('trace_bytes')}, "
                f"unique_syscalls={record.get('unique_syscalls')}, "
                f"events={len(record.get('event_counters') or {})})")
        lines.append("")
    probes = report.get("tool_probes") or {}
    if probes:
        lines += ["- tool probes: " + ", ".join(
            f"{name}={'present' if rec.get('present') else 'absent'}"
            for name, rec in probes.items()), ""]

    logcat = report.get("logcat") or {}
    if logcat:
        lines += ["## Logcat census (counts only)", ""]
        lines += _md_table(
            ["fact", "value"],
            [[key, logcat.get(key)] for key in (
                "total_lines", "app_pid_lines", "levels", "unique_tags",
                "keyword_categories", "exception_classes",
                "lines_containing_url_count_only") if key in logcat])
        lines.append("")
    hierarchy = report.get("hierarchy") or {}
    if hierarchy:
        lines += ["## Hierarchy shape", "",
                  f"- verdict: {hierarchy.get('verdict')}, nodes: "
                  f"{hierarchy.get('node_count')}, clickable: "
                  f"{hierarchy.get('clickable_count')}, text-present: "
                  f"{hierarchy.get('text_present_count')} "
                  f"(buckets {hierarchy.get('text_length_buckets')})",
                  f"- resource-id local names: "
                  f"`{hierarchy.get('resource_id_local_names')}`", ""]
    if report.get("dumpsys"):
        lines += ["## dumpsys shape", "", f"`{report['dumpsys']}`", ""]

    lines += ["## Steps", ""]
    lines += _md_table(
        ["step", "ok", "seconds", "error"],
        [[r.get("step"), r.get("ok"), r.get("seconds"),
          r.get("error") or "-"] for r in report.get("steps") or []])
    lines.append("")
    redaction = report.get("redaction") or {}
    lines += [
        "## Redaction", "",
        f"- source: {redaction.get('source')}",
        f"- residual total after prune: "
        f"{redaction.get('residual_total_after_prune')}",
        f"- dropped fields: {redaction.get('dropped_fields')}",
        f"- text streams: {redaction.get('text_streams')}",
        "",
        "Unverified until CI. Attach windows miss splash-time calls "
        "made before attach (immediate window narrows, not closes, "
        "that gap); socket byte volumes are process-wide (ads/SDK "
        "included); abstract/interface hooks can undercount "
        "overrides; obfuscated OkHttp/Media3 names resolve absent.",
    ]
    return "\n".join(lines) + "\n"


def render_hierarchy_text(hierarchy):
    lines = ["# Hierarchy shape census (round 5)",
             "# shape only: no UI text, no raw XML", ""]
    for key in sorted(hierarchy or {}):
        lines.append(f"{key}: {hierarchy[key]}")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Main orchestration
# --------------------------------------------------------------------------


def run(args):
    started = time.time()
    deadline = started + args.deadline_seconds
    steps = Steps()
    techniques = Techniques()
    report = {
        "tool": "dynamic5.py",
        "round": 5,
        "slice": "A (dynamic v2: attach-after-launch + fallbacks)",
        "status": "failed",
        "status_reason": None,
        "exit_code": 0,
        "package": args.package,
        "boundary": ("shape only: counts, lengths, byte volumes, "
                     "algorithm/class/method names, status classes, "
                     "file categories, prefs key names; no keys/"
                     "plaintext/URLs/hosts/tokens; no TLS "
                     "interception, pinning defeat, anti-tamper "
                     "bypass, repackaging or screenshots"),
        "session_flow": ("hash-gated install, normal launch, settle "
                         "on home, census window, force-stop; no "
                         "catalogue/event/ad clicks, no playback"),
        "pinned_frida": {
            "version": EXPECTED_FRIDA_VERSION,
            "server_asset_x86_64":
                f"frida-server-{EXPECTED_FRIDA_VERSION}-"
                "android-x86_64.xz",
            "pip_frida": f"frida=={EXPECTED_FRIDA_VERSION}",
            "note": ("client and server versions must match exactly; "
                     "16.x bundles the Java bridge Frida 17 removed"),
        },
        "apk": None,
        "apk_hash_gate": None,
        "environment": {},
        "system_services": [],
        "frida": {},
        "frida_attempts": [],
        "tool_probes": {},
        "fallbacks": {},
        "logcat": None,
        "hierarchy": None,
        "dumpsys": None,
        "techniques": techniques.records,
        "steps": steps.records,
        "limitations": [
            "attach windows miss calls made before attach; the "
            "immediate window narrows but does not close the "
            "splash-time gap (verifier d/e/f may already have run)",
            "socket byte volumes are process-wide, ads/SDK included; "
            "not proof of app-backend traffic",
            "abstract/interface method hooks can undercount overrides",
            "obfuscated OkHttp/Media3 class names resolve as absent",
            "RegisterNatives/JNI_OnLoad counters usually predate "
            "attach and honestly read zero; module/export census is "
            "the native evidence in attach mode",
            "home-screen idle only: playback-path APIs may not fire "
            "without interaction, by design",
        ],
    }
    streams = {"logcat_text": None, "hierarchy_text": None}
    adb = Adb(find_adb(args.adb), args.serial, steps)
    try:
        if not apk_hash_gate(args, report, steps):
            report["status"] = "apk_hash_gate_failed"
            report["status_reason"] = (
                "APK missing or size/SHA-256 mismatch against pinned "
                "values; nothing was installed or run")
            report["exit_code"] = 2
            return report, streams
        if not probe_environment(adb, steps, report):
            report["status_reason"] = "no ready adb device"
            techniques.add("emulator_device", "unavailable", 0)
            return report, streams
        if not ensure_installed(adb, steps, args, report):
            report["status_reason"] = (
                "package not installed and APK install did not succeed")
            techniques.add("apk_install", "failed", 0)
            return report, streams

        # A prior leg (or a system_server restart) may leave
        # services down; ride that out before resolving/launching
        # anything, bounded by the soft deadline.
        wait_for_services(adb, steps, "pre-census", timeout=90,
                          deadline=deadline,
                          records=report["system_services"])
        component, activity = resolve_launcher(adb, args.package)
        report["environment"]["launcher_activity"] = activity
        report["environment"]["launcher_component_resolved"] = \
            component is not None

        probes = probe_fallback_tools(adb, steps, report, techniques)
        adb.run("logcat clear", ["logcat", "-c"], timeout=30)

        collect = max(10, min(args.collect_seconds, 120))
        client = FridaClient(adb, steps, args, report, techniques,
                             deadline)
        frida_ready = client.prepare()
        attempts = []
        if frida_ready:
            client.control_attach()
            plan = []
            if args.attempts in ("both", "after-splash"):
                plan.append(("after_splash",
                             max(0, min(args.settle_seconds, 60)), True))
            if args.attempts in ("both", "immediate"):
                plan.append(("immediate",
                             max(0, min(args.immediate_settle_seconds,
                                        10)), False))
            for name, settle_seconds, capture in plan:
                attempt = client.attach_attempt(
                    name, settle_seconds, collect, component,
                    capture_hierarchy=capture)
                attempts.append(attempt)
                if capture and attempt.get("hierarchy"):
                    report["hierarchy"] = attempt.pop("hierarchy")
        else:
            techniques.add("frida_attach_after_splash", "skipped", 0,
                           {"reason": "frida client/server not ready"})
            techniques.add("frida_attach_immediate", "skipped", 0,
                           {"reason": "frida client/server not ready"})
        report["frida_attempts"] = attempts
        census_attempts = [a for a in attempts if a.get("census")]

        if census_attempts:
            best = max(census_attempts,
                       key=lambda a: a.get("snapshot_count") or 0)
            report["status"] = "frida_ok" if best["verdict"] == "ok" \
                else "frida_partial"
            report["status_reason"] = (
                f"census from {best['attempt']} attempt "
                f"(verdict {best['verdict']})")
            for name in ("art_method_tracing", "strace_syscall_census",
                         "simpleperf_stat"):
                techniques.add(name, "skipped_frida_ok", 0)
        else:
            report["status_reason"] = (
                "no Frida attach attempt produced a census "
                f"(control={report['frida'].get('control_verdict')}, "
                "attempts="
                f"{[a.get('verdict') for a in attempts]}, "
                "modes_failed_on_attach="
                f"{report['frida'].get('modes_failed_on_attach')}); "
                "fallbacks ran, each waiting for system-service "
                "recovery first (verdicts in techniques)")
            art_trace_fallback(adb, steps, args, report, techniques,
                               deadline, component)
            strace_fallback(adb, steps, args, report, techniques,
                            deadline, component, probes["strace"])
            simpleperf_fallback(adb, steps, args, report, techniques,
                                deadline, component,
                                probes["simpleperf"])
            fallback_ok = any(
                rec.get("verdict") in ("ok", "partial_size_only")
                for rec in report["fallbacks"].values())
            report["status"] = "fallback" if fallback_ok else "failed"

        # Hierarchy shape if no attempt captured it (Frida failed,
        # or immediate-only plan): one plain launch + home settle.
        last_pid = None
        for attempt in attempts:
            last_pid = attempt.pop("_pid", None) or last_pid
        if report["hierarchy"] is None and time.time() < deadline:
            h_started = time.time()
            pid, failure, launch_detail = _fallback_launch(
                adb, steps, args, component,
                settle_seconds=max(0, min(args.settle_seconds, 60)),
                deadline=deadline,
                records=report["system_services"], label="hierarchy")
            if pid is not None:
                last_pid = pid
                report["hierarchy"] = capture_hierarchy_shape(adb, steps)
                if not report["dumpsys"]:
                    report["dumpsys"] = dumpsys_shape(adb, args.package)
            else:
                report["hierarchy"] = {
                    "verdict": failure or "launch_failed",
                    "launch": launch_detail,
                    "note": "hierarchy launch failed after "
                            "service-recovery waits + one retry"}
            techniques.add(
                "hierarchy_shape",
                (report["hierarchy"] or {}).get("verdict",
                                                "not_captured"),
                time.time() - h_started)
            force_stop(adb, args.package)
        elif report["hierarchy"] is not None:
            techniques.add("hierarchy_shape",
                           report["hierarchy"].get("verdict", "ok"), 0)

        # Logcat census + gated text stream (always: context even
        # when Frida succeeded).
        app_pid = adb.pidof(args.package) or last_pid
        rc, out, _err, seconds, error = run_cmd(
            adb.argv("logcat", "-d", "-v", "threadtime"), timeout=120)
        steps.add("logcat dump", rc == 0, seconds,
                  {"stdout_bytes": len(out)}, error)
        report["logcat"] = census_logcat(out, app_pid)
        capped_lines = out.splitlines()[:MAX_LOGCAT_TEXT_LINES]
        capped = "\n".join(capped_lines)
        if len(capped.encode("utf-8", "replace")) > \
                MAX_LOGCAT_TEXT_BYTES:
            capped = capped.encode(
                "utf-8", "replace")[:MAX_LOGCAT_TEXT_BYTES].decode(
                    "utf-8", "replace")
        streams["logcat_text"] = (
            f"# logcat threadtime, redacted; capped at "
            f"{MAX_LOGCAT_TEXT_LINES} lines / "
            f"{MAX_LOGCAT_TEXT_BYTES} bytes; raw stream residual-"
            f"gated by redact4.py before writing\n" + capped + "\n")
        techniques.add("logcat_census", "ok", seconds,
                       {"total_lines":
                        report["logcat"]["total_lines"]})
        if report["hierarchy"] is None:
            report["hierarchy"] = {
                "verdict": "not_captured",
                "note": "no after-splash attempt reached the "
                        "hierarchy capture point"}
        streams["hierarchy_text"] = render_hierarchy_text(
            report["hierarchy"])
        force_stop(adb, args.package)
    except Exception as exc:  # evidence script must never kill the leg
        report["status"] = "failed"
        report["status_reason"] = redact_text(
            f"unexpected: {exc!r}")[:500]
        steps.add("unexpected error", False, time.time() - started,
                  error="".join(traceback.format_exception(
                      type(exc), exc, exc.__traceback__))[-1000:])
    finally:
        try:
            if adb.adb and report["environment"].get("device_ready"):
                stop_frida_server(adb, steps)
        except Exception:
            pass
        report["elapsed_seconds"] = round(time.time() - started, 1)
    return report, streams


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", default=None,
                        help="path to the APK; hash-gated against "
                             "pinned size/SHA-256 before install")
    parser.add_argument("--out-dir", default="out",
                        help="directory for dynamic5 outputs")
    parser.add_argument("--package", default=DEFAULT_PACKAGE)
    parser.add_argument("--frida-server", default=None,
                        help="path to decompressed frida-server "
                             "binary (pinned 16.7.19, emulator arch)")
    parser.add_argument("--agent", default=None,
                        help="frida agent JS (default: "
                             "frida_census5.js next to this script)")
    parser.add_argument("--adb", default=None,
                        help="adb path (default: $ADB, PATH, "
                             "$ANDROID_HOME/platform-tools/adb)")
    parser.add_argument("--serial", default=None,
                        help="adb serial (internal only, never emitted)")
    parser.add_argument("--attempts", default="both",
                        choices=("both", "after-splash", "immediate"),
                        help="attach windows to try (default both)")
    parser.add_argument("--settle-seconds", type=int, default=20,
                        help="after-splash settle on home (clamped "
                             "0-60)")
    parser.add_argument("--immediate-settle-seconds", type=int,
                        default=1,
                        help="immediate-window settle (clamped 0-10)")
    parser.add_argument("--collect-seconds", type=int, default=35,
                        help="census window per attempt (clamped "
                             "10-120)")
    parser.add_argument("--fallback-seconds", type=int, default=20,
                        help="fallback census window (clamped per "
                             "technique)")
    parser.add_argument("--deadline-seconds", type=int, default=1100,
                        help="overall soft deadline; techniques past "
                             "it record skipped_deadline")
    parser.add_argument("--expected-size", type=int,
                        default=EXPECTED_APK_SIZE,
                        help="APK hash-gate size (pinned round-4 "
                             "value by default)")
    parser.add_argument("--expected-sha256",
                        default=EXPECTED_APK_SHA256,
                        help="APK hash-gate SHA-256 (pinned round-4 "
                             "value by default)")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+",
                        args.package):
        parser.error(f"implausible package name: {args.package}")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", args.expected_sha256 or ""):
        parser.error("--expected-sha256 must be 64 hex chars")

    report, streams = run(args)
    exit_code = report.get("exit_code", 0)

    # Redact everything, residual-scan, drop failing leaves/streams.
    # The redaction record is added after pruning (category names,
    # counts and our own field paths only).
    report = GATE.redact_obj(report)
    report, dropped = GATE.prune(report)
    residual_after = GATE.residual_counts(report)
    stream_records = []
    gated_streams = {}
    for label, filename in (
            ("logcat_text", "dynamic5-logcat-redacted.txt"),
            ("hierarchy_text", "dynamic5-hierarchy-shape.txt")):
        raw = streams.get(label)
        if raw is None:
            gated_streams[filename] = (
                f"# {label} not produced (see dynamic5.json "
                f"status_reason)\n")
            stream_records.append({"stream": label, "dropped": True,
                                   "reason": "not produced",
                                   "residual_counts": None})
        else:
            gated, record = GATE.gate_text_stream(raw, label)
            gated_streams[filename] = gated
            stream_records.append(record)
    report["redaction"] = {
        "source": GATE.source,
        "redact4_import_error": GATE.import_error,
        "residual_counts_after_prune": residual_after,
        "residual_total_after_prune": residual_after["total"],
        "dropped_fields": dropped[:100],
        "dropped_field_count": len(dropped),
        "text_streams": stream_records,
    }

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "dynamic5.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True)
        + "\n", encoding="utf-8")
    markdown = redact_text(render_md(report))
    if GATE.residual_counts(markdown)["total"] > 0:
        markdown = (
            "# Dynamic shape census (round 5, slice A)\n\n"
            f"- status: **{report.get('status')}**\n"
            "- markdown summary withheld: residual scan failed after "
            "redaction; see dynamic5.json\n")
    (out_dir / "dynamic5.md").write_text(markdown, encoding="utf-8")
    for filename, text in gated_streams.items():
        (out_dir / filename).write_text(text, encoding="utf-8")
    print(f"wrote {out_dir / 'dynamic5.json'} (+ .md, logcat, "
          f"hierarchy shape; status={report.get('status')}, "
          f"exit={exit_code})")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
