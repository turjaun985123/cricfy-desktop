#!/usr/bin/env python3
"""Dynamic shape census (round 4, slice B) for the Cricfy TV APK. CI only.

Runs the hash-gated APK on a CI emulator and censuses WHICH APIs and
algorithms it calls at startup: counts, input/output lengths, timing
aggregates, class/method/algorithm names, library basenames and HTTP
status codes. Outputs:

  <out-dir>/dynamic4.json   machine-readable census + step record
  <out-dir>/dynamic4.md     human summary of the same

HARD BOUNDARY: no keys, plaintext, URLs, hosts, tokens, preference
keys/values, file paths or SQL are ever emitted; no TLS interception,
no certificate-pinning defeat, no anti-tamper bypass. The Frida agent
(re/frida_census.js) aggregates counts/lengths in-process and never
sends argument string values except algorithm/class/library names
and status codes. Logcat fallback output is parsed in memory into
counts/categories only; raw lines are never written. Every output
passes redaction (re/redact4.py when present, local strict fallback
otherwise) plus a residual scan; any field failing the scan is
dropped and its path recorded.

Route 1 (Frida): adb root check (google_apis emulator images allow
it; google_apis_playstore images do not), push the workflow-supplied
frida-server, spawn the package, load frida_census.js, resume,
collect 60-90 s of aggregated snapshots, kill. No taps: startup
behaviour only, nothing that could trigger playback, purchases or
account flows.

Pinned Frida route (coordinator wires the workflow):
  frida-server asset  frida-server-16.7.19-android-x86_64.xz
                      (pattern frida-server-<ver>-android-<arch>.xz;
                      arch x86_64 for the CI emulator, arm64 for
                      arm64 images), SHA-256 recorded by the workflow
                      and re-recorded here from the pushed file.
  pip                 frida==16.7.19  (required; this script imports
                      only the frida package)
                      frida-tools==12.5.0 (optional CLI parity; not
                      imported here, and must not drag frida to 17.x)
  Why 16.x, not 17.x: Frida 17 removed the Java bridge from the
  GumJS runtime, so a raw script load has no Java global unless the
  agent is bundled with frida-java-bridge via frida-compile. 16.7.19
  is the last 16-line release and bundles the bridge. The client
  frida version must match the frida-server version exactly; a
  mismatch is recorded and the route usually fails to spawn.

Route 2 (fallback, clearly labelled): if Frida is infeasible for any
recorded reason, launch via the launcher intent and census shape
from logcat (threadtime parse: levels, tags, exception classes,
keyword categories), an `am profile` method-trace attempt (success +
trace size only; the trace itself is deleted on-device, never
pulled), and dumpsys gfxinfo/meminfo numbers.

Robustness mirrors rea_deep.py/deep3_native.py: every step is
recorded, failures are isolated, and the script exits 0 with a
status JSON (frida_ok / fallback / failed + reason) whenever the
outputs could be written. Only unusable arguments exit nonzero.
Stdlib only, plus the workflow-installed frida package on route 1.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import traceback
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

EXPECTED_FRIDA_VERSION = "16.7.19"
EXPECTED_FRIDA_TOOLS_VERSION = "12.5.0"
FRIDA_SERVER_ASSET_PATTERN = "frida-server-<version>-android-<arch>.xz"
# Basename must stay <= 15 chars: the kernel truncates comm to 15
# chars, so `pidof <longer-name>` may never match the running server
# (the old "frida-server-census" was 19). start/stop derive the pidof
# argument from this same constant so path and lookup cannot drift.
REMOTE_SERVER_NAME = "frida-census"
REMOTE_SERVER_PATH = f"/data/local/tmp/{REMOTE_SERVER_NAME}"
REMOTE_TRACE_PATH = "/data/local/tmp/dynamic4-census.trace"
DEFAULT_PACKAGE = "app.cricfy.tv"

# --------------------------------------------------------------------------
# Redaction: re/redact4.py (slice A) when present, strict local fallback.
# The local residual scan always runs as well: this slice's boundary
# forbids hosts outright, which is stricter than earlier rounds.
# --------------------------------------------------------------------------

_URL_RE = re.compile(r"https?://[^\s\"'<>\)\]\}]+")
_WWW_RE = re.compile(r"\bwww\.[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b")
_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{8,}")
_TOKEN_ASSIGN_RE = re.compile(
    r"(?i)\b(token|secret|password|passwd|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|client[_-]?secret|auth|cookie|session)\b\s*[:=]\s*[^\s\"',;]{4,}")
_LONG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{40,}\b")
_LONG_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")
_QUOTED_OPAQUE_RE = re.compile(r'"([A-Za-z0-9+/=_-]{32,})"')
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")


def _looks_opaque(text):
    if len(text) < 40:
        return False
    return (any(c.isdigit() for c in text) and any(c.isupper() for c in text)
            and any(c.islower() for c in text)
            and (any(c in "+/=" for c in text) or len(text) >= 56))


def _local_redact_text(text):
    if not isinstance(text, str):
        text = str(text)
    text = _URL_RE.sub("{redacted-url}", text)
    text = _WWW_RE.sub("{redacted-host}", text)
    text = _EMAIL_RE.sub("{redacted-email}", text)
    text = _JWT_RE.sub("{redacted-jwt}", text)
    text = _BEARER_RE.sub("Bearer {redacted}", text)
    text = _TOKEN_ASSIGN_RE.sub(lambda m: f"{m.group(1)}={{redacted}}", text)
    # Exactly-64 hex is a SHA-256 digest shape: evidence we keep.
    text = _LONG_HEX_RE.sub(
        lambda m: m.group(0) if len(m.group(0)) == 64 else "{redacted-hex}", text)
    text = _LONG_B64_RE.sub(
        lambda m: "{redacted-base64}" if _looks_opaque(m.group(0)) else m.group(0),
        text)

    def _quoted(match):
        inner = match.group(1)
        if len(inner) == 64 and re.fullmatch(r"[0-9a-fA-F]{64}", inner):
            return match.group(0)
        mixed = (any(c.isdigit() for c in inner) and any(c.isupper() for c in inner)
                 and any(c.islower() for c in inner))
        return '"{redacted-opaque}"' if mixed else match.group(0)

    return _QUOTED_OPAQUE_RE.sub(_quoted, text)


def _local_redact_obj(obj):
    return json.loads(_local_redact_text(json.dumps(obj, ensure_ascii=False)))


def _local_residual_categories(text):
    """Category names only; matched values are never returned."""
    categories = set()
    if _URL_RE.search(text):
        categories.add("url")
    if _WWW_RE.search(text):
        categories.add("www-host")
    if _EMAIL_RE.search(text):
        categories.add("email")
    if _JWT_RE.search(text):
        categories.add("jwt")
    if _BEARER_RE.search(text):
        categories.add("bearer")
    if _TOKEN_ASSIGN_RE.search(text):
        categories.add("token-assignment")
    for match in _LONG_HEX_RE.finditer(text):
        if len(match.group(0)) != 64:
            categories.add("long-hex")
            break
    for match in _LONG_B64_RE.finditer(text):
        if _looks_opaque(match.group(0)):
            categories.add("long-base64")
            break
    for match in _QUOTED_OPAQUE_RE.finditer(text):
        inner = match.group(1)
        if len(inner) == 64 and re.fullmatch(r"[0-9a-fA-F]{64}", inner):
            continue
        if (any(c.isdigit() for c in inner) and any(c.isupper() for c in inner)
                and any(c.islower() for c in inner)):
            categories.add("quoted-opaque")
            break
    # IPv4 literals, excluding version-shaped quads in our own metadata
    # (e.g. "16.7.19" is three parts; a real quad here is a host).
    if _IPV4_RE.search(text):
        categories.add("ipv4")
    return categories


class Redactor:
    """redact4.py if importable with the expected surface, else local.

    Slice A's module provides redact_text/redact_obj plus a residual
    scan whose exact name is probed from a candidate list; its
    findings are normalised to category names only (finding values,
    which could echo matched material, are never copied out).
    """

    RESIDUAL_FN_CANDIDATES = (
        "residual_scan", "scan_residual", "scan_residuals",
        "residual_findings", "find_residuals", "check_residual",
        "residual_check", "scan_for_residuals",
    )

    def __init__(self):
        self.source = "local-fallback"
        self._redact_text = _local_redact_text
        self._redact_obj = _local_redact_obj
        self._residual_fn = None
        self.import_error = None
        try:
            import redact4  # noqa: PLC0415  (slice A, same directory)
        except Exception as exc:  # absent until slice A lands / in CI order
            self.import_error = type(exc).__name__
            return
        text_fn = getattr(redact4, "redact_text", None)
        obj_fn = getattr(redact4, "redact_obj", None)
        if callable(text_fn) and callable(obj_fn):
            self._redact_text = text_fn
            self._redact_obj = obj_fn
            self.source = "re/redact4.py"
            for name in self.RESIDUAL_FN_CANDIDATES:
                candidate = getattr(redact4, name, None)
                if callable(candidate):
                    self._residual_fn = candidate
                    self.source = f"re/redact4.py (+{name})"
                    break
        else:
            self.import_error = "redact4 present but redact_text/redact_obj missing"

    def redact_text(self, text):
        try:
            return str(self._redact_text(text))
        except Exception:
            return _local_redact_text(text)

    def redact_obj(self, obj):
        try:
            return self._redact_obj(obj)
        except Exception:
            return _local_redact_obj(obj)

    def residual_categories(self, obj):
        """Union of the strict local scan and redact4's scan, as
        sanitised category names."""
        if isinstance(obj, str):
            text = obj
        else:
            text = json.dumps(obj, ensure_ascii=False, default=str)
        categories = _local_residual_categories(text)
        if self._residual_fn is not None:
            findings = None
            for argument in (obj, text):
                try:
                    findings = self._residual_fn(argument)
                    break
                except Exception:
                    continue
            categories |= self._normalise_findings(findings)
        return categories

    @staticmethod
    def _normalise_findings(findings):
        categories = set()
        if findings is None or findings is False:
            return categories
        if findings is True:
            return {"redact4-residual"}
        if isinstance(findings, dict):
            if findings.get("ok") is True or findings.get("clean") is True:
                return categories
            if isinstance(findings.get("total"), (int, float)):
                # redact4.residual_scan shape: {category: count, total: n}
                if not findings["total"]:
                    return categories
                return {f"redact4:{key}" for key, value in findings.items()
                        if key != "total" and value
                        and re.fullmatch(r"[A-Za-z0-9_.\-]{1,48}", str(key))}
            nested = None
            for key in ("findings", "residuals", "matches", "hits", "categories"):
                if isinstance(findings.get(key), (list, tuple, set)):
                    nested = findings[key]
                    break
            if nested is None:
                # A mapping of category -> count/list is the other
                # plausible shape; keys are category names.
                nested = [k for k, v in findings.items()
                          if k not in ("ok", "clean") and v]
            findings = nested
        if isinstance(findings, (list, tuple, set)):
            for item in findings:
                label = None
                if isinstance(item, str):
                    label = item
                elif isinstance(item, dict):
                    for key in ("category", "kind", "type", "rule", "name"):
                        if isinstance(item.get(key), str):
                            label = item[key]
                            break
                if label and re.fullmatch(r"[A-Za-z0-9_.\-]{1,48}", label):
                    categories.add(f"redact4:{label}")
                else:
                    categories.add("redact4-residual")
        return categories

    def prune(self, obj, path="", dropped=None):
        """Drop any leaf field failing the residual scan; recurse
        into containers so one bad leaf does not nuke a section.
        Returns (pruned_obj, dropped_paths)."""
        if dropped is None:
            dropped = []
        if not self.residual_categories(obj):
            return obj, dropped
        if isinstance(obj, dict):
            kept = {}
            for key, value in obj.items():
                child_path = f"{path}.{key}" if path else str(key)
                if not self.residual_categories(value):
                    kept[key] = value
                elif isinstance(value, (dict, list)):
                    kept[key], _ = self.prune(value, child_path, dropped)
                else:
                    dropped.append(child_path)
            return kept, dropped
        if isinstance(obj, list):
            kept = []
            for index, value in enumerate(obj):
                child_path = f"{path}[{index}]"
                if not self.residual_categories(value):
                    kept.append(value)
                elif isinstance(value, (dict, list)):
                    pruned, _ = self.prune(value, child_path, dropped)
                    kept.append(pruned)
                else:
                    dropped.append(child_path)
            return kept, dropped
        dropped.append(path or "(root)")
        return None, dropped


REDACTOR = Redactor()


def redact_text(text):
    return REDACTOR.redact_text(text)


def sha256_prefix16_file(path):
    """First 16 hex chars of the SHA-256. redact4 redacts hex >= 32
    chars with no digest exception, so full digests never enter the
    report; the workflow records the full frida-server/APK hashes."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()[:16]


# --------------------------------------------------------------------------
# Step recording + subprocess plumbing. Raw stdout/stderr are never
# emitted: records carry return code, byte counts and parsed facts.
# --------------------------------------------------------------------------


class Steps:
    def __init__(self):
        self.records = []

    def add(self, step, ok, seconds, detail=None, error=None):
        record = {
            "step": step,
            "ok": bool(ok),
            "seconds": round(seconds, 2),
        }
        if detail is not None:
            record["detail"] = detail
        if error:
            record["error"] = redact_text(str(error))[:500]
        self.records.append(record)
        return record


def run_cmd(argv, timeout=60):
    """Returns (returncode_or_None, stdout, stderr, seconds, error).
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
        return None, out, err, time.time() - started, f"timeout after {timeout}s"
    except OSError as exc:
        return None, "", "", time.time() - started, repr(exc)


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
                if re.fullmatch(r"[A-Za-z0-9_.\-,]{0,96}", o.strip()) else "(other)"})
        value = out.strip() if rc == 0 else ""
        return value[:96] if re.fullmatch(r"[A-Za-z0-9_.\-,]{0,96}", value) else ""

    def pidof(self, name):
        # run_cmd returns 5 values (rc, out, err, seconds, error);
        # Adb.run/shell are the 3-value wrappers. Unpacking 3 here
        # raised ValueError and killed the dynamic leg (CI 50047211145).
        rc, out, _err, _seconds, _error = run_cmd(
            self.argv("shell", f"pidof {name}"), timeout=20)
        if rc != 0:
            return None
        match = re.search(r"\b(\d+)\b", out)
        return int(match.group(1)) if match else None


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
# Environment probe: device, ABI, adb root, install
# --------------------------------------------------------------------------


def probe_environment(adb, steps, args, report):
    env = report["environment"]
    if not adb.adb:
        steps.add("locate adb", False, 0, error="adb not found")
        return False
    env["adb_found"] = True

    rc, out, _err, seconds, error = run_cmd([adb.adb, "devices"], timeout=30)
    devices = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2:
            devices.append((parts[0], parts[1]))
    states = Counter(state for _serial, state in devices)
    env["device_count"] = len(devices)
    env["device_states"] = dict(states)
    steps.add("adb devices", rc == 0, seconds,
              {"device_count": len(devices), "states": dict(states)}, error)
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

    # adb root: works on google_apis / userdebug images, refused on
    # google_apis_playstore / user images. Either outcome is recorded;
    # frida-server needs root (or an already-running server) to spawn.
    rc, out, err, seconds, error = run_cmd(adb.argv("root"), timeout=60)
    root_reply = (out + err).strip()
    env["adb_root_reply_category"] = (
        "restarting-as-root" if "restarting adbd as root" in root_reply else
        "already-root" if "already running as root" in root_reply else
        "refused" if "cannot run as root" in root_reply else "other")
    steps.add("adb root", rc == 0, seconds,
              {"reply_category": env["adb_root_reply_category"]}, error)
    adb.run("adb wait-for-device after root", ["wait-for-device"], timeout=60)
    rc, out, _err = adb.shell(
        "adb shell id", "id", timeout=20,
        detail_fn=lambda o, e, r: {
            "uid": (re.search(r"uid=(\d+)", o) or [None, None])[1]})
    uid_match = re.search(r"uid=(\d+)", out)
    env["shell_uid"] = int(uid_match.group(1)) if uid_match else None
    env["adb_root_ok"] = env["shell_uid"] == 0
    return True


def ensure_installed(adb, steps, args, report):
    package = args.package
    rc, out, _err = adb.shell(
        "pm path (pre-install)", f"pm path {package}", timeout=30,
        detail_fn=lambda o, e, r: {"installed": bool(o.strip())})
    report["environment"]["package_installed_before"] = bool(out.strip())

    apk = Path(args.apk) if args.apk else None
    if apk is not None and apk.is_file():
        report["apk"] = {
            "basename": apk.name,
            "size": apk.stat().st_size,
            "sha256_prefix16": sha256_prefix16_file(apk),
        }

        def install_detail(out_text, err_text, rc_value):
            failure = re.search(r"INSTALL_FAILED_[A-Z_]+", out_text + err_text)
            return {
                "success": "Success" in out_text,
                "failure_code": failure.group(0) if failure else None,
            }

        rc, out, err = adb.run(
            "adb install", ["install", "-r", str(apk)], timeout=300,
            detail_fn=install_detail)
        report["environment"]["install_ok"] = "Success" in out
        if "Success" not in out:
            failure = re.search(r"INSTALL_FAILED_[A-Z_]+", out + err)
            report["environment"]["install_failure_code"] = (
                failure.group(0) if failure else None)
    else:
        steps.add("adb install", False, 0,
                  error="APK missing; relying on pre-installed package")
        report["environment"]["install_ok"] = False

    rc, out, _err = adb.shell(
        "pm path (post-install)", f"pm path {package}", timeout=30,
        detail_fn=lambda o, e, r: {"installed": bool(o.strip())})
    installed = bool(out.strip())
    report["environment"]["package_installed"] = installed
    if installed:
        _rc, dump, _e = adb.shell(
            "dumpsys package (version)", f"dumpsys package {package}",
            timeout=60,
            detail_fn=lambda o, e, r: {"stdout_bytes": len(o)})
        version_name = re.search(r"versionName=([A-Za-z0-9_.\-]+)", dump)
        version_code = re.search(r"versionCode=(\d+)", dump)
        report["environment"]["package_version_name"] = (
            version_name.group(1) if version_name else None)
        report["environment"]["package_version_code"] = (
            int(version_code.group(1)) if version_code else None)
    return installed


def wake_device(adb):
    adb.shell("wake keyevent", "input keyevent KEYCODE_WAKEUP", timeout=20)
    adb.shell("dismiss keyguard", "wm dismiss-keyguard", timeout=20)


def force_stop(adb, package):
    adb.shell("am force-stop", f"am force-stop {package}", timeout=30)


def dumpsys_shape(adb, package):
    """gfxinfo/meminfo numbers only."""
    shape = {}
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
# Route 1: Frida
# --------------------------------------------------------------------------


def start_frida_server(adb, steps, args, report):
    """Push + start frida-server if a path was supplied. Returns True
    when a server should be reachable (pushed here, or possibly
    already running when no path was given)."""
    info = report["frida"]
    if not args.frida_server:
        steps.add("frida-server push", False, 0,
                  error="no --frida-server supplied; trying any "
                        "already-running server")
        info["server_supplied"] = False
        return True
    server = Path(args.frida_server)
    info["server_supplied"] = True
    info["server_basename"] = server.name
    if not server.is_file():
        steps.add("frida-server push", False, 0,
                  error=f"frida-server file not found: {server.name}")
        return False
    info["server_size"] = server.stat().st_size
    info["server_sha256_prefix16"] = sha256_prefix16_file(server)
    # Kill any stale census server from an earlier leg first.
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
        timeout=30,
        detail_fn=lambda o, e, r: {"version": o.strip()[:32]})
    version = out.strip()
    info["server_version_on_device"] = (
        version if re.fullmatch(r"\d+\.\d+\.\d+", version) else None)
    adb.shell(
        "frida-server start",
        f"nohup {REMOTE_SERVER_PATH} >/dev/null 2>&1 </dev/null & echo started",
        timeout=30)
    deadline = time.time() + 20
    pid = None
    while time.time() < deadline:
        pid = adb.pidof(REMOTE_SERVER_NAME)
        if pid:
            break
        time.sleep(1)
    info["server_pid_present"] = pid is not None
    steps.add("frida-server running", pid is not None, 0,
              {"pid_present": pid is not None,
               "version_on_device": info["server_version_on_device"]})
    return pid is not None


def stop_frida_server(adb, steps, quiet=False):
    pid = adb.pidof(REMOTE_SERVER_NAME)
    if pid:
        adb.shell("frida-server kill", f"kill {pid}", timeout=20)
    elif not quiet:
        steps.add("frida-server kill", True, 0, {"pid_present": False})


def frida_route(adb, steps, args, report, deadline):
    """Returns (ok, reason). On ok, report['frida']['census'] holds
    the final aggregated snapshot from frida_census.js."""
    info = report["frida"]
    package = args.package
    started = time.time()
    try:
        import frida  # noqa: PLC0415  (workflow-installed, pinned)
    except Exception as exc:
        steps.add("import frida", False, 0, error=repr(exc))
        return False, f"frida python package not importable ({type(exc).__name__})"
    try:
        from importlib import metadata as importlib_metadata
        info["python_frida_version"] = importlib_metadata.version("frida")
    except Exception:
        info["python_frida_version"] = getattr(frida, "__version__", None)
    info["expected_frida_version"] = EXPECTED_FRIDA_VERSION
    info["version_match_expected"] = (
        info["python_frida_version"] == EXPECTED_FRIDA_VERSION)
    steps.add("import frida", True, time.time() - started,
              {"version": info["python_frida_version"],
               "expected": EXPECTED_FRIDA_VERSION})

    if not start_frida_server(adb, steps, args, report):
        return False, "frida-server could not be pushed/started"

    js_path = Path(__file__).resolve().parent / "frida_census.js"
    if not js_path.is_file():
        steps.add("load frida_census.js", False, 0,
                  error="frida_census.js missing next to dynamic4.py")
        return False, "frida_census.js missing"
    js_source = js_path.read_text(encoding="utf-8")
    info["agent_script_bytes"] = len(js_source.encode("utf-8"))
    info["agent_script_sha256_prefix16"] = hashlib.sha256(
        js_source.encode("utf-8")).hexdigest()[:16]

    device = None
    last_error = None
    connect_deadline = min(time.time() + 30, deadline)
    while time.time() < connect_deadline:
        try:
            device = frida.get_usb_device(timeout=5)
            break
        except Exception as exc:
            last_error = exc
            time.sleep(2)
    if device is None:
        steps.add("frida get_usb_device", False, 0, error=repr(last_error))
        return False, ("frida could not reach a device/server "
                       f"({type(last_error).__name__ if last_error else 'unknown'})")
    steps.add("frida get_usb_device", True, 0,
              {"device_type": getattr(device, "type", None)})

    wake_device(adb)
    force_stop(adb, package)
    time.sleep(1)

    messages = []
    message_lock = threading.Lock()

    def on_message(message, data):
        # Binary payloads are counted by length only, never stored.
        record = {"data_bytes": len(data) if data else 0}
        if isinstance(message, dict):
            record["message_type"] = message.get("type")
            payload = message.get("payload")
            if isinstance(payload, dict):
                record["payload"] = payload
            if message.get("type") == "error":
                description = str(message.get("description") or "")
                record["error_description"] = redact_text(
                    description.splitlines()[0] if description else "")[:300]
        with message_lock:
            messages.append(record)

    pid = None
    session = None
    script = None
    collect_seconds = max(10, min(args.collect_seconds, 180))
    try:
        t0 = time.time()
        try:
            pid = device.spawn([package])
        except Exception as exc:
            steps.add("frida spawn", False, time.time() - t0, error=repr(exc))
            return False, f"frida spawn failed ({type(exc).__name__})"
        info["spawn_pid_present"] = pid is not None
        steps.add("frida spawn", True, time.time() - t0, {"pid_present": True})

        session = device.attach(pid)
        script = session.create_script(js_source)
        script.on("message", on_message)
        t0 = time.time()
        script.load()
        steps.add("frida script load", True, time.time() - t0)
        device.resume(pid)
        steps.add("frida resume", True, 0)
        resume_at = time.time()

        app_died_at = None
        bridge_unavailable = False
        while time.time() - resume_at < collect_seconds:
            if time.time() > deadline:
                break
            time.sleep(1)
            with message_lock:
                snapshot_messages = list(messages)
            for record in snapshot_messages:
                payload = record.get("payload") or {}
                if payload.get("status") == "java_bridge_unavailable":
                    bridge_unavailable = True
            if bridge_unavailable:
                break
            elapsed = int(time.time() - resume_at)
            if elapsed % 5 == 0 and elapsed > 0:
                if adb.pidof(package) is None:
                    app_died_at = elapsed
                    break
        info["collect_seconds_actual"] = round(time.time() - resume_at, 1)
        info["app_alive_at_collect_end"] = adb.pidof(package) is not None
        info["app_died_after_seconds"] = app_died_at
        info["java_bridge_unavailable"] = bridge_unavailable

        # Final aggregated snapshot over RPC, bounded so a wedged
        # agent cannot hang the leg; periodic sends are the backup.
        rpc_result = {}

        def call_snapshot():
            try:
                exports = getattr(script, "exports_sync", None) or script.exports
                rpc_result["value"] = exports.snapshot()
            except Exception as exc:
                rpc_result["error"] = type(exc).__name__

        rpc_thread = threading.Thread(target=call_snapshot, daemon=True)
        rpc_thread.start()
        rpc_thread.join(timeout=10)
        info["rpc_snapshot_ok"] = "value" in rpc_result
        if "error" in rpc_result:
            info["rpc_snapshot_error"] = rpc_result["error"]
        steps.add("frida rpc snapshot", info["rpc_snapshot_ok"], 0)

        if info["app_alive_at_collect_end"]:
            report["dumpsys"] = dumpsys_shape(adb, package)
    except Exception as exc:
        steps.add("frida route", False, time.time() - started,
                  error=repr(exc))
        info["route_error"] = redact_text(repr(exc))[:500]
        return False, f"frida route error ({type(exc).__name__})"
    finally:
        # Kill the app first, then detach; the census is already in
        # hand (or honestly absent) by this point.
        try:
            if pid is not None:
                device.kill(pid)
                steps.add("frida kill app", True, 0)
        except Exception as exc:
            steps.add("frida kill app", False, 0, error=repr(exc))
        try:
            if session is not None:
                session.detach()
        except Exception:
            pass
        force_stop(adb, package)

    with message_lock:
        final_messages = list(messages)
    snapshots = []
    statuses = []
    errors = []
    for record in final_messages:
        payload = record.get("payload") or {}
        if payload.get("type") == "census" and isinstance(
                payload.get("census"), dict):
            snapshots.append(payload)
        elif payload.get("type") == "status":
            statuses.append(payload)
        if record.get("message_type") == "error":
            errors.append(record.get("error_description"))
    rpc_value = rpc_result.get("value") if "rpc_result" in locals() else None
    if isinstance(rpc_value, dict) and isinstance(rpc_value.get("census"), dict):
        snapshots.append(rpc_value)
    info["message_count"] = len(final_messages)
    info["snapshot_count"] = len(snapshots)
    info["status_messages"] = statuses
    info["script_errors"] = [e for e in errors if e][:10]
    hooks_installed = any(s.get("status") == "hooks_installed" for s in statuses)
    info["hooks_installed_reported"] = hooks_installed
    if snapshots:
        last = max(snapshots, key=lambda s: s.get("elapsed_ms") or 0)
        info["census"] = last["census"]
        info["census_elapsed_ms"] = last.get("elapsed_ms")
        info["census_final_flag"] = bool(last.get("final"))
    if info.get("java_bridge_unavailable"):
        return False, ("Java bridge unavailable in agent (Frida 17 raw "
                       "load?); pin frida==16.7.19 or bundle "
                       "frida-java-bridge")
    if not hooks_installed:
        return False, "agent did not report hooks_installed"
    if not snapshots:
        return False, "agent reported hooks but sent no census snapshot"
    return True, None


# --------------------------------------------------------------------------
# Route 2: fallback shape census (logcat + am profile + dumpsys)
# --------------------------------------------------------------------------

LOGCAT_LINE_RE = re.compile(
    r"^\d\d-\d\d \d\d:\d\d:\d\d\.\d+\s+(\d+)\s+(\d+)\s+([VDIWEFA])\s+([^:]{1,80}):")
EXCEPTION_RE = re.compile(r"\b([a-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_$]+)+"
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
    "asset_dataf": ("dataf",),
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
    """Counts/categories only. Raw lines never leave this function."""
    levels = Counter()
    tags = Counter()
    exceptions = Counter()
    keywords = Counter()
    total_lines = 0
    app_lines = 0
    url_lines = 0
    long_token_lines = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        total_lines += 1
        match = LOGCAT_LINE_RE.match(line)
        if match:
            pid = int(match.group(1))
            levels[match.group(3)] += 1
            tag = match.group(4).strip()
            tags[tag if TAG_SHAPE_RE.match(tag) else "(other-tag)"] += 1
            if app_pid is not None and pid == app_pid:
                app_lines += 1
        else:
            levels["(unparsed)"] += 1
        lower = line.lower()
        for category, needles in LOGCAT_KEYWORDS.items():
            if any(needle in lower for needle in needles):
                keywords[category] += 1
        for exception in EXCEPTION_RE.findall(line):
            exceptions[exception] += 1
        if _URL_RE.search(line):
            url_lines += 1
        if _JWT_RE.search(line) or _BEARER_RE.search(line):
            long_token_lines += 1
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
        "lines_containing_token_shape_count_only": long_token_lines,
        "note": "raw logcat lines are never emitted; counts only",
    }


def resolve_launcher(adb, package):
    rc, out, _err = adb.shell(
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


def fallback_route(adb, steps, args, report, reason, deadline):
    """Returns True when the app was launched and censused at all."""
    package = args.package
    fallback = {
        "label": "fallback (logcat + am profile + dumpsys shape census)",
        "reason": reason,
        "collect_seconds": max(10, min(args.fallback_seconds, 120)),
    }
    report["fallback"] = fallback
    wake_device(adb)
    force_stop(adb, package)
    adb.run("logcat clear", ["logcat", "-c"], timeout=30)

    component, activity = resolve_launcher(adb, package)
    fallback["launcher_activity"] = activity
    launched = False
    if component:
        rc, out, _err = adb.shell(
            "am start -W", f"am start -W -n {component}", timeout=60,
            detail_fn=lambda o, e, r: {
                "status_complete": "Status: ok" in o or "Complete" in o,
                "total_time_ms": (re.search(r"TotalTime:\s*(\d+)", o)
                                  or [None, None])[1],
            })
        total_time = re.search(r"TotalTime:\s*(\d+)", out)
        fallback["launch_total_time_ms"] = (
            int(total_time.group(1)) if total_time else None)
        launched = rc == 0 and "Error" not in out
    if not launched:
        rc, out, _err = adb.shell(
            "monkey launch",
            f"monkey -p {package} -c android.intent.category.LAUNCHER 1",
            timeout=60)
        launched = rc == 0
        fallback["launch_method"] = "monkey"
    else:
        fallback["launch_method"] = "am start -W"
    fallback["launched"] = launched
    if not launched:
        return False

    # Method-tracing shape: success + trace size only. The trace file
    # stays on the device and is deleted; it is never pulled.
    rc, out, err = adb.shell(
        "am profile start", f"am profile start {package} {REMOTE_TRACE_PATH}",
        timeout=30)
    profile_started = rc == 0 and "error" not in (out + err).lower()
    fallback["am_profile_started"] = profile_started
    if not profile_started:
        fallback["am_profile_note"] = (
            "am profile refused (app likely not profileable/debuggable "
            "from shell); logcat census still applies")

    collect_until = min(time.time() + fallback["collect_seconds"], deadline)
    app_pid = None
    died_after = None
    launch_at = time.time()
    while time.time() < collect_until:
        time.sleep(2)
        app_pid = adb.pidof(package)
        if app_pid is None and time.time() - launch_at > 5:
            died_after = round(time.time() - launch_at, 1)
            break
    fallback["app_pid_present"] = adb.pidof(package) is not None
    fallback["app_died_after_seconds"] = died_after
    app_pid = adb.pidof(package) or app_pid

    if profile_started:
        adb.shell("am profile stop", f"am profile stop {package}", timeout=30)
        _rc, out, _err = adb.shell(
            "am profile trace size", f"stat -c %s {REMOTE_TRACE_PATH}",
            timeout=20)
        size_match = re.search(r"\b(\d+)\b", out)
        fallback["am_profile_trace_bytes"] = (
            int(size_match.group(1)) if size_match else None)
        adb.shell("am profile trace delete", f"rm -f {REMOTE_TRACE_PATH}",
                  timeout=20)

    if fallback["app_pid_present"]:
        report["dumpsys"] = dumpsys_shape(adb, package)
    rc, out, _err, seconds, error = run_cmd(
        adb.argv("logcat", "-d", "-v", "threadtime"), timeout=120)
    steps.add("logcat dump", rc == 0, seconds,
              {"stdout_bytes": len(out)}, error)
    fallback["logcat"] = census_logcat(out, app_pid)
    force_stop(adb, package)
    return True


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
        "# Dynamic shape census (round 4, slice B)",
        "",
        f"- status: **{report.get('status')}**",
        f"- reason: {report.get('status_reason') or 'none'}",
        f"- package: `{report.get('package')}`",
        "- boundary: counts, lengths, timing, algorithm/class/method "
        "names, library basenames, status codes only. No keys, "
        "plaintext, URLs, hosts or tokens; no TLS interception, "
        "pinning defeat or anti-tamper bypass.",
        "",
    ]
    env = report.get("environment") or {}
    lines += ["## Environment", ""]
    lines += _md_table(
        ["fact", "value"],
        [[key, env.get(key)] for key in (
            "abi", "sdk", "android_release", "build_type", "build_tags",
            "adb_root_ok", "shell_uid", "package_installed",
            "package_version_name", "package_version_code", "install_ok")
         if key in env])
    lines.append("")

    frida_info = report.get("frida") or {}
    lines += ["## Frida route", ""]
    lines += _md_table(
        ["fact", "value"],
        [[key, frida_info.get(key)] for key in (
            "python_frida_version", "expected_frida_version",
            "version_match_expected", "server_basename",
            "server_version_on_device", "server_pid_present",
            "hooks_installed_reported", "snapshot_count",
            "collect_seconds_actual", "app_alive_at_collect_end",
            "app_died_after_seconds", "java_bridge_unavailable")
         if key in frida_info])
    lines.append("")

    census = frida_info.get("census") or {}
    if census:
        counters = census.get("counters") or {}
        lines += ["## Census counters (top 80)", ""]
        lines += _md_table(
            ["counter", "count"],
            [[name, count] for name, count in
             sorted(counters.items(), key=lambda kv: -kv[1])[:80]])
        lines.append("")
        labels = census.get("labels") or {}
        if labels:
            lines += ["## Census labels", ""]
            for group in sorted(labels):
                top = sorted(labels[group].items(),
                             key=lambda kv: -kv[1])[:20]
                lines.append(
                    f"- `{group}`: " +
                    ", ".join(f"{label}={count}" for label, count in top))
            lines.append("")
        lengths = census.get("lengths") or {}
        if lengths:
            lines += ["## Length census", ""]
            lines += _md_table(
                ["series", "count", "total", "min", "max", "buckets"],
                [[name, rec.get("count"), rec.get("total"), rec.get("min"),
                  rec.get("max"), rec.get("buckets")]
                 for name, rec in sorted(lengths.items())])
            lines.append("")
        durations = census.get("durations_ms") or {}
        if durations:
            lines += ["## Duration census (ms, wall clock in agent)", ""]
            lines += _md_table(
                ["series", "count", "total_ms", "max_ms", "buckets"],
                [[name, rec.get("count"), rec.get("total_ms"),
                  rec.get("max_ms"), rec.get("buckets")]
                 for name, rec in sorted(durations.items())])
            lines.append("")
        hook_status = census.get("hook_status") or {}
        if hook_status:
            by_status = Counter(hook_status.values())
            lines += ["## Hook status", "",
                      f"- by status: `{dict(by_status)}`"]
            absent = sorted(name for name, status in hook_status.items()
                            if status != "installed")
            if absent:
                lines.append("- not installed (absent/obfuscated/failed): " +
                             ", ".join(f"`{name}`" for name in absent[:80]))
            lines.append("")
        native = census.get("native") or {}
        if native:
            lines += ["## Native census", "",
                      f"- register_natives_attached: "
                      f"{native.get('register_natives_attached')} "
                      f"({native.get('register_natives_attach_status')})"]
            modules = native.get("modules_seen") or {}
            lines += _md_table(
                ["module", "size", "exports", "jni_exports"],
                [[name, rec.get("size"), rec.get("export_count"),
                  ", ".join(rec.get("jni_exports") or []) or "-"]
                 for name, rec in sorted(modules.items())
                 if "datastore" in name or rec.get("jni_exports")])
            lines.append("")

    fallback = report.get("fallback")
    if fallback:
        lines += ["## Fallback census (labelled fallback)", "",
                  f"- reason: {fallback.get('reason')}",
                  f"- launched: {fallback.get('launched')} via "
                  f"{fallback.get('launch_method')}, launcher activity "
                  f"`{fallback.get('launcher_activity')}`",
                  f"- am profile started: "
                  f"{fallback.get('am_profile_started')}, trace bytes: "
                  f"{fallback.get('am_profile_trace_bytes')}", ""]
        logcat = fallback.get("logcat") or {}
        if logcat:
            lines += _md_table(
                ["logcat fact", "value"],
                [[key, logcat.get(key)] for key in (
                    "total_lines", "app_pid_lines", "levels",
                    "unique_tags", "keyword_categories",
                    "exception_classes",
                    "lines_containing_url_count_only")
                 if key in logcat])
            lines.append("")
            if logcat.get("top_tags"):
                lines.append("- top tags: " + ", ".join(
                    f"{tag}={count}" for tag, count in
                    list(logcat["top_tags"].items())[:30]))
                lines.append("")

    if report.get("dumpsys"):
        lines += ["## dumpsys shape", "", f"`{report['dumpsys']}`", ""]

    lines += ["## Steps", ""]
    lines += _md_table(
        ["step", "ok", "seconds", "error"],
        [[record.get("step"), record.get("ok"), record.get("seconds"),
          record.get("error") or "-"]
         for record in report.get("steps") or []])
    lines.append("")
    redaction = report.get("redaction") or {}
    lines += ["## Redaction", "",
              f"- source: {redaction.get('source')}",
              f"- residual categories after prune: "
              f"{redaction.get('residual_categories_after_prune')}",
              f"- dropped fields: {redaction.get('dropped_fields')}",
              "",
              "Unverified until CI. Startup-only census (no taps): "
              "playback-path APIs may not fire without interaction, "
              "and abstract/interface hooks can undercount overrides."]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------


def run(args):
    started = time.time()
    deadline = started + args.deadline_seconds
    steps = Steps()
    report = {
        "tool": "dynamic4.py",
        "round": 4,
        "slice": "B (dynamic shape census)",
        "status": "failed",
        "status_reason": None,
        "package": args.package,
        "boundary": ("counts, lengths, timing, algorithm/class/method "
                     "names, library basenames, status codes only; no "
                     "keys/plaintext/URLs/hosts/tokens; no TLS "
                     "interception, pinning defeat or anti-tamper bypass"),
        "pinned_frida": {
            "version": EXPECTED_FRIDA_VERSION,
            "server_asset_pattern": FRIDA_SERVER_ASSET_PATTERN,
            "server_asset_x86_64":
                f"frida-server-{EXPECTED_FRIDA_VERSION}-android-x86_64.xz",
            "pip_frida": f"frida=={EXPECTED_FRIDA_VERSION}",
            "pip_frida_tools_optional":
                f"frida-tools=={EXPECTED_FRIDA_TOOLS_VERSION}",
            "note": ("client and server versions must match exactly; "
                     "16.x bundles the Java bridge that Frida 17 "
                     "removed from GumJS"),
        },
        "apk": None,
        "environment": {},
        "frida": {},
        "fallback": None,
        "dumpsys": None,
        "collect_seconds_requested": args.collect_seconds,
        "steps": steps.records,
        "limitations": [
            "startup only, no taps: playback/account flows may not fire",
            "abstract/interface method hooks can undercount overrides",
            "obfuscated OkHttp/Media3 class names resolve as absent",
            "RegisterNatives counter attaches via the target "
            "library's JNI_OnLoad and is process-global afterwards; "
            "JNINativeMethod name strings are deliberately not read",
            "x86_64 emulator runs arm64 native code via translation "
            "when no x86_64 slice ships; native census may be partial",
        ],
    }
    adb = Adb(find_adb(args.adb), args.serial, steps)
    try:
        if not probe_environment(adb, steps, args, report):
            report["status_reason"] = "no ready adb device"
            return report
        if not ensure_installed(adb, steps, args, report):
            report["status_reason"] = (
                "package not installed and APK install did not succeed")
            return report
        frida_ok, reason = frida_route(adb, steps, args, report, deadline)
        if frida_ok:
            report["status"] = "frida_ok"
            report["status_reason"] = None
        else:
            steps.add("frida route verdict", False, 0, error=reason)
            if fallback_route(adb, steps, args, report, reason, deadline):
                report["status"] = "fallback"
                report["status_reason"] = reason
            else:
                report["status"] = "failed"
                report["status_reason"] = (
                    f"frida: {reason}; fallback launch also failed")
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
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", default=None,
                        help="path to the hash-gated APK (installed "
                             "with adb install -r when present)")
    parser.add_argument("--out-dir", default="out",
                        help="directory for dynamic4.json/.md")
    parser.add_argument("--package", default=DEFAULT_PACKAGE)
    parser.add_argument("--frida-server", default=None,
                        help="path to the decompressed frida-server "
                             "binary matching the emulator arch "
                             "(pinned 16.7.19; see module docstring)")
    parser.add_argument("--adb", default=None,
                        help="adb path (default: $ADB, PATH, "
                             "$ANDROID_HOME/platform-tools/adb)")
    parser.add_argument("--serial", default=None,
                        help="adb serial (internal only, never emitted)")
    parser.add_argument("--collect-seconds", type=int, default=75,
                        help="Frida collection window (clamped 10-180)")
    parser.add_argument("--fallback-seconds", type=int, default=45,
                        help="fallback collection window (clamped 10-120)")
    parser.add_argument("--deadline-seconds", type=int, default=900)
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+",
                        args.package):
        parser.error(f"implausible package name: {args.package}")

    report = run(args)

    # Redact, then residual-scan and drop any failing field. The
    # redaction record itself is added after pruning (it contains
    # only category names and our own field paths).
    report = REDACTOR.redact_obj(report)
    report, dropped = REDACTOR.prune(report)
    residual_after = sorted(REDACTOR.residual_categories(report))
    report["redaction"] = {
        "source": REDACTOR.source,
        "redact4_import_error": REDACTOR.import_error,
        "residual_categories_after_prune": residual_after,
        "dropped_fields": dropped[:100],
        "dropped_field_count": len(dropped),
    }

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "dynamic4.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True)
        + "\n", encoding="utf-8")
    markdown = redact_text(render_md(report))
    if REDACTOR.residual_categories(markdown):
        markdown = (
            "# Dynamic shape census (round 4, slice B)\n\n"
            f"- status: **{report.get('status')}**\n"
            "- markdown summary withheld: residual scan failed after "
            "redaction; see dynamic4.json\n")
    (out_dir / "dynamic4.md").write_text(markdown, encoding="utf-8")
    print(f"wrote {out_dir / 'dynamic4.json'} and "
          f"{out_dir / 'dynamic4.md'} (status={report.get('status')})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
