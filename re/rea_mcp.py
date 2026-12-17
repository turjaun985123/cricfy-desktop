#!/usr/bin/env python3
"""Drive REA (rea-agents) against the APK and record evidence, resiliently.

The REA CLI subcommand surface for the Android tools is NOT verified, so
this script never assumes it:

  1. CLI probes: capture `rea --version` / `rea --help` and the --help of
     every plausible subcommand, saving exit codes + output as evidence.
     A plausible tool invocation (`rea inspect-android-package <apk>
     --json`, ...) is attempted ONLY if that token is advertised in the
     captured help text -- guessing subcommands that do not exist wastes
     CI time and muddies the evidence.
  2. MCP stdio: try candidate server entrypoints (`rea mcp`, `rea serve`,
     `rea mcp serve`, bare `rea`) with a JSON-RPC `initialize` handshake
     and a timeout, record which one answered, list tools, then call the
     Android tools that are actually advertised
     (inspect_android_package, inspect_apk_signature,
     search_android_classes for app.cricfy, plus open_binary /
     inspect_artifact when present). Tool arguments are filled from each
     tool's advertised inputSchema, not from assumed parameter names.

Redaction is built in: every byte written to the evidence directory has
URLs reduced to scheme://host/<first-segment-pattern>, query strings and
token-looking values stripped. Stream URLs / keys / tokens from the APK
must never land in a CI artifact.

Exit policy: always 0 (unless arguments are unusable). REA failure is
data, recorded in rea-status.json; the census leg must still run. The
workflow's final summary reports REA success/failure from that file.

Stdlib only.
"""

import argparse
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

# --------------------------------------------------------------------------
# Redaction (keep in sync with census.py; both are standalone by design)
# --------------------------------------------------------------------------

URL_RE = re.compile(r"https?://[^\s\"'<>\)\]\}]+")
TOKENISH_RE = re.compile(
    r"(?i)\b(token|key|secret|password|passwd|auth|signature|sig|session|"
    r"cookie|bearer)\b\s*[:=]\s*[^\s\"',;]+"
)
LONG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{40,}\b")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b")
KEY_ASSIGN_RE = re.compile(
    r"(?i)\b(api[_-]?key|app[_-]?key|access[_-]?key|private[_-]?key|"
    r"client[_-]?secret|secret[_-]?key|key|iv|secret|token|password|salt|seed)"
    r"(\s*[:=]\s*)\"[^\"]*\""
)
LONG_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")
QUOTED_OPAQUE_RE = re.compile(r'"([A-Za-z0-9+/=_-]{32,})"')
BYTE_ARRAY_RE = re.compile(r"\{(\s*-?\d+\s*,){15,}\s*-?\d+\s*\}")


def segment_pattern(seg):
    """First path segment -> safe pattern. Keep short plain words (api,
    live, v1); anything id/token-like becomes {id}."""
    if not seg:
        return ""
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,15}", seg) and not re.search(
        r"\d{4,}", seg
    ):
        return seg
    return "{id}"


def redact_url(url):
    try:
        parts = urlsplit(url.rstrip(".,;:!?"))
    except ValueError:
        return "{redacted-url}"
    if not parts.hostname:
        return "{redacted-url}"
    first = parts.path.lstrip("/").split("/", 1)[0] if parts.path.strip("/") else ""
    pat = segment_pattern(first)
    suffix = f"/{pat}" if pat else ""
    if parts.path.strip("/") and "/" in parts.path.strip("/"):
        suffix += "/..."
    return f"{parts.scheme}://{parts.hostname}{suffix}"


def redact_text(text):
    if not isinstance(text, str):
        text = str(text)
    text = URL_RE.sub(lambda m: redact_url(m.group(0)), text)
    text = JWT_RE.sub("{redacted-jwt}", text)
    text = KEY_ASSIGN_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}\"{{redacted}}\"", text)
    text = TOKENISH_RE.sub(lambda m: f"{m.group(1)}={{redacted}}", text)
    # Long hex blobs are usually keys/hashes of secrets; SHA-256 digests of
    # artifacts (64 hex) are evidence we WANT, so keep exactly-64.
    def _hex(m):
        return m.group(0) if len(m.group(0)) == 64 else "{redacted-hex}"

    text = LONG_HEX_RE.sub(_hex, text)

    def _b64(m):
        s = m.group(0)
        opaque = (any(c.isdigit() for c in s) and any(c.isupper() for c in s)
                  and any(c.islower() for c in s)
                  and (any(c in "+/=" for c in s) or len(s) >= 56))
        return "{redacted-base64}" if opaque else s

    text = LONG_B64_RE.sub(_b64, text)

    def _quoted(m):
        inner = m.group(1)
        if len(inner) == 64 and re.fullmatch(r"[0-9a-fA-F]{64}", inner):
            return m.group(0)
        mixed = (any(c.isdigit() for c in inner) and any(c.isupper() for c in inner)
                 and any(c.islower() for c in inner))
        return '"{redacted-opaque}"' if mixed else m.group(0)

    text = QUOTED_OPAQUE_RE.sub(_quoted, text)

    def _bytes(m):
        vals = [int(v) for v in re.findall(r"-?\d+", m.group(0))]
        if vals and all(-128 <= v <= 255 for v in vals):
            return "{redacted-byte-array}"
        return m.group(0)

    return BYTE_ARRAY_RE.sub(_bytes, text)


def redact_obj(obj):
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, dict):
        return {k: redact_obj(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact_obj(v) for v in obj]
    return obj


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------


def write_evidence(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(redact_text(text), encoding="utf-8", errors="replace")


def write_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(redact_obj(obj), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def run_capture(argv, timeout, env):
    """Run a command, never raise. Returns dict with exit code + output."""
    started = time.time()
    try:
        proc = subprocess.run(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            env=env,
        )
        return {
            "argv": argv,
            "exit_code": proc.returncode,
            "timed_out": False,
            "seconds": round(time.time() - started, 2),
            "output": proc.stdout.decode("utf-8", errors="replace"),
        }
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", errors="replace") if exc.stdout else ""
        return {
            "argv": argv,
            "exit_code": None,
            "timed_out": True,
            "seconds": round(time.time() - started, 2),
            "output": out + f"\n[rea_mcp] timed out after {timeout}s\n",
        }
    except OSError as exc:
        return {
            "argv": argv,
            "exit_code": None,
            "timed_out": False,
            "seconds": round(time.time() - started, 2),
            "output": f"[rea_mcp] failed to spawn: {exc!r}\n",
        }


# --------------------------------------------------------------------------
# CLI probes
# --------------------------------------------------------------------------

HELP_CANDIDATES = [
    "doctor", "analyze", "mcp", "serve", "setup",
    "inspect-android-package", "inspect_android_package",
    "inspect-apk-signature", "inspect_apk_signature",
    "search-android-classes", "search_android_classes",
    "inspect-android-class", "inspect-android-method",
    "trace-android-references", "open-binary", "inspect-artifact",
    "decompile-all", "analyze-javascript-application",
]

# Plausible tool invocations, attempted only when help advertises the token.
# {apk} is substituted. Prior verified CLI usage (snaptube-re-ci):
#   rea doctor --provider ghidra --json
#   rea analyze <target> --provider ghidra --json
#   rea decompile-all <target> --output <dir> --provider ghidra
CLI_TOOL_TRIES = [
    ("inspect-android-package", ["{cmd}", "{apk}", "--json"]),
    ("inspect_android_package", ["{cmd}", "{apk}", "--json"]),
    ("inspect-apk-signature", ["{cmd}", "{apk}", "--json"]),
    ("inspect_apk_signature", ["{cmd}", "{apk}", "--json"]),
    ("search-android-classes", ["{cmd}", "{apk}", "app.cricfy", "--json"]),
    ("search_android_classes", ["{cmd}", "{apk}", "app.cricfy", "--json"]),
]


def cli_probes(rea, apk, out_dir, env, tool_timeout):
    probes = []
    help_texts = {}

    for label, argv in [
        ("version", [rea, "--version"]),
        ("help", [rea, "--help"]),
        ("help-short", [rea, "-h"]),
    ]:
        res = run_capture(argv, timeout=60, env=env)
        write_evidence(out_dir / f"cli-{label}.txt", res["output"])
        probes.append({k: res[k] for k in ("argv", "exit_code", "timed_out", "seconds")})
        help_texts[label] = res["output"]

    advertised = set()
    for cand in HELP_CANDIDATES:
        res = run_capture([rea, cand, "--help"], timeout=60, env=env)
        safe = cand.replace("/", "_")
        write_evidence(out_dir / f"cli-help-{safe}.txt", res["output"])
        probes.append({k: res[k] for k in ("argv", "exit_code", "timed_out", "seconds")})
        help_texts[cand] = res["output"]
        # A subcommand is "advertised" if the top-level help names it, or
        # its own --help succeeded without an unknown-command complaint.
        top = help_texts.get("help", "") + help_texts.get("help-short", "")
        unknown = re.search(
            r"(?i)unknown (command|argument)|unrecognized|no such command|invalid choice",
            res["output"],
        )
        if cand in top or (res["exit_code"] == 0 and not unknown):
            advertised.add(cand)

    tries = []
    for token, template in CLI_TOOL_TRIES:
        if token not in advertised:
            tries.append({"command": token, "attempted": False,
                          "reason": "not advertised in captured help"})
            continue
        argv = [rea] + [a.format(cmd=token, apk=str(apk)) for a in template]
        res = run_capture(argv, timeout=tool_timeout, env=env)
        write_evidence(out_dir / f"cli-try-{token}.txt", res["output"])
        tries.append({
            "command": token, "attempted": True, "argv": argv,
            "exit_code": res["exit_code"], "timed_out": res["timed_out"],
            "seconds": res["seconds"],
            "output_file": f"cli-try-{token}.txt",
            "output_bytes": len(res["output"]),
        })
    return probes, sorted(advertised), tries, help_texts


# --------------------------------------------------------------------------
# MCP stdio client (newline-delimited JSON-RPC, per MCP stdio transport)
# --------------------------------------------------------------------------


class McpServer:
    def __init__(self, argv, env, stderr_path):
        self.argv = argv
        self.stderr_path = stderr_path
        self._stderr_fh = open(stderr_path, "wb")
        self.proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._stderr_fh,
            env=env,
        )
        self._queue = queue.Queue()
        self._reader = threading.Thread(target=self._pump, daemon=True)
        self._reader.start()
        self._next_id = 1
        self.non_json_lines = []

    def _pump(self):
        try:
            for raw in self.proc.stdout:
                line = raw.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    self._queue.put(json.loads(line))
                except ValueError:
                    self.non_json_lines.append(line[:500])
        except (OSError, ValueError):
            pass
        finally:
            self._queue.put(None)  # EOF sentinel

    def send(self, obj):
        data = (json.dumps(obj) + "\n").encode("utf-8")
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def request(self, method, params, timeout):
        """Send a request, wait for the response with the matching id.
        Notifications / other ids are skipped (and counted)."""
        req_id = self._next_id
        self._next_id += 1
        self.send({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})
        deadline = time.time() + timeout
        skipped = 0
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise TimeoutError(f"{method}: no response within {timeout}s")
            try:
                msg = self._queue.get(timeout=remaining)
            except queue.Empty:
                raise TimeoutError(f"{method}: no response within {timeout}s")
            if msg is None:
                raise ConnectionError(
                    f"{method}: server closed stdout (exit={self.proc.poll()})"
                )
            if isinstance(msg, dict) and msg.get("id") == req_id:
                return msg, skipped
            skipped += 1

    def notify(self, method, params=None):
        self.send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def close(self):
        try:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=10)
        except OSError:
            pass
        finally:
            try:
                self._stderr_fh.close()
            except OSError:
                pass
            # Redact stderr evidence in place.
            try:
                text = self.stderr_path.read_text(encoding="utf-8", errors="replace")
                write_evidence(self.stderr_path, text)
            except OSError:
                pass


# --------------------------------------------------------------------------
# Schema-driven argument filling (round 2).
#
# Round 1 failures: open_binary's snapshot path was filled with the APK
# path (rejected as non-JSON evidence) and inspect_artifact's
# artifact_limits (an object) was filled with the APK path string,
# because filling matched property *names* and ignored schema *types*.
# Rules now, in order:
#   1. Schema type wins: object/array/boolean/integer properties are
#      filled with values of that type, never with a path string.
#   2. Output/evidence/snapshot paths get a fresh path under the
#      evidence dir, never the APK path.
#   3. Only required properties plus confidently-classified optional
#      ones are sent; the rest rely on server defaults.
#   4. On an error result, retry with variants (required-only, then
#      pre-created snapshot JSON / empty limits object). Every schema
#      and attempt is logged to the evidence dir.
# --------------------------------------------------------------------------

PATH_KEYS = ("path", "apk", "file", "target", "artifact", "input", "binary")
QUERY_KEYS = ("query", "search", "pattern", "package", "prefix", "filter")
OUTPUT_KEYS = ("snapshot", "output", "report", "result", "evidence", "dest")
ID_KEYS = ("binary_id", "session_id", "artifact_id", "handle", "id")


def _resolve_spec(spec):
    """Flatten anyOf/oneOf/allOf into a single usable spec dict."""
    if not isinstance(spec, dict):
        return {}
    merged = dict(spec)
    for combinator in ("anyOf", "oneOf"):
        options = spec.get(combinator)
        if isinstance(options, list) and options:
            # Prefer the first option that declares a type or properties.
            pick = next((o for o in options if isinstance(o, dict)
                         and (o.get("type") or o.get("properties"))), options[0])
            if isinstance(pick, dict):
                for k, v in pick.items():
                    merged.setdefault(k, v)
    for sub in spec.get("allOf") or []:
        if isinstance(sub, dict):
            props = dict(merged.get("properties") or {})
            props.update(sub.get("properties") or {})
            if props:
                merged["properties"] = props
            req = list(merged.get("required") or [])
            req += [r for r in (sub.get("required") or []) if r not in req]
            if req:
                merged["required"] = req
            for k, v in sub.items():
                merged.setdefault(k, v)
    return merged


def _spec_type(spec):
    t = spec.get("type")
    if isinstance(t, list):
        t = next((x for x in t if x != "null"), t[0] if t else None)
    if t:
        return t
    if spec.get("properties"):
        return "object"
    if spec.get("items"):
        return "array"
    if spec.get("enum"):
        return "string"
    return None


def _enum_pick(name, enum):
    preferences = {
        "detail": ("summary", "complete", "full", "detailed"),
        "provider": ("jadx", "android", "auto"),
        "format": ("json", "summary"),
        "mode": ("summary", "auto", "full"),
        "language": ("java", "kotlin"),
    }
    for pref in preferences.get(name.lower(), ("summary", "json", "auto")):
        if pref in enum:
            return pref
    return enum[0] if enum else None


def _fill_value(name, spec, ctx, variant, depth=0):
    """Returns (value, confident). value None + confident False means
    'cannot fill; do not send' (unless required, then it is reported)."""
    spec = _resolve_spec(spec)
    lk = name.lower()
    desc = str(spec.get("description") or "").lower()
    if "const" in spec:
        return spec["const"], True
    if spec.get("enum"):
        return _enum_pick(name, spec["enum"]), True
    if "default" in spec and not any(k in lk for k in OUTPUT_KEYS):
        return spec["default"], True
    stype = _spec_type(spec)

    if stype == "object":
        props = spec.get("properties") or {}
        if variant >= 2 and "limit" in lk:
            return {}, True  # server defaults for every limit
        obj = {}
        required = spec.get("required") or []
        for sub_name, sub_spec in props.items():
            value, confident = _fill_value(
                sub_name, sub_spec, ctx, variant, depth + 1)
            if confident and (sub_name in required or variant == 0):
                obj[sub_name] = value
        return obj, True
    if stype == "array":
        items = _resolve_spec(spec.get("items") or {})
        if (_spec_type(items) in (None, "string")
                and any(k in lk for k in ("target", "path", "file", "artifact"))):
            return [str(ctx["apk"])], True
        return [], True
    if stype == "boolean":
        return (lk in ("recursive", "include_resources", "includeresources")), True
    if stype in ("integer", "number"):
        if "timeout" in lk:
            value = 600000 if ("ms" in lk or "millis" in desc) else 600
        elif "bytes" in lk or lk.endswith("_size"):
            value = 64000000  # comfortably above the 20 MB APK
        elif any(k in lk for k in ("limit", "max", "count", "page")):
            value = 10000
        elif "depth" in lk:
            value = 4
        else:
            value = 0
        if isinstance(spec.get("minimum"), (int, float)):
            value = max(value, spec["minimum"])
        if isinstance(spec.get("maximum"), (int, float)):
            value = min(value, spec["maximum"])
        return value, True
    if stype == "null":
        return None, True

    # String (or untyped): classify by name + description.
    if any(k in lk for k in OUTPUT_KEYS) and (
            "path" in lk or "file" in lk or "snapshot" in lk or "dir" in lk):
        return str(ctx["snapshot_path"]), True
    if lk in ID_KEYS or lk.endswith("_id"):
        carried = ctx.get("carried_ids", {}).get(lk) or ctx.get("carried_ids", {}).get("id")
        if carried is not None:
            return carried, True
        return None, False
    if any(k in lk for k in QUERY_KEYS) or lk == "name":
        return ctx["package_query"], True
    if lk == "detail":
        return "summary", True
    if lk == "provider":
        return "jadx", True
    if lk == "language":
        return "java", True
    if any(k in lk for k in PATH_KEYS) or "path to" in desc or "apk" in desc:
        return str(ctx["apk"]), True
    return None, False


def fill_arguments(tool, apk, package_query, ctx=None, variant=0):
    """Fill tools/call arguments from the advertised inputSchema.
    variant 0: required + confident optional; 1: required only;
    2: like 0 but limits objects are {} (server defaults) and the
    snapshot path is pre-created as an empty JSON document by caller.
    Returns (args, unfilled_required)."""
    ctx = dict(ctx or {})
    ctx.setdefault("apk", apk)
    ctx.setdefault("package_query", package_query)
    ctx.setdefault("snapshot_path", Path("open-binary-snapshot.json"))
    schema = _resolve_spec(tool.get("inputSchema") or {})
    props = schema.get("properties") or {}
    required = schema.get("required") or []
    args = {}
    for key, spec in props.items():
        value, confident = _fill_value(key, spec, ctx, variant)
        if confident and (key in required or variant != 1):
            args[key] = value
    unfilled = [k for k in required if k not in args]
    return args, unfilled


def _error_excerpt(resp):
    result = resp.get("result") or {}
    texts = []
    for item in result.get("content") or []:
        if isinstance(item, dict) and item.get("text"):
            texts.append(str(item["text"]))
    if "error" in resp:
        texts.append(json.dumps(resp["error"])[:1000])
    return redact_text(" ".join(texts))[:1000]


def _harvest_ids(resp, ctx):
    """Carry binary/session ids from open_binary into later calls."""
    found = {}

    def walk(obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k.lower() in ID_KEYS and isinstance(v, (str, int)):
                    found.setdefault(k.lower(), v)
                walk(v)
        elif isinstance(obj, list):
            for v in obj:
                walk(v)
        elif isinstance(obj, str) and obj.strip().startswith("{"):
            try:
                walk(json.loads(obj))
            except ValueError:
                pass

    walk(resp)
    if found:
        ctx.setdefault("carried_ids", {}).update(found)
    return found


# Tools to call, in order, when advertised. open_binary/inspect_artifact
# give the archive-inventory route; the android tools are the main event.
MCP_CALL_PLAN = [
    "inspect_android_package",
    "inspect_apk_signature",
    "search_android_classes",
    "open_binary",
    "inspect_artifact",
]


def mcp_attempts(rea, apk, out_dir, env, help_texts, init_timeout, call_timeout,
                 package_query, deadline_seconds=1500):
    deadline = time.time() + deadline_seconds
    top_help = (help_texts.get("help", "") + help_texts.get("help-short", "")).lower()
    candidates = [[rea, "mcp"], [rea, "serve"], [rea, "mcp", "serve"], [rea]]
    # If help clearly names one entrypoint, try it first.
    candidates.sort(
        key=lambda c: 0 if len(c) > 1 and c[1] in top_help else 1
    )

    attempts = []
    for argv in candidates:
        label = "-".join(Path(a).name if i == 0 else a for i, a in enumerate(argv))
        attempt = {"argv": argv, "initialize_ok": False, "error": None}
        attempts.append(attempt)
        server = None
        try:
            server = McpServer(argv, env, out_dir / f"mcp-{label}-stderr.txt")
            resp, skipped = server.request(
                "initialize",
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "cricfy-desktop-re", "version": "1.0"},
                },
                timeout=init_timeout,
            )
            if "error" in resp:
                attempt["error"] = f"initialize returned error: {resp['error']!r}"[:1000]
                write_json(out_dir / f"mcp-{label}-initialize.json", resp)
                continue
            attempt["initialize_ok"] = True
            attempt["skipped_messages"] = skipped
            attempt["non_json_stdout_lines"] = server.non_json_lines[:20]
            write_json(out_dir / f"mcp-{label}-initialize.json", resp)
            server.notify("notifications/initialized")

            tools_resp, _ = server.request("tools/list", {}, timeout=60)
            write_json(out_dir / "mcp-tools-list.json", tools_resp)
            tools = ((tools_resp.get("result") or {}).get("tools")) or []
            tool_by_name = {t.get("name"): t for t in tools if isinstance(t, dict)}
            attempt["tool_count"] = len(tools)
            attempt["tool_names"] = sorted(n for n in tool_by_name if n)

            calls = {}
            ctx = {
                "apk": apk,
                "package_query": package_query,
                "snapshot_path": (out_dir / "open-binary-snapshot.json").resolve(),
                "carried_ids": {},
            }
            for name in MCP_CALL_PLAN:
                if name not in tool_by_name:
                    calls[name] = {"attempted": False, "reason": "not advertised"}
                    continue
                tool = tool_by_name[name]
                # Log the exact advertised schema we filled from.
                write_json(out_dir / f"mcp-schema-{name}.json", {
                    "tool": name,
                    "description": tool.get("description"),
                    "inputSchema": tool.get("inputSchema"),
                })
                call_rec = {"attempted": False, "ok": False,
                            "schema_file": f"mcp-schema-{name}.json",
                            "attempts": []}
                calls[name] = call_rec
                for variant in (0, 1, 2):
                    remaining = deadline - time.time()
                    if remaining < 30:
                        call_rec["reason"] = "rea deadline reached"
                        break
                    args, unfilled = fill_arguments(
                        tool, apk, package_query, ctx=ctx, variant=variant)
                    if unfilled:
                        call_rec["reason"] = (
                            f"required arguments not fillable: {unfilled}")
                        call_rec["attempts"].append({
                            "variant": variant, "attempted": False,
                            "reason": call_rec["reason"],
                            "filled_arguments": args,
                        })
                        continue
                    if variant == 2:
                        # Snapshot-as-input shape: pre-create empty JSON
                        # evidence so a reader finds valid JSON, not APK.
                        try:
                            ctx["snapshot_path"].write_text("{}\n", encoding="utf-8")
                        except OSError:
                            pass
                    started = time.time()
                    timeout = max(30, min(call_timeout if variant == 0 else 180,
                                          int(remaining)))
                    try:
                        resp, _ = server.request(
                            "tools/call",
                            {"name": name, "arguments": args},
                            timeout=timeout,
                        )
                    except Exception as exc:
                        call_rec["attempted"] = True
                        call_rec["attempts"].append({
                            "variant": variant, "attempted": True, "ok": False,
                            "arguments": args,
                            "seconds": round(time.time() - started, 2),
                            "error": repr(exc)[:1000],
                        })
                        call_rec["error"] = repr(exc)[:1000]
                        # Timeout/death: retrying this tool will not help.
                        if isinstance(exc, ConnectionError):
                            call_rec["server_dead"] = True
                        break
                    write_json(out_dir / f"mcp-call-{name}.json", resp)
                    is_error = bool((resp.get("result") or {}).get("isError")) or (
                        "error" in resp)
                    attempt_rec = {
                        "variant": variant, "attempted": True,
                        "ok": not is_error, "arguments": args,
                        "seconds": round(time.time() - started, 2),
                        "output_file": f"mcp-call-{name}.json",
                    }
                    if is_error:
                        attempt_rec["error_excerpt"] = _error_excerpt(resp)
                    call_rec["attempts"].append(attempt_rec)
                    call_rec["attempted"] = True
                    call_rec["arguments"] = args
                    call_rec["output_file"] = f"mcp-call-{name}.json"
                    if not is_error:
                        call_rec["ok"] = True
                        call_rec.pop("error", None)
                        harvested = _harvest_ids(resp, ctx)
                        if harvested:
                            call_rec["harvested_ids"] = sorted(harvested)
                        break
                    call_rec["error"] = attempt_rec.get("error_excerpt", "isError")
                if call_rec.get("server_dead"):
                    break
            attempt["calls"] = calls
            return attempts, argv
        except Exception as exc:
            attempt["error"] = repr(exc)[:1000]
        finally:
            if server is not None:
                server.close()
    return attempts, None


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--apk", required=True)
    ap.add_argument("--out-dir", default="out/rea")
    ap.add_argument("--rea", default="rea", help="rea executable (default: from PATH)")
    ap.add_argument("--package-query", default="app.cricfy")
    ap.add_argument("--init-timeout", type=int, default=30)
    ap.add_argument("--call-timeout", type=int, default=300)
    ap.add_argument("--cli-tool-timeout", type=int, default=300)
    ap.add_argument("--deadline-seconds", type=int, default=1500,
                    help="overall MCP budget; retries shrink to fit")
    args = ap.parse_args(argv)

    apk = Path(args.apk).resolve()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    env = dict(os.environ)
    status = {
        "apk": str(apk),
        "apk_exists": apk.is_file(),
        "rea_executable": shutil.which(args.rea) or args.rea,
        "rea_jadx_mcp_jar_set": bool(env.get("REA_JADX_MCP_JAR")),
        "java_home_set": bool(env.get("JAVA_HOME")),
        "cli_probes": [],
        "cli_advertised": [],
        "cli_tries": [],
        "mcp_attempts": [],
        "mcp_worked": None,
        "rea_ok": False,
        "error": None,
    }

    try:
        if not apk.is_file():
            status["error"] = f"APK not found: {apk}"
        elif shutil.which(args.rea) is None and not Path(args.rea).is_file():
            status["error"] = f"rea executable not found: {args.rea}"
        else:
            probes, advertised, tries, help_texts = cli_probes(
                args.rea, apk, out_dir, env, args.cli_tool_timeout
            )
            status["cli_probes"] = probes
            status["cli_advertised"] = advertised
            status["cli_tries"] = tries

            attempts, worked = mcp_attempts(
                args.rea, apk, out_dir, env, help_texts,
                args.init_timeout, args.call_timeout, args.package_query,
                deadline_seconds=args.deadline_seconds,
            )
            status["mcp_attempts"] = attempts
            status["mcp_worked"] = worked

            mcp_call_ok = any(
                c.get("ok")
                for a in attempts
                for c in (a.get("calls") or {}).values()
            )
            cli_try_ok = any(
                t.get("attempted") and t.get("exit_code") == 0 for t in tries
            )
            status["rea_ok"] = bool(mcp_call_ok or cli_try_ok)
    except Exception as exc:  # evidence script must never kill the census leg
        status["error"] = f"unexpected: {exc!r}"[:2000]

    write_json(out_dir / "rea-status.json", status)
    print(
        f"rea_mcp: rea_ok={status['rea_ok']} mcp_worked={status['mcp_worked']} "
        f"advertised={status['cli_advertised']} error={status['error']}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
