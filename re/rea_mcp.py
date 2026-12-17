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
    text = TOKENISH_RE.sub(lambda m: f"{m.group(1)}={{redacted}}", text)
    # Long hex blobs are usually keys/hashes of secrets; SHA-256 digests of
    # artifacts (64 hex) are evidence we WANT, so only redact 40-63 and 65+
    # lengths... simpler: redact >64, keep exactly-64 (digest-shaped).
    def _hex(m):
        return m.group(0) if len(m.group(0)) == 64 else "{redacted-hex}"

    text = LONG_HEX_RE.sub(_hex, text)
    return text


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


def fill_arguments(tool, apk, package_query):
    """Fill a tools/call arguments object from the advertised inputSchema.
    Path-like properties get the APK path, query-like get the package
    prefix, detail gets 'summary' when the schema allows it. Required
    properties we cannot fill are reported, not guessed."""
    schema = tool.get("inputSchema") or {}
    props = schema.get("properties") or {}
    required = schema.get("required") or []
    args = {}
    path_keys = ("path", "apk", "file", "target", "artifact", "input", "binary")
    query_keys = ("query", "search", "pattern", "package", "prefix", "name", "filter")
    for key, spec in props.items():
        lk = key.lower()
        enum = (spec or {}).get("enum") if isinstance(spec, dict) else None
        if lk == "detail" and enum and "summary" in enum:
            args[key] = "summary"
        elif any(k in lk for k in path_keys):
            args[key] = str(apk)
        elif any(k in lk for k in query_keys):
            args[key] = package_query
    unfilled = [k for k in required if k not in args]
    return args, unfilled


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
                 package_query):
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
            for name in MCP_CALL_PLAN:
                if name not in tool_by_name:
                    calls[name] = {"attempted": False, "reason": "not advertised"}
                    continue
                args, unfilled = fill_arguments(
                    tool_by_name[name], apk, package_query
                )
                if unfilled:
                    calls[name] = {
                        "attempted": False,
                        "reason": f"required arguments not fillable: {unfilled}",
                        "filled_arguments": args,
                    }
                    continue
                started = time.time()
                try:
                    resp, _ = server.request(
                        "tools/call",
                        {"name": name, "arguments": args},
                        timeout=call_timeout,
                    )
                    write_json(out_dir / f"mcp-call-{name}.json", resp)
                    is_error = bool((resp.get("result") or {}).get("isError")) or (
                        "error" in resp
                    )
                    calls[name] = {
                        "attempted": True,
                        "ok": not is_error,
                        "arguments": args,
                        "seconds": round(time.time() - started, 2),
                        "output_file": f"mcp-call-{name}.json",
                    }
                except Exception as exc:
                    calls[name] = {
                        "attempted": True,
                        "ok": False,
                        "arguments": args,
                        "seconds": round(time.time() - started, 2),
                        "error": repr(exc)[:1000],
                    }
                    # A dead/timed-out server will not answer later calls.
                    if isinstance(exc, ConnectionError):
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
    ap.add_argument("--call-timeout", type=int, default=420)
    ap.add_argument("--cli-tool-timeout", type=int, default=300)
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
