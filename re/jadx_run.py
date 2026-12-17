#!/usr/bin/env python3
"""Run JADX with round-2 flags/heap and record an exact run census. CI only.

Attempt policy (bounded, recorded, never fatal):
  1. Full: --show-bad-code --no-debug-info -j <threads>, heap via
     JAVA_OPTS (the jadx launcher appends it after its defaults, so the
     last -Xmx wins).
  2. Only if attempt 1 produced zero Java files (bad flag / crash):
     minimal --show-bad-code retry.
  3. Only if the tree is still tiny (<500 Java files) and exit != 0:
     --decompilation-mode simple into a sibling dir; keep whichever
     tree has more Java files.
A partial tree with exit 3 and a populated sources/ dir is accepted:
re/deep.py produces the exact failure census from JADX markers in the
sources plus this run record. The wholesale tree stays on the runner;
only jadx-run.json + redacted logs enter the artifact.

Writes: <deep-dir>/jadx-run.json, <rea-dir>/jadx.log (chosen attempt,
redacted), <rea-dir>/jadx-attempt<N>.log, <rea-dir>/jadx.exit.txt,
<rea-dir>/jadx-help.txt, <rea-dir>/jadx-version.txt.
Exit 0 always (except unusable arguments): census/deep judge the tree.

Stdlib only.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

# Redaction: keep in sync with census.py / rea_mcp.py / deep.py.
URL_RE = re.compile(r"https?://[^\s\"'<>\)\]\}]+")
TOKENISH_RE = re.compile(
    r"(?i)\b(token|key|secret|password|passwd|auth|signature|sig|session|"
    r"cookie|bearer)\b\s*[:=]\s*[^\s\"',;]+"
)
LONG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{40,}\b")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b")
LONG_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")


def _segment_pattern(seg):
    if not seg:
        return ""
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,15}", seg) and not re.search(r"\d{4,}", seg):
        return seg
    return "{id}"


def _redact_url(url):
    try:
        parts = urlsplit(url.rstrip(".,;:!?\"'"))
    except ValueError:
        return "{redacted-url}"
    if not parts.hostname:
        return "{redacted-url}"
    stripped = parts.path.strip("/")
    first = stripped.split("/", 1)[0] if stripped else ""
    pat = _segment_pattern(first)
    suffix = f"/{pat}" if pat else ""
    if stripped and "/" in stripped:
        suffix += "/..."
    return f"{parts.scheme}://{parts.hostname}{suffix}"


def redact_text(text):
    text = URL_RE.sub(lambda m: _redact_url(m.group(0)), text)
    text = JWT_RE.sub("{redacted-jwt}", text)
    text = TOKENISH_RE.sub(lambda m: f"{m.group(1)}={{redacted}}", text)
    text = LONG_HEX_RE.sub(
        lambda m: m.group(0) if len(m.group(0)) == 64 else "{redacted-hex}", text)

    def _b64(m):
        s = m.group(0)
        opaque = (any(c.isdigit() for c in s) and any(c.isupper() for c in s)
                  and any(c.islower() for c in s)
                  and (any(c in "+/=" for c in s) or len(s) >= 56))
        return "{redacted-base64}" if opaque else s

    return LONG_B64_RE.sub(_b64, text)


def count_java(tree):
    sources = Path(tree) / "sources"
    if not sources.is_dir():
        return 0
    return sum(1 for _ in sources.rglob("*.java"))


def safe_rmtree(path):
    """Only ever delete the jadx output dirs this script manages."""
    p = Path(path)
    if p.name not in ("jadx", "jadx-alt") or not p.exists():
        return
    shutil.rmtree(p, ignore_errors=True)


def run_attempt(argv, env, timeout, log_path):
    started = time.time()
    timed_out = False
    exit_code = None
    try:
        proc = subprocess.run(
            argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            timeout=timeout, env=env)
        exit_code = proc.returncode
        output = proc.stdout.decode("utf-8", errors="replace")
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        output = (exc.stdout.decode("utf-8", errors="replace")
                  if exc.stdout else "")
        output += f"\n[jadx_run] timed out after {timeout}s\n"
    except OSError as exc:
        output = f"[jadx_run] failed to spawn: {exc!r}\n"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(redact_text(output), encoding="utf-8", errors="replace")
    tail = [redact_text(line)[:300] for line in output.splitlines()[-15:]]
    return {
        "argv": argv, "exit_code": exit_code, "timed_out": timed_out,
        "seconds": round(time.time() - started, 2),
        "log_file": log_path.name, "log_tail": tail,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jadx", default="tools/jadx/bin/jadx")
    ap.add_argument("--apk", required=True)
    ap.add_argument("--out-dir", default="out/jadx")
    ap.add_argument("--rea-dir", default="out/rea")
    ap.add_argument("--deep-dir", default="out/deep")
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--heap", default="6g")
    ap.add_argument("--attempt-timeout", type=int, default=1200)
    ap.add_argument("--total-deadline", type=int, default=1800)
    args = ap.parse_args(argv)

    out_dir, rea_dir, deep_dir = Path(args.out_dir), Path(args.rea_dir), Path(args.deep_dir)
    alt_dir = out_dir.parent / "jadx-alt"
    for d in (rea_dir, deep_dir):
        d.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["JAVA_OPTS"] = f"-Xms512m -Xmx{args.heap}"
    deadline = time.time() + args.total_deadline
    record = {
        "jadx": args.jadx, "apk": args.apk, "heap": args.heap,
        "threads": args.threads, "attempts": [],
        "chosen_dir": str(out_dir), "chosen_exit_code": None,
        "chosen_java_files": 0, "manifest_present": False, "error": None,
    }

    def remaining_timeout():
        return max(30, min(args.attempt_timeout, int(deadline - time.time())))

    try:
        for label, extra in (("version", ["--version"]), ("help", ["--help"])):
            try:
                proc = subprocess.run([args.jadx] + extra, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, timeout=60, env=env)
                text = proc.stdout.decode("utf-8", errors="replace")
            except (OSError, subprocess.TimeoutExpired) as exc:
                text = f"[jadx_run] {label} failed: {exc!r}\n"
            (rea_dir / f"jadx-{label}.txt").write_text(
                redact_text(text), encoding="utf-8", errors="replace")

        attempts = [
            ("full", out_dir,
             ["--show-bad-code", "--no-debug-info", "-j", str(args.threads)]),
        ]
        chosen = None
        for idx, (label, tree, flags) in enumerate(attempts, start=1):
            safe_rmtree(tree)
            argv_cmd = [args.jadx] + flags + ["--output-dir", str(tree), args.apk]
            rec = run_attempt(argv_cmd, env, remaining_timeout(),
                              rea_dir / f"jadx-attempt{idx}.log")
            rec.update({"label": label, "tree": str(tree),
                        "java_files": count_java(tree),
                        "manifest_present":
                            (tree / "resources" / "AndroidManifest.xml").is_file()})
            record["attempts"].append(rec)
            chosen = rec
            print(f"jadx_run: attempt {idx} ({label}) exit={rec['exit_code']} "
                  f"java={rec['java_files']} timed_out={rec['timed_out']}",
                  flush=True)

        # Fallback 2: zero output usually means a rejected flag or crash.
        if chosen["java_files"] == 0 and time.time() < deadline:
            safe_rmtree(out_dir)
            argv_cmd = [args.jadx, "--show-bad-code",
                        "--output-dir", str(out_dir), args.apk]
            rec = run_attempt(argv_cmd, env, remaining_timeout(),
                              rea_dir / "jadx-attempt2.log")
            rec.update({"label": "minimal", "tree": str(out_dir),
                        "java_files": count_java(out_dir),
                        "manifest_present":
                            (out_dir / "resources" / "AndroidManifest.xml").is_file()})
            record["attempts"].append(rec)
            chosen = rec
            print(f"jadx_run: attempt 2 (minimal) exit={rec['exit_code']} "
                  f"java={rec['java_files']}", flush=True)

        # Fallback 3: tiny partial tree -> simple decompilation mode,
        # keep whichever tree yielded more Java files.
        if (0 < chosen["java_files"] < 500 and chosen["exit_code"] not in (0, None)
                and time.time() < deadline):
            safe_rmtree(alt_dir)
            argv_cmd = [args.jadx, "--show-bad-code", "--no-debug-info",
                        "-j", str(args.threads),
                        "--decompilation-mode", "simple",
                        "--output-dir", str(alt_dir), args.apk]
            rec = run_attempt(argv_cmd, env, remaining_timeout(),
                              rea_dir / "jadx-attempt3.log")
            rec.update({"label": "simple-mode", "tree": str(alt_dir),
                        "java_files": count_java(alt_dir),
                        "manifest_present":
                            (alt_dir / "resources" / "AndroidManifest.xml").is_file()})
            record["attempts"].append(rec)
            print(f"jadx_run: attempt 3 (simple) exit={rec['exit_code']} "
                  f"java={rec['java_files']}", flush=True)
            if rec["java_files"] > chosen["java_files"]:
                safe_rmtree(out_dir)
                alt_dir.rename(out_dir)
                rec["tree"] = str(out_dir)
                chosen = rec
            else:
                safe_rmtree(alt_dir)

        record["chosen_exit_code"] = chosen["exit_code"]
        record["chosen_java_files"] = chosen["java_files"]
        record["manifest_present"] = chosen["manifest_present"]
        # Compat copies for census-era tooling / deep.py log parsing.
        chosen_log = rea_dir / chosen["log_file"]
        if chosen_log.is_file():
            (rea_dir / "jadx.log").write_text(
                chosen_log.read_text(encoding="utf-8", errors="replace"),
                encoding="utf-8", errors="replace")
        (rea_dir / "jadx.exit.txt").write_text(
            f"jadx exit code: {chosen['exit_code']}\n", encoding="utf-8")
    except Exception as exc:  # never fatal; census/deep judge what landed
        record["error"] = repr(exc)[:1000]

    (deep_dir / "jadx-run.json").write_text(
        redact_text(json.dumps(record, indent=2, ensure_ascii=False)) + "\n",
        encoding="utf-8")
    print(f"jadx_run: chosen exit={record['chosen_exit_code']} "
          f"java={record['chosen_java_files']} error={record['error']}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
