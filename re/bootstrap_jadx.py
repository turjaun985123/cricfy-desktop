#!/usr/bin/env python3
"""Bootstrap the caller-supplied jadx-headless-mcp JAR for REA's jadx provider.

REA does not install Java or the headless JADX MCP JAR; both are
caller-supplied (REA_JADX_MCP_JAR / JAVA_HOME). The exact JAR version and
SHA-256 must come from `rea doctor --provider jadx --json` at runtime --
never hardcode a version from memory/docs. This script therefore:

  1. reads the captured doctor JSON (tolerating non-JSON noise around it),
  2. recursively extracts candidate download URLs and SHA-256 digests,
  3. downloads the best JAR candidate and verifies its SHA-256 when the
     doctor output provided one,
  4. exports REA_JADX_MCP_JAR via $GITHUB_ENV (and step outputs) so later
     workflow steps inherit it.

Explicit --url/--sha256 overrides (workflow_dispatch inputs) win over
doctor extraction; they exist so a first CI run that reveals the doctor
output carries no URL can be fixed without a code change.

Failure policy: fail loudly (nonzero exit + ::error::) when no URL can be
extracted or the digest does not match. The workflow marks this step
continue-on-error so the direct-JADX + census leg still runs; the failure
is recorded in the step summary. A silent fallback to a guessed JAR URL
would be worse than a loud failure.

Stdlib only.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

URL_RE = re.compile(r"https?://[^\s\"'<>\)\]]+")
SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
# Trailing punctuation that prose/JSON-ish text may glue onto a URL.
URL_TRAILING = ".,;:!?\"'"


def log(msg):
    print(msg, flush=True)


def fail(msg):
    print(f"::error::{msg}", flush=True)
    print(f"bootstrap_jadx: ERROR: {msg}", file=sys.stderr, flush=True)
    return 1


def collect_strings(obj, out):
    """Recursively collect every string (keys and values) from parsed JSON."""
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                out.append(k)
            collect_strings(v, out)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            collect_strings(v, out)


def load_doctor_text(path):
    """Return (raw_text, strings). Doctor output may be pure JSON, or JSON
    embedded in log noise; handle both. Missing file -> empty."""
    p = Path(path)
    if not p.is_file():
        return "", []
    raw = p.read_text(encoding="utf-8", errors="replace")
    strings = [raw]
    # Try whole-file JSON first, then the outermost {...} / [...] span.
    candidates = [raw]
    for open_c, close_c in (("{", "}"), ("[", "]")):
        i, j = raw.find(open_c), raw.rfind(close_c)
        if 0 <= i < j:
            candidates.append(raw[i : j + 1])
    for cand in candidates:
        try:
            parsed = json.loads(cand)
        except (ValueError, RecursionError):
            continue
        collect_strings(parsed, strings)
        break
    return raw, strings


def extract_urls(strings):
    urls = []
    for s in strings:
        for m in URL_RE.findall(s):
            u = m.rstrip(URL_TRAILING)
            if u not in urls:
                urls.append(u)
    return urls


def extract_shas(strings):
    shas = []
    for s in strings:
        for m in SHA256_RE.findall(s):
            v = m.lower()
            if v not in shas:
                shas.append(v)
    return shas


def rank_url(url):
    """Higher is better. Prefer a direct .jar download that names jadx."""
    u = url.lower()
    score = 0
    if u.endswith(".jar"):
        score += 40
    if ".jar" in u:
        score += 10
    if "jadx" in u:
        score += 30
    if "headless" in u:
        score += 20
    if "mcp" in u:
        score += 10
    if "github.com" in u and "/releases/" in u:
        score += 5
    # Docs/issues/pages are remediation pointers, not the artifact.
    if any(x in u for x in ("/issues", "/blob/", "/tree/", "/wiki", "docs.")):
        score -= 50
    return score


def download(url, dest):
    req = urllib.request.Request(
        url, headers={"User-Agent": "cricfy-desktop-re-bootstrap/1.0"}
    )
    h = hashlib.sha256()
    total = 0
    with urllib.request.urlopen(req, timeout=120) as resp, open(dest, "wb") as fh:
        while True:
            chunk = resp.read(1024 * 256)
            if not chunk:
                break
            fh.write(chunk)
            h.update(chunk)
            total += len(chunk)
    return total, h.hexdigest()


def append_env_file(var, name, value):
    path = os.environ.get(var)
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(f"{name}={value}\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--doctor", required=True, help="captured `rea doctor --provider jadx --json` output")
    ap.add_argument("--dest", required=True, help="where to write the JAR")
    ap.add_argument("--url", default="", help="explicit JAR URL override (wins over doctor extraction)")
    ap.add_argument("--sha256", default="", help="explicit expected SHA-256 override")
    ap.add_argument("--report", default="", help="optional path for a JSON bootstrap report")
    args = ap.parse_args(argv)

    report = {
        "ok": False,
        "source": None,
        "url": None,
        "expected_sha256": None,
        "actual_sha256": None,
        "size_bytes": None,
        "dest": str(Path(args.dest).resolve()),
        "doctor_urls_found": [],
        "doctor_sha256_found": [],
        "error": None,
    }

    def finish(code):
        if args.report:
            rp = Path(args.report)
            rp.parent.mkdir(parents=True, exist_ok=True)
            rp.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        return code

    raw, strings = load_doctor_text(args.doctor)
    if not raw:
        log(f"bootstrap_jadx: doctor output {args.doctor!r} missing/empty")
    urls = extract_urls(strings)
    shas = extract_shas(strings)
    # Report URLs without query strings (signed-URL hygiene).
    report["doctor_urls_found"] = [u.split("?", 1)[0] for u in urls]
    report["doctor_sha256_found"] = shas
    log(f"bootstrap_jadx: doctor output yielded {len(urls)} URL(s), {len(shas)} SHA-256 candidate(s)")
    for u in urls:
        log(f"  url candidate (score {rank_url(u)}): {u}")

    url = args.url.strip()
    expected = args.sha256.strip().lower()
    if url:
        report["source"] = "override"
    else:
        jar_urls = [u for u in urls if rank_url(u) > 0]
        if not jar_urls:
            report["error"] = (
                "could not extract a jadx-headless-mcp JAR URL from "
                "`rea doctor --provider jadx --json` output; inspect the "
                "captured doctor evidence and re-run with the "
                "jadx_mcp_url workflow input set"
            )
            return finish(fail(report["error"]))
        url = max(jar_urls, key=rank_url)
        report["source"] = "doctor"
    if not expected and len(shas) == 1:
        expected = shas[0]
    elif not expected and len(shas) > 1:
        # Ambiguous: verify against any of them below, record all.
        log("bootstrap_jadx: multiple SHA-256 candidates in doctor output; "
            "accepting a match against any, recording all in the report")
    report["url"] = url.split("?", 1)[0]
    report["expected_sha256"] = expected or None

    dest = Path(args.dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    log(f"bootstrap_jadx: downloading {url} -> {dest}")
    try:
        size, digest = download(url, dest)
    except Exception as exc:  # network/HTTP errors must be loud, not silent
        report["error"] = f"download failed for {url}: {exc!r}"
        return finish(fail(report["error"]))
    report["size_bytes"] = size
    report["actual_sha256"] = digest
    log(f"bootstrap_jadx: downloaded {size} bytes, sha256={digest}")

    # A JAR is a ZIP; an HTML error page with HTTP 200 must not pass.
    with open(dest, "rb") as fh:
        magic = fh.read(4)
    if magic[:2] != b"PK":
        report["error"] = f"downloaded file is not a JAR/ZIP (magic {magic!r}); URL likely points at a web page"
        return finish(fail(report["error"]))

    if expected and digest != expected:
        report["error"] = f"SHA-256 mismatch: expected {expected}, got {digest}"
        return finish(fail(report["error"]))
    if not expected and shas and digest not in shas:
        report["error"] = (
            f"SHA-256 {digest} matches none of the {len(shas)} digest(s) "
            "in doctor output"
        )
        return finish(fail(report["error"]))
    if not expected and not shas:
        log("::warning::bootstrap_jadx: doctor output carried no SHA-256; "
            "JAR accepted on ZIP-magic check only -- pin the digest via "
            "the jadx_mcp_sha256 workflow input once known")

    report["ok"] = True
    abs_dest = str(dest.resolve())
    append_env_file("GITHUB_ENV", "REA_JADX_MCP_JAR", abs_dest)
    append_env_file("GITHUB_OUTPUT", "jar_path", abs_dest)
    append_env_file("GITHUB_OUTPUT", "jar_sha256", digest)
    log(f"bootstrap_jadx: OK REA_JADX_MCP_JAR={abs_dest}")
    return finish(0)


if __name__ == "__main__":
    sys.exit(main())
