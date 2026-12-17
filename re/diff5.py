#!/usr/bin/env python3
"""RE round 5 slice D, leg 1: older-version hunt v2 + version diff. CI only.

Round 4 tried 4 mirror pages / 25 extracted candidates and closed
inconclusive (404/522/malformed). Round 5 inverts the order:

  1. DIRECT candidates first -- concrete APK URLs resolved during the
     round-5 search (2026-12-17, browser.search/browser.open text
     fetch; each entry below carries its provenance). No URL here was
     guessed or constructed from a domain pattern.
  2. SOURCE PAGES second -- mirror pages found by the same search
     (plus the round-4 pages, kept for continuity), fetched in CI and
     run through deep4_static's candidate extractor, so a page whose
     download link moved since the search still yields candidates.
     Extracted candidates not already tried are attempted after the
     direct ones, ranked by deep4's kind score.

Every candidate actually attempted is downloaded bounded (size cap,
wall-clock deadline, APK magic = zip + AndroidManifest.xml + dex),
deleted after analysis, never committed/uploaded. For each valid APK:
size, SHA-256, package, versionCode/versionName, signer cert SHA-256
set + subject, and a signer-lineage verdict vs the hash-gated v7.5
baseline. The best genuine older build (same package, lower
versionCode; same-signer preferred) gets a full shape diff vs v7.5:
class counts, permissions, components, SDK fingerprints, native libs,
assets (dataf presence), player/ads shape, feature delta. If no
genuine older same-package build is obtained, the per-candidate
attempt census is the deliverable and the verdict says so plainly --
that closes the round-4 "inconclusive" with evidence either way.

Exit 0 with evidence; nonzero ONLY when the v7.5 baseline APK is
missing or fails the size/SHA-256 hash gate.

HARD BOUNDARY: shape only. No stream/config values, keys, tokens or
backend hosts. Candidate/source-page mirror URLs are provenance and
are named (host + path shape; direct-candidate path basename kept,
query dropped); final download hosts named, paths shape-only, file
hosts shape-only (deep4 rule). APK SHA-256 and signer cert SHA-256
are identity evidence and are reported in full (deep4 precedent);
they are restored after the redact4 sweep only in validated
sha256-named fields, and the in-script residual scan allowlists
exactly those digests + provenance hosts. A plain
`redact4.py --check` on this output will therefore flag the
allowlisted provenance/digests -- use the in-script residual_scan
verdict as the gate (see re/round5-notes-diff.md).

Reuse by import (same directory): deep4_static (AXML/jadx manifest,
signer, apk census + census/manifest diff, candidate extraction,
bounded download), redact4 (redaction sweep). Stdlib only.
"""

import argparse
import collections
import hashlib
import json
import re
import shutil
import sys
import tempfile
import traceback
import urllib.parse
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import deep4_static as d4   # noqa: E402
import redact4              # noqa: E402

BASELINE = {
    "package": "app.cricfy.tv",
    "version_name": "7.5",
    "version_code": 54,
    "size_bytes": 20168036,
    "sha256": "43293f09dcd1a7090b9469305f90b46944fffaf440329c1b9e7876698b31b8ba",
}
KNOWN_V75_SIGNER_PREFIX = d4.KNOWN_V75_SIGNER_PREFIX  # "42d56eca"

# ---------------------------------------------------------------------------
# Candidates. Provenance: round-5 search/fetch on 2026-12-17 unless marked
# round-4 (already in repo: deep4_static.DEFAULT_OLDER_PAGES). "claimed" is
# what the source page asserts -- never trusted; the APK manifest decides.
# ---------------------------------------------------------------------------
DIRECT_CANDIDATES = [
    {
        # Fetch of the all-versions page's "Download v7.3" link resolved
        # to this exact URL (binary body, HTTP 200, no extractable text).
        "url": "https://cricfyapktv.net/Downloads/CRICFy_v7.3.apk",
        "source_page": "https://cricfyapktv.net/all-versions/",
        "claimed_version": "7.3",
        "provenance": "search 'Cricfy TV APK older version' result 0; "
                      "page table lists v7.3 (Nov 2026) as 'Previous' "
                      "with this download link; v5.1 and below listed "
                      "as not hosted",
    },
    {
        # cricfy.pk/download claims v6.8; its download button resolves
        # to a file named *_6.7.apk on a mirror host. Filename/version
        # mismatch is exactly what the manifest check is for.
        "url": "https://download.netmiror.com/cricfytv.com.pk_6.7.apk",
        "source_page": "https://cricfy.pk/download",
        "claimed_version": "6.8 (page) / 6.7 (filename)",
        "provenance": "search 'cricfy .apk v6.8' result 5; page claims "
                      "v6.8 17 MB; button host download.netmiror.com, "
                      "resolved URL returned by fetch",
    },
    {
        # Shortlink printed in the article body. Claimed version
        # unstated there; lowest priority, redirect target unknown
        # until CI follows it (final host recorded, path shape only).
        "url": "https://tinyurl.com/4dj98m8a",
        "source_page": "https://firestickhacks.com/ak47-sports-alternatives/",
        "claimed_version": None,
        "provenance": "search result text: 'CricFy TV APK link: "
                      "https://tinyurl.com/4dj98m8a' (Downloader code "
                      "6012538); version not stated",
    },
]

SOURCE_PAGES = [
    # (url, claimed_version, provenance)
    ("https://cricfyapktv.net/all-versions/", "7.3",
     "round-5 search; also hosts the direct v7.3 candidate above"),
    ("https://cricfy.pk/download", "6.8",
     "round-5 search; button resolved to direct candidate above"),
    ("https://cricfy.rest/download/", "7.1",
     "round-5 search; 5-second timer page, button not in static HTML "
     "fetch -- CI extraction may or may not find it"),
    ("https://cricfy.rest/old-versions/", "6.6-7.3 (table only)",
     "round-5 search; page states it serves only its latest upload, "
     "table is a public record, not hosted files"),
    ("https://cricyfy.com.in/cricfy-tv-apk/", "7.2 (archive 7.1/6.8/5.7)",
     "round-5 search; WARNING page claims package "
     "com.cricfy.livetv.sports, not app.cricfy.tv -- likely a "
     "different/repacked lineage; manifest check decides"),
    ("https://cricfy.net.in/old-versions/", "6.8 down to 4.2 (table)",
     "round-5 search; every 'Get' link resolved to one parked-domain "
     "shortlink (inlivku.online, domain-for-sale page) -- expected "
     "dead, kept to close it with evidence"),
    ("https://get-cricfytv.com/cricfy-tv-old-versions/", "6.8 latest",
     "round-5 search; lists v6.7-5.8, points at 'trusted archives'"),
    ("https://cricfytvin.com/blog/cricfy-tv-old-versions", "7.2/6.8",
     "round-5 search; old-versions guide, download via site page"),
    ("https://criicfy.org/", "7.3 (details) / 6.8 (title)",
     "round-5 search; self-contradictory version claims"),
    ("https://cricfyx.com/", "7.3 (title) / 6.8 (banner)",
     "round-5 search; banner says v6.8 file uploaded"),
    ("https://www.cricfy.cricket/download/", "6.6",
     "round-4 page (deep4_static.DEFAULT_OLDER_PAGES)"),
    ("https://www.cricfy.football/", "6.6",
     "round-4 page"),
    ("https://cricfyapp.pk/https-cricfyapp-pk-cricfy-tv-v6-6-apk/", "6.6",
     "round-4 page"),
    ("https://cricfy.to/", None,
     "round-4 page"),
]

MAX_PAGE_BYTES = 4 * 1024 * 1024
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def url_provenance(url):
    """Mirror provenance shape: host named, path = segment shapes,
    basename kept only when it is a plain .apk filename, query dropped."""
    try:
        p = urllib.parse.urlsplit(url)
    except ValueError:
        return {"host": None, "path_shape": None}
    base = Path(p.path or "").name
    return {
        "host": p.hostname,
        "path_shape": d4.d3s.path_shape(p.path) if p.hostname else None,
        "basename": base if re.fullmatch(r"[\w.\-]{1,80}\.apk", base or "")
        else None,
        "has_query": bool(p.query),
    }


def apk_magic(path):
    """Zip + manifest + dex, plus first-bytes shape. Never raises."""
    out = {"is_zip": False, "has_manifest_entry": False, "has_dex": False}
    try:
        with open(path, "rb") as fh:
            out["magic_hex_prefix"] = fh.read(4).hex()
    except OSError:
        out["magic_hex_prefix"] = None
        return out
    out["is_zip"] = zipfile.is_zipfile(path)
    if out["is_zip"]:
        try:
            with zipfile.ZipFile(path) as zf:
                names = zf.namelist()
            out["entry_count"] = len(names)
            out["has_manifest_entry"] = "AndroidManifest.xml" in names
            out["has_dex"] = any(d4.DEX_RE.fullmatch(n) for n in names)
        except zipfile.BadZipFile:
            pass
    out["looks_like_apk"] = bool(out["has_manifest_entry"]
                                 and out["has_dex"])
    return out


def lineage_verdict(manifest, signer, v75_signer_set):
    """Per-candidate verdict vs baseline. Shape/identity only."""
    pkg = (manifest or {}).get("package")
    try:
        vc = int(manifest["version_code"])
    except (KeyError, TypeError, ValueError):
        vc = None
    signer_set = set((signer or {}).get("sha256_set") or [])
    same_signer = bool(signer_set & v75_signer_set)
    both_measured = bool(signer_set and v75_signer_set)
    if pkg != BASELINE["package"]:
        verdict = "different-package"
    elif vc is not None and vc >= BASELINE["version_code"]:
        verdict = ("same-package-not-older"
                   + ("-same-signer" if same_signer else ""))
    elif same_signer:
        verdict = "genuine-older-same-signer"
    elif both_measured:
        verdict = "older-versioncode-different-signer"
    else:
        verdict = "older-versioncode-signer-unmeasured"
    return {
        "verdict": verdict,
        "package": pkg,
        "package_same": pkg == BASELINE["package"],
        "version_name": (manifest or {}).get("version_name"),
        "version_code": vc,
        "version_code_delta_vs_v75": (BASELINE["version_code"] - vc
                                      if vc is not None else None),
        "is_older_version_code": (vc is not None
                                  and vc < BASELINE["version_code"]),
        "signer_sha256_set": sorted(signer_set),
        "signer_subjects": sorted({c.get("subject") for c in
                                   (signer or {}).get("certificates", [])
                                   if c.get("subject")}),
        "signer_method": (signer or {}).get("method"),
        "same_signer_as_v75": same_signer,
        "signer_both_measured": both_measured,
        "matches_known_v75_signer_prefix": any(
            s.startswith(KNOWN_V75_SIGNER_PREFIX) for s in signer_set),
    }


def player_ads_shape(census):
    """Player/ads feature shape from SDK fingerprints (presence only)."""
    fps = (census or {}).get("sdk_fingerprints_dex") or {}
    groups = {
        "player": ["media3_exoplayer", "ijkplayer", "libvlc", "hls",
                   "dash", "cast"],
        "ads": [k for k in fps if k.startswith("ads_")],
        "analytics_remote": ["firebase_core", "firebase_analytics",
                             "firebase_crashlytics", "firebase_messaging",
                             "firebase_remote_config"],
        "network_data": ["retrofit", "okhttp", "glide", "coil",
                         "picasso", "gson", "moshi", "room",
                         "workmanager", "play_billing"],
        "framework": ["flutter", "react_native", "unity_engine",
                      "kotlin_coroutines", "hilt_dagger", "webview"],
    }
    return {g: {k: bool((fps.get(k) or {}).get("present")) for k in keys}
            for g, keys in groups.items()}


def feature_delta(v75_census, older_census, v75_manifest, older_manifest):
    """Human-scale feature delta derived from shape diffs only."""
    notes = []
    cd = d4.census_diff(v75_census, older_census)
    for sdk, row in sorted((cd.get("sdk_presence_delta") or {}).items()):
        notes.append(f"SDK {sdk}: v7.5 present={row['v75_present']}, "
                     f"older present={row['older_present']}")
    md = d4.manifest_diff(v75_manifest, older_manifest)
    if "error" not in md:
        for label in ("permissions", "features", "meta_data_names"):
            d = md.get(label) or {}
            if d.get("only_in_first_count") or d.get("only_in_second_count"):
                notes.append(
                    f"{label}: +{d.get('only_in_first_count')} in v7.5 "
                    f"{d.get('only_in_first')}, "
                    f"+{d.get('only_in_second_count')} in older "
                    f"{d.get('only_in_second')}")
        for tag, d in sorted((md.get("components") or {}).items()):
            if d.get("only_in_first_count") or d.get("only_in_second_count"):
                notes.append(
                    f"components/{tag}: +{d.get('only_in_first_count')} "
                    f"in v7.5, +{d.get('only_in_second_count')} in older "
                    f"(names in manifest_diff)")
    dataf = cd.get("dataf") or {}
    notes.append(f"dataf asset: v7.5 present="
                 f"{(dataf.get('v75') or {}).get('present')}, older "
                 f"present={(dataf.get('older') or {}).get('present')}")
    return {"notes": notes, "census_diff": cd, "manifest_diff": md,
            "player_ads_shape": {"v75": player_ads_shape(v75_census),
                                 "older": player_ads_shape(older_census)}}


def attempt_candidate(cand, idx, work_dir, cap, timeout, tools_dir,
                      jadx_timeout, v75_signer_set, keep_apk=False):
    """Download + identify one candidate. Returns (record, apk_path|None).
    Caller deletes apk_path. Record never contains the raw URL query or
    any config/stream value."""
    url = cand["url"]
    rec = {
        "candidate_index": idx,
        "origin": cand.get("origin"),          # direct | source-page
        "claimed_version": cand.get("claimed_version"),
        "source_page": url_provenance(cand["source_page"])
        if cand.get("source_page") else None,
        "candidate": url_provenance(url),
        "candidate_kind": cand.get("kind"),
        "provenance": cand.get("provenance"),
    }
    dest = Path(work_dir) / f"candidate-{idx}.apk"
    result = d4._download_capped(url, dest, cap, timeout)
    rec["download"] = {k: v for k, v in result.items() if k != "final_url"}
    if not result.get("ok"):
        rec["outcome"] = "download-failed"
        return rec, None
    final = urllib.parse.urlsplit(result["final_url"])
    if d4._is_file_host(final.hostname):
        rec["final_download_host"] = None
        rec["final_download_host_shape"] = d4.host_shape(final.hostname or "")
    else:
        rec["final_download_host"] = final.hostname
        rec["final_download_host_shape"] = d4.host_shape(final.hostname or "")
    rec["final_path_shape"] = d4.d3s.path_shape(final.path)
    rec["redirected_off_candidate_host"] = (
        (final.hostname or "") != (urllib.parse.urlsplit(url).hostname or ""))
    rec["apk_magic"] = apk_magic(dest)
    if not rec["apk_magic"]["looks_like_apk"]:
        rec["outcome"] = "not-an-apk"
        rec["rejected_reason"] = ("downloaded bytes are not an APK "
                                  "(zip/manifest/dex check failed); "
                                  "see apk_magic + content_type")
        dest.unlink(missing_ok=True)
        return rec, None
    # Identity: jadx resources preferred, binary AXML fallback (deep4).
    jadx_man, jadx_rec = d4.jadx_manifest(dest, tools_dir, work_dir,
                                          jadx_timeout)
    axml_man = d4.manifest_from_apk(dest)
    manifest = jadx_man or axml_man
    rec["manifest_jadx_attempt"] = jadx_rec
    rec["manifest"] = manifest
    if jadx_man and "error" not in axml_man:
        rec["manifest_crosscheck"] = {
            "package_agrees": jadx_man.get("package") == axml_man.get("package"),
            "version_code_agrees": str(jadx_man.get("version_code"))
                                   == str(axml_man.get("version_code")),
        }
    signer = d4.signer_info(dest, tools_dir)
    rec["signer"] = signer
    rec["lineage"] = lineage_verdict(manifest, signer, v75_signer_set)
    rec["outcome"] = "apk-identified"
    rec["sha256"] = result.get("sha256")
    rec["size_bytes"] = result.get("size_bytes")
    if not keep_apk:
        pass  # caller decides; path returned for possible diff
    return rec, dest


def collect_source_page_candidates(args, tried_urls):
    """Fetch source pages, extract candidates (deep4 extractor).
    Returns (page_records, ranked_new_candidates)."""
    page_urls = [p[0] for p in SOURCE_PAGES]
    claimed = {p[0]: p[1] for p in SOURCE_PAGES}
    pooled = {}
    records = []
    for page_index, (page_url, claim, prov) in enumerate(SOURCE_PAGES):
        rec = {"page_index": page_index, "page": url_provenance(page_url),
               "claimed_version": claim, "provenance": prov,
               "candidate_count": 0, "new_candidate_count": 0}
        try:
            status, final_url, body, ctype = d4._http_get_capped(
                page_url, MAX_PAGE_BYTES, args.timeout)
        except Exception as exc:
            rec.update(ok=False, error_kind=type(exc).__name__,
                       error=str(exc)[:300])
            records.append(rec)
            continue
        final_host = urllib.parse.urlsplit(final_url).hostname
        rec.update(ok=True, http_status=status, content_type=ctype,
                   body_bytes_capped=len(body),
                   final_host=final_host,
                   redirected_off_page_host=final_host
                   != urllib.parse.urlsplit(page_url).hostname)
        cands = d4._extract_page_candidates(
            body.decode("utf-8", "replace"), final_url, page_urls)
        rec["candidate_count"] = len(cands)
        rec["candidate_kinds"] = d4.capped(
            collections.Counter(c["kind"] for c in cands), 10)
        for cand in cands:
            if cand["url"] in tried_urls:
                continue
            existing = pooled.get(cand["url"])
            if existing is None:
                pooled[cand["url"]] = {
                    "url": cand["url"], "kind": cand["kind"],
                    "score": cand["score"], "origin": "source-page",
                    "source_page": page_url,
                    "claimed_version": claimed.get(page_url),
                    "provenance": f"extracted in CI from source page "
                                  f"index {page_index} "
                                  f"({cand['attr_source']})",
                    "page_index": page_index}
                rec["new_candidate_count"] += 1
            elif cand["score"] > existing["score"]:
                existing.update(kind=cand["kind"], score=cand["score"])
        records.append(rec)
    ranked = sorted(pooled.values(),
                    key=lambda c: (-c["score"], c["page_index"]))
    return records, ranked


def restore_identity_fields(raw, redacted, path=()):
    """Restore validated hex64 digests in sha256-named fields and
    provenance host strings after the redact4 sweep. Everything else
    stays redacted. Returns set of restored digest strings."""
    restored = set()
    if isinstance(raw, dict) and isinstance(redacted, dict):
        for key, value in raw.items():
            if key not in redacted:
                continue
            if isinstance(value, str) and HEX64_RE.match(value) and (
                    "sha256" in key.lower()):
                redacted[key] = value
                restored.add(value)
            elif key in ("host", "final_host", "final_download_host",
                         "source_page_host") and isinstance(value, str) \
                    and re.fullmatch(r"[a-z0-9.\-]{3,80}", value):
                redacted[key] = value
            elif isinstance(value, list) and "sha256" in key.lower():
                vals = [v for v in value
                        if isinstance(v, str) and HEX64_RE.match(v)]
                if vals and len(vals) == len(value):
                    redacted[key] = vals
                    restored.update(vals)
                else:
                    restore_identity_fields(value, redacted[key],
                                            path + (key,))
            else:
                restored |= restore_identity_fields(
                    value, redacted[key], path + (key,))
    elif isinstance(raw, list) and isinstance(redacted, list):
        for a, b in zip(raw, redacted):
            restored |= restore_identity_fields(a, b, path)
    return restored


def residual_scan(text, allowed_digests, allowed_hosts):
    scan = redact4.residual_scan(text)
    # Subtract allowlisted identity evidence: full SHA-256 digests and
    # named mirror/provenance hosts. Counted separately, never hidden.
    digest_hits = sum(text.count(d) for d in allowed_digests)
    host_hits = sum(len(re.findall(r"\b" + re.escape(h) + r"\b", text))
                    for h in allowed_hosts if h)
    scan["allowlisted_digest_occurrences"] = digest_hits
    scan["allowlisted_host_occurrences"] = host_hits
    adjusted = dict(scan)
    adjusted["long_hex"] = max(0, scan["long_hex"] - digest_hits)
    # SHA-256 hex also matches the long_base64 pattern; same allowlist.
    adjusted["long_base64"] = max(0, scan["long_base64"] - digest_hits)
    adjusted["bare_host"] = max(0, scan["bare_host"] - host_hits)
    adjusted["url"] = scan["url"]  # provenance is host+shape, never a URL
    adjusted["total"] = sum(adjusted[k] for k in
                            ("url", "ip", "long_hex", "jwt", "email",
                             "token_assignment", "bare_host",
                             "long_base64"))
    adjusted["clean"] = adjusted["total"] == 0
    adjusted["raw_redact4_total"] = scan["total"]
    return adjusted


def render_md(doc):
    lines = ["# Cricfy RE round 5 -- slice D leg 1: older-version hunt v2",
             "",
             f"- Baseline v7.5: {doc['baseline']['size_bytes']} B, "
             f"sha256 `{doc['baseline']['sha256']}`, hash gate "
             f"{doc['baseline']['hash_gate']}",
             f"- Verdict: **{doc['verdict']}**",
             f"- Candidates attempted: {doc['attempt_census']['attempted']}"
             f" (direct {doc['attempt_census']['direct_attempted']}, "
             f"source-page {doc['attempt_census']['source_page_attempted']});"
             f" outcomes {doc['attempt_census']['outcomes']}",
             "", "## Attempts", "",
             "| # | origin | claimed | candidate host | outcome | "
             "package | version | lineage |",
             "|---|---|---|---|---|---|---|---|"]
    for a in doc["attempts"]:
        lin = a.get("lineage") or {}
        lines.append(
            f"| {a['candidate_index']} | {a.get('origin')} | "
            f"{a.get('claimed_version')} | "
            f"{(a.get('candidate') or {}).get('host')} | "
            f"{a.get('outcome')} | {lin.get('package')} | "
            f"{lin.get('version_name')} ({lin.get('version_code')}) | "
            f"{lin.get('verdict')} |")
    lines += ["", "## Source pages", ""]
    for p in doc["source_pages"]:
        lines.append(f"- page {p['page_index']} "
                     f"`{(p.get('page') or {}).get('host')}` claimed "
                     f"{p.get('claimed_version')}: ok={p.get('ok')} "
                     f"status={p.get('http_status')} candidates="
                     f"{p.get('candidate_count')} new="
                     f"{p.get('new_candidate_count')}"
                     + (f" error={p.get('error_kind')}"
                        if not p.get("ok") else ""))
    diff = doc.get("older_diff")
    if diff:
        lines += ["", "## Older-build diff vs v7.5", "",
                  f"- Chosen candidate index "
                  f"{diff['candidate_index']}: "
                  f"{diff['lineage']['verdict']}, version "
                  f"{diff['lineage']['version_name']} "
                  f"({diff['lineage']['version_code']}), "
                  f"{diff['size_bytes']} B, sha256 `{diff['sha256']}`"]
        lines += [f"- {n}" for n in diff["feature_delta"]["notes"]]
        scalars = (diff["feature_delta"]["census_diff"]
                   .get("scalars") or {})
        lines += ["", "| scalar | v7.5 | older | delta |",
                  "|---|---|---|---|"]
        for key, row in scalars.items():
            lines.append(f"| {key} | {row.get('v75')} | "
                         f"{row.get('older')} | "
                         f"{row.get('delta_v75_minus_older')} |")
    lines += ["", "## Limits", ""]
    lines += [f"- {x}" for x in doc["conclusion_limits"]]
    lines += ["", f"Residual scan: {doc.get('residual_scan')}", ""]
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--apk", required=True, help="hash-gated v7.5 APK")
    ap.add_argument("--jadx-dir", default="out/jadx",
                    help="v7.5 jadx tree (manifest preferred source)")
    ap.add_argument("--out-dir", default="out")
    ap.add_argument("--tools-dir", default="tools")
    ap.add_argument("--work-dir", default=None,
                    help="scratch for candidate APKs (deleted after); "
                         "default: temp dir")
    ap.add_argument("--timeout", type=int, default=120,
                    help="per-request timeout/deadline, seconds")
    ap.add_argument("--max-candidate-mb", type=int, default=80)
    ap.add_argument("--max-attempts", type=int, default=12,
                    help="total candidate download attempts cap")
    ap.add_argument("--jadx-timeout", type=int, default=300)
    ap.add_argument("--skip-source-pages", action="store_true",
                    help="direct candidates only (debugging)")
    args = ap.parse_args(argv)

    apk_path = Path(args.apk)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # --- hash gate: the ONLY nonzero exit ---------------------------------
    gate = {"expected_size_bytes": BASELINE["size_bytes"],
            "expected_sha256": BASELINE["sha256"]}
    if not apk_path.is_file():
        print(f"::error::diff5: baseline APK missing: {apk_path}",
              file=sys.stderr)
        return 1
    gate["actual_size_bytes"] = apk_path.stat().st_size
    gate["actual_sha256"] = sha256_file(apk_path)
    gate["hash_gate"] = ("pass" if gate["actual_size_bytes"]
                         == BASELINE["size_bytes"]
                         and gate["actual_sha256"] == BASELINE["sha256"]
                         else "FAIL")
    if gate["hash_gate"] != "pass" or not zipfile.is_zipfile(apk_path):
        print(f"::error::diff5: baseline hash gate failed: {gate}",
              file=sys.stderr)
        return 1

    work_dir = Path(args.work_dir) if args.work_dir else Path(
        tempfile.mkdtemp(prefix="diff5-"))
    work_dir.mkdir(parents=True, exist_ok=True)
    cap = args.max_candidate_mb * 1024 * 1024

    # Baseline identity/census (guarded; census failure degrades diff).
    v75_manifest = d4.manifest_from_jadx_dir(Path(args.jadx_dir))
    if "error" in v75_manifest:
        axml = d4.manifest_from_apk(apk_path)
        if "error" not in axml:
            v75_manifest = axml
    try:
        v75_signer = d4.signer_info(apk_path, args.tools_dir)
    except Exception:
        v75_signer = {"sha256_set": [],
                      "error": traceback.format_exc(limit=2)[-500:]}
    v75_signer_set = set(v75_signer.get("sha256_set") or [])
    try:
        v75_census = d4.apk_census(apk_path)
    except Exception:
        v75_census = {"error": traceback.format_exc(limit=2)[-800:]}

    attempts = []
    kept = {}   # candidate_index -> Path (valid APKs, deleted at end)
    tried_urls = set()
    idx = 0

    def run(cand):
        nonlocal idx
        tried_urls.add(cand["url"])
        try:
            rec, path = attempt_candidate(
                cand, idx, work_dir, cap, args.timeout, args.tools_dir,
                args.jadx_timeout, v75_signer_set)
        except Exception:
            rec = {"candidate_index": idx, "origin": cand.get("origin"),
                   "claimed_version": cand.get("claimed_version"),
                   "candidate": url_provenance(cand["url"]),
                   "outcome": "attempt-error",
                   "error": traceback.format_exc(limit=3)[-1000:]}
            path = None
        attempts.append(rec)
        if path is not None:
            kept[idx] = path
        idx += 1
        return rec

    for cand in DIRECT_CANDIDATES:
        if idx >= args.max_attempts:
            break
        run({**cand, "origin": "direct", "kind": "direct-apk-url"})

    source_pages = []
    extracted_ranked = []
    if not args.skip_source_pages:
        try:
            source_pages, extracted_ranked = \
                collect_source_page_candidates(args, tried_urls)
        except Exception:
            source_pages = [{"error": traceback.format_exc(limit=3)[-1000:]}]
        for cand in extracted_ranked:
            if idx >= args.max_attempts:
                break
            # Stop early once a genuine older same-signer build is in
            # hand AND at least the direct set was tried: extra mirror
            # downloads add risk, not evidence. Different-signer or
            # unmeasured older builds do not stop the hunt.
            if any((a.get("lineage") or {}).get("verdict")
                   == "genuine-older-same-signer" for a in attempts):
                break
            run(cand)

    # --- choose best older build for the diff ------------------------------
    def rank(rec):
        v = (rec.get("lineage") or {}).get("verdict")
        order = {"genuine-older-same-signer": 0,
                 "older-versioncode-signer-unmeasured": 1,
                 "older-versioncode-different-signer": 2}
        if v not in order:
            return None
        vc = (rec.get("lineage") or {}).get("version_code") or 0
        return (order[v], -vc)  # best lineage, then newest older build

    ranked = sorted((r for r in attempts if rank(r) is not None),
                    key=rank)
    older_diff = None
    if ranked and "error" not in v75_census:
        best = ranked[0]
        path = kept.get(best["candidate_index"])
        if path is not None and path.is_file():
            try:
                older_census = d4.apk_census(path)
                older_diff = {
                    "candidate_index": best["candidate_index"],
                    "lineage": best["lineage"],
                    "size_bytes": best.get("size_bytes"),
                    "sha256": best.get("sha256"),
                    "older_census": older_census,
                    "feature_delta": feature_delta(
                        v75_census, older_census, v75_manifest,
                        best.get("manifest") or {}),
                    "note": "shape diff only; older build not "
                            "decompiled wholesale",
                }
            except Exception:
                older_diff = {"candidate_index": best["candidate_index"],
                              "error": traceback.format_exc(limit=3)[-1000:]}

    # Delete every candidate APK + jadx scratch: never artifact/repo.
    deleted = {}
    for i, path in kept.items():
        try:
            path.unlink()
            deleted[str(i)] = True
        except OSError:
            deleted[str(i)] = False
    jadx_tree = work_dir / "older-jadx"
    if jadx_tree.exists():
        shutil.rmtree(jadx_tree, ignore_errors=True)
    if not args.work_dir:
        shutil.rmtree(work_dir, ignore_errors=True)

    outcomes = collections.Counter(a.get("outcome") for a in attempts)
    lineage_counts = collections.Counter(
        (a.get("lineage") or {}).get("verdict") for a in attempts
        if a.get("lineage"))
    if ranked and ranked[0]["lineage"]["verdict"] \
            == "genuine-older-same-signer":
        verdict = ("genuine-older-same-signer: older build obtained, "
                   "same package + same signer cert + lower "
                   "versionCode; diff recorded (mirror provenance "
                   "still unverified)")
    elif ranked:
        verdict = (f"older-build-obtained-lineage-qualified: best is "
                   f"{ranked[0]['lineage']['verdict']}; diff recorded "
                   f"as shape context, lineage not proven")
    elif attempts and any(a.get("outcome") == "apk-identified"
                          for a in attempts):
        verdict = ("no-older-build: APKs obtained but none is an older "
                   "same-package build; per-candidate census closes "
                   "the hunt honestly")
    else:
        verdict = ("no-apk-obtained: every candidate failed download "
                   "or APK-magic within caps; per-candidate census "
                   "closes the hunt honestly (round-4 inconclusive "
                   "superseded by this attempt census)")

    doc = {
        "baseline": {**BASELINE, **gate,
                     "manifest": v75_manifest,
                     "signer_sha256_set": sorted(v75_signer_set),
                     "signer_method": v75_signer.get("method"),
                     "matches_known_signer_prefix": any(
                         s.startswith(KNOWN_V75_SIGNER_PREFIX)
                         for s in v75_signer_set)},
        "verdict": verdict,
        "attempt_census": {
            "attempted": len(attempts),
            "direct_attempted": sum(1 for a in attempts
                                    if a.get("origin") == "direct"),
            "source_page_attempted": sum(1 for a in attempts
                                         if a.get("origin")
                                         == "source-page"),
            "max_attempts_cap": args.max_attempts,
            "extracted_candidates_not_attempted":
                max(0, len(extracted_ranked)
                    - sum(1 for a in attempts
                          if a.get("origin") == "source-page")),
            "outcomes": dict(outcomes),
            "lineage_verdicts": dict(lineage_counts),
            "candidate_apks_deleted": deleted,
        },
        "attempts": attempts,
        "source_pages": source_pages,
        "older_diff": older_diff,
        "conclusion_limits": [
            "mirror pages are third-party and mutually contradictory "
            "(same version claimed at different sizes/packages; one "
            "page claims a different package name entirely): claimed "
            "versions are provenance, never evidence -- manifest "
            "package/versionCode + signer cert decide",
            "same package+signer proves the APK was signed with the "
            "v7.5 key, not that the mirror is authorised or the build "
            "unmodified before signing",
            "a different-signer older build may be a repack or a "
            "legitimate key rotation (one mirror claims v7.5 changed "
            "signing key vs v7.4-); shape diff only, no lineage claim",
            "timer/JS-gated download buttons may yield no static "
            "candidate; that is recorded per page, not worked around",
            "candidate APKs exist only in the CI work dir during "
            "analysis and are deleted before outputs are written",
        ],
        "boundary": "shape only; mirror provenance hosts named, paths "
                    "shape-only; APK/signer SHA-256 identity evidence; "
                    "no stream/config values or backend hosts",
    }

    redacted = redact4.redact_obj(doc)
    restored = restore_identity_fields(doc, redacted)
    allowed_hosts = set()
    for a in attempts:
        for holder in (a.get("candidate"), a.get("source_page")):
            if holder and holder.get("host"):
                allowed_hosts.add(holder["host"])
        if a.get("final_download_host"):
            allowed_hosts.add(a["final_download_host"])
    for p in source_pages:
        if (p.get("page") or {}).get("host"):
            allowed_hosts.add(p["page"]["host"])
        if p.get("final_host"):
            allowed_hosts.add(p["final_host"])
    json_text = json.dumps(redacted, indent=2, ensure_ascii=False) + "\n"
    md_text = render_md(redacted)
    scan = residual_scan(json_text + md_text, restored, allowed_hosts)
    redacted["residual_scan"] = scan
    json_text = json.dumps(redacted, indent=2, ensure_ascii=False) + "\n"
    md_text = render_md(redacted)
    (out_dir / "diff5.json").write_text(json_text, encoding="utf-8")
    (out_dir / "diff5.md").write_text(md_text, encoding="utf-8")
    print(f"diff5: wrote {out_dir / 'diff5.json'} + {out_dir / 'diff5.md'} "
          f"(verdict={verdict[:70]!r}, attempts={len(attempts)}, "
          f"outcomes={dict(outcomes)}, "
          f"residual_clean={scan['clean']})", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
