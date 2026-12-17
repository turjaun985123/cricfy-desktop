#!/usr/bin/env python3
"""Deep RE census (round 3, slice B) for the Cricfy TV APK. CI only.

Focus: (1) the JADX-failed classes from round 2 -- who they are, what
subsystem their partial source / smali / second-decompiler output points
to; (2) the opaque ``assets/dataf`` ZIP container -- central-directory
census only; (3) who in the decompiled code could read such an asset;
(4) a header-only multidex census.

Writes, into --out-dir:
  deep3-failed-dataf.json   machine-readable, redacted
  deep3-failed-dataf.md     human summary of the same

HARD BOUNDARY: structure/shape only. No stream URLs, keys, tokens,
decrypted values, or entry contents are emitted. ``dataf`` entry names
are emitted only when plainly benign (generic filenames); host-like,
token-like, or opaque names are reduced to shape (extension, length,
character-class pattern). Entry contents are never extracted or printed;
only the entropy of the *compressed* byte range is computed, in memory.
Evidence strings come from curated marker vocabularies (API names,
algorithm names, protocol field names) or counts. A final redaction
sweep (copied from deep.py) runs over every output byte.

Second decompiler / disassembler are OPTIONAL and independent:
  --cfr-jar PATH        CFR jar, if the workflow fetched one
  --baksmali-jar PATH   baksmali fat jar, if the workflow fetched one
  --tools-dir DIR       fallback: cfr*.jar / baksmali*.jar are picked up
                        from here when the explicit flags are absent
  --java PATH           java executable (default: java)
  --cfr-input-jar PATH  repeatable; pre-converted dex->jar inputs for
                        CFR. Without these, CFR is tried on the raw dex
                        files. NOTE: CFR decompiles JVM .class/.jar, not
                        dex, so raw-dex runs are expected to recover
                        nothing; the attempt is recorded honestly and
                        remaining dexes are skipped after a zero-output
                        probe instead of burning CI time.

Expected workflow tool pins (pin-by-version; the workflow records the
computed SHA-256 of each downloaded jar -- no digest is asserted here):
  CFR 0.152      https://github.com/leibnitz27/cfr/releases/download/0.152/cfr-0.152.jar
  baksmali 3.0.9 https://github.com/baksmali/smali/releases/download/3.0.9/baksmali-3.0.9-fat-release.jar
(Upstream google/smali publishes to Google Maven, not GitHub release
jars; baksmali/smali is the release-artifact mirror of google/smali.
CFR's GitHub home is leibnitz27/cfr; benf.org is the project site.)

Robustness: each section (and each tool sub-section) is isolated; a
failing part records its error and the rest still write. Exit 0 whenever
outputs could be written -- only the workflow's APK hash gate is fatal.
Temp extraction/decompile/disassembly trees live under
<out-dir>/../work (or the system temp dir) and are deleted afterwards.

Stdlib only.
"""

import argparse
import collections
import hashlib
import io
import json
import math
import re
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import traceback
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

MAX_SOURCE_BYTES = 4 * 1024 * 1024
MAX_SMALI_BYTES = 4 * 1024 * 1024
MAX_DATAF_BYTES = 512 * 1024 * 1024
DEFAULT_MAX_FAILED = 120

# --------------------------------------------------------------------------
# Redaction (copied minimal from deep.py; keep in sync with census.py /
# rea_mcp.py / jadx_run.py)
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
    if not seg:
        return ""
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,15}", seg) and not re.search(r"\d{4,}", seg):
        return seg
    return "{id}"


def redact_url(url):
    try:
        parts = urlsplit(url.rstrip(".,;:!?\"'"))
    except ValueError:
        return "{redacted-url}"
    if not parts.hostname:
        return "{redacted-url}"
    stripped = parts.path.strip("/")
    first = stripped.split("/", 1)[0] if stripped else ""
    pat = segment_pattern(first)
    suffix = f"/{pat}" if pat else ""
    if stripped and "/" in stripped:
        suffix += "/..."
    return f"{parts.scheme}://{parts.hostname}{suffix}"


def _looks_opaque(s):
    if len(s) < 40:
        return False
    has_digit = any(c.isdigit() for c in s)
    has_upper = any(c.isupper() for c in s)
    has_lower = any(c.islower() for c in s)
    has_symbol = any(c in "+/=" for c in s)
    return has_digit and has_upper and has_lower and (has_symbol or len(s) >= 56)


def redact_text(text):
    if not isinstance(text, str):
        text = str(text)
    text = URL_RE.sub(lambda m: redact_url(m.group(0)), text)
    text = JWT_RE.sub("{redacted-jwt}", text)
    text = KEY_ASSIGN_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}\"{{redacted}}\"", text)
    text = TOKENISH_RE.sub(lambda m: f"{m.group(1)}={{redacted}}", text)

    def _hex(m):
        # Exactly-64 hex is a SHA-256 digest shape: evidence we keep.
        return m.group(0) if len(m.group(0)) == 64 else "{redacted-hex}"

    text = LONG_HEX_RE.sub(_hex, text)
    text = LONG_B64_RE.sub(
        lambda m: "{redacted-base64}" if _looks_opaque(m.group(0)) else m.group(0), text
    )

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
    return json.loads(redact_text(json.dumps(obj, ensure_ascii=False)))


# --------------------------------------------------------------------------
# Small shared helpers
# --------------------------------------------------------------------------

def shannon_entropy(data):
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def read_capped(path, cap):
    size = path.stat().st_size
    with open(path, "rb") as fh:
        raw = fh.read(cap)
    return raw.decode("utf-8", errors="replace"), size, size > cap


# --- entry-name shape redaction (dataf entries, asset-open literals) ----

KNOWN_EXTS = {
    "json", "bin", "dat", "txt", "xml", "png", "jpg", "jpeg", "webp",
    "gif", "mp3", "mp4", "ogg", "wav", "dex", "so", "zip", "gz", "xz",
    "properties", "css", "js", "html", "htm", "ttf", "otf", "db",
    "sqlite", "proto", "pb", "cfg", "ini", "yaml", "yml", "csv", "md",
    "pem", "crt", "keystore", "bks", "arsc", "class", "jar", "apk",
    "m3u", "m3u8", "ts", "aac", "flac", "svg", "ico", "woff", "woff2",
}
TLD_LIKE = {
    "com", "net", "org", "io", "tv", "xyz", "top", "site", "online",
    "info", "biz", "me", "co", "uk", "de", "ru", "cn", "app", "dev",
    "live", "stream", "club", "vip", "pro", "cc", "in", "bd", "us",
}
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _segment_opaque(seg):
    """True when one path segment looks like a host / token / opaque id."""
    if not seg:
        return False
    if "://" in seg or "%" in seg or "@" in seg or "?" in seg or "=" in seg:
        return True
    if UUID_RE.match(seg):
        return True
    stem, dot, ext = seg.rpartition(".")
    if not dot:
        stem, ext = seg, ""
    if ext.lower() in TLD_LIKE and stem and "." not in stem:
        return True  # host-like: label.tld
    if seg.count(".") >= 3:
        return True  # host-like or version/id chain; shape only
    if re.fullmatch(r"[0-9a-fA-F]{16,}", stem):
        return True  # hex id / hash fragment
    if re.search(r"\d{8,}", stem):
        return True  # long digit run: id / timestamp / phone shape
    classes = sum(bool(re.search(p, stem)) for p in (r"[a-z]", r"[A-Z]", r"\d"))
    if len(stem) >= 24 and classes >= 2:
        return True
    if len(stem) >= 32:
        return True
    return False


def _class_pattern(name):
    out = []
    for ch in name[:96]:
        if ch.islower():
            out.append("a")
        elif ch.isupper():
            out.append("A")
        elif ch.isdigit():
            out.append("9")
        elif ch in "/._-":
            out.append(ch)
        else:
            out.append("*")
    return "".join(out)


def entry_name_or_shape(name):
    """Emit a plainly benign generic filename, else shape only."""
    segments = [s for s in name.split("/") if s not in ("", ".")]
    is_dir = name.endswith("/")
    benign = (
        0 < len(name) <= 80
        and bool(segments)
        and all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", s) for s in segments)
        and not any(_segment_opaque(s) for s in segments)
    )
    if benign:
        # Final segment must still read as a generic filename: known
        # extension, or a short word-like stem.
        last = segments[-1]
        stem, dot, ext = last.rpartition(".")
        if not dot:
            stem, ext = last, ""
        wordlike = bool(re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,23}", stem))
        benign = wordlike and (not ext or ext.lower() in KNOWN_EXTS
                               or bool(re.fullmatch(r"[a-z0-9]{1,8}", ext)))
    if benign:
        return {"name": name, "redacted": False, "is_dir": is_dir}
    last = segments[-1] if segments else ""
    _stem, dot, ext = last.rpartition(".")
    safe_ext = ext.lower() if dot and re.fullmatch(r"[a-zA-Z0-9]{1,8}", ext) \
        and ext.lower() not in TLD_LIKE else None
    return {
        "redacted": True,
        "is_dir": is_dir,
        "extension": safe_ext,
        "name_length": len(name),
        "segment_count": len(segments),
        "segment_lengths": [len(s) for s in segments][:12],
        "pattern": _class_pattern(name),
    }


# --------------------------------------------------------------------------
# Subsystem fingerprints (condensed from deep.py; labels are emitted,
# patterns are lowercase substrings matched on lowercased text)
# --------------------------------------------------------------------------

SUBSYSTEM_MARKERS = {
    "player_media3": [
        ("ExoPlayer", "exoplayer", 5), ("media3", "androidx.media3", 5),
        ("HlsMediaSource", "hlsmediasource", 5),
        ("DashMediaSource", "dashmediasource", 5),
        ("RtspMediaSource", "rtspmediasource", 5),
        ("m3u8-mime", "application/x-mpegurl", 4),
        ("dash-mime", "application/dash+xml", 4),
        ("MediaItem", "mediaitem", 3), ("MediaSource", "mediasource", 3),
        ("DefaultLoadControl", "defaultloadcontrol", 4),
        ("PlayerView", "playerview", 3),
        ("DefaultTrackSelector", "defaulttrackselector", 4),
        ("onPlayerError", "onplayererror", 3),
        ("PlaybackException", "playbackexception", 3),
    ],
    "ads_mintegral": [
        ("mbridge", "mbridge", 5), ("mintegral", "mintegral", 5),
        ("MBridgeSDK", "mbridgesdk", 5), ("reward-video", "rewardvideo", 2),
    ],
    "ads_admaven": [("admaven", "admaven", 5), ("ad-maven", "ad-maven", 5)],
    "ads_admob": [
        ("gms-ads-package", "com.google.android.gms.ads", 5),
        ("MobileAds", "mobileads", 5), ("InterstitialAd", "interstitialad", 4),
        ("RewardedAd", "rewardedad", 4), ("AdLoader", "adloader", 3),
        ("admob-name", "admob", 4), ("ad-unit-prefix-shape", "ca-app-pub-", 5),
    ],
    "ads_other_mediation": [
        ("ironsource", "ironsource", 4), ("applovin", "applovin", 4),
        ("unity-ads", "unityads", 4), ("vungle", "vungle", 4),
        ("audience-network", "audiencenetwork", 4),
        ("interstitial", "interstitial", 1), ("rewarded", "rewarded", 1),
    ],
    "network": [
        ("OkHttp", "okhttp", 4), ("Retrofit", "retrofit", 4),
        ("HttpURLConnection", "httpurlconnection", 4), ("Cronet", "cronet", 4),
        ("Interceptor", "interceptor", 2), ("RequestBody", "requestbody", 3),
        ("ResponseBody", "responsebody", 3),
        ("user-agent-header", "user-agent", 2),
        ("SSLSocketFactory", "sslsocketfactory", 3),
        ("HostnameVerifier", "hostnameverifier", 3),
        ("TrustManager", "trustmanager", 2),
    ],
    "ui": [
        ("Fragment", "androidx.fragment", 3),
        ("RecyclerView", "recyclerview", 3), ("ViewHolder", "viewholder", 3),
        ("LayoutInflater", "layoutinflater", 2),
        ("onCreateView", "oncreateview", 3),
        ("setContentView", "setcontentview", 2),
        ("AppCompatActivity", "appcompatactivity", 3),
        ("findViewById", "findviewbyid", 1), ("R.layout", "r.layout.", 2),
    ],
    "crypto_config": [
        ("Cipher", "javax.crypto.cipher", 4),
        ("MessageDigest", "messagedigest", 3),
        ("KeyFactory", "keyfactory", 3),
        ("X509EncodedKeySpec", "x509encodedkeyspec", 5),
        ("SecretKeySpec", "secretkeyspec", 4),
        ("IvParameterSpec", "ivparameterspec", 4),
        ("SHA256withRSA", "sha256withrsa", 5), ("AES-mode", "aes/", 4),
        ("RSA-mode", "rsa/", 4), ("Hmac", "hmacsha", 4),
        ("Base64", "android.util.base64", 2), ("Mac", "javax.crypto.mac", 3),
        ("SecureRandom", "securerandom", 2),
    ],
    "update": [
        ("canRequestPackageInstalls", "canrequestpackageinstalls", 5),
        ("package-archive-mime", "application/vnd.android.package-archive", 5),
        ("update_download_url-key", "update_download_url", 5),
        ("PackageInstaller", "packageinstaller", 4),
        ("apk-suffix", ".apk\"", 2), ("DownloadManager", "downloadmanager", 2),
    ],
    "playlist_xtream_m3u": [
        ("EXTM3U", "#extm3u", 5), ("EXTINF", "#extinf", 5),
        ("tvg-id", "tvg-id", 4), ("tvg-logo", "tvg-logo", 4),
        ("group-title", "group-title", 4), ("xtream-name", "xtream", 5),
        ("xtream-player-api-shape", "player_api", 4),
        ("m3u-name", "m3u", 2), ("playlist-name", "playlist", 2),
        ("live-stream-action-shape", "get_live_streams", 4),
        ("vod-action-shape", "get_vod_streams", 4),
    ],
    "webview": [
        ("WebView", "android.webkit.webview", 4),
        ("WebViewClient", "webviewclient", 4),
        ("addJavascriptInterface", "addjavascriptinterface", 4),
        ("setJavaScriptEnabled", "setjavascriptenabled", 3),
        ("loadUrl", "loadurl(", 2),
    ],
    "firebase_analytics": [
        ("FirebaseAnalytics", "firebaseanalytics", 4),
        ("FirebaseRemoteConfig", "firebaseremoteconfig", 5),
        ("Crashlytics", "crashlytics", 4), ("FirebaseApp", "firebaseapp", 3),
    ],
    "image_loading": [
        ("Glide", "glide", 3), ("Picasso", "picasso", 4),
        ("BitmapFactory", "bitmapfactory", 2),
    ],
    "storage_datastore": [
        ("DataStore", "datastore", 3),
        ("SharedPreferences", "sharedpreferences", 2),
        ("RoomDatabase", "roomdatabase", 4),
        ("SQLiteOpenHelper", "sqliteopenhelper", 4),
    ],
    "json": [
        ("JSONObject", "jsonobject", 2), ("JSONArray", "jsonarray", 2),
        ("Gson", "gson", 3), ("Moshi", "moshi", 3),
    ],
    "zip_asset_io": [
        ("ZipInputStream", "zipinputstream", 5), ("ZipFile", "zipfile", 5),
        ("JarFile", "jarfile", 4), ("AssetManager", "assetmanager", 4),
        ("getAssets", "getassets()", 4),
        ("GZIPInputStream", "gzipinputstream", 3),
        ("Inflater", "inflater", 2),
    ],
}
SUBSYSTEM_PRIORITY = [
    "ads_mintegral", "ads_admaven", "ads_admob", "playlist_xtream_m3u",
    "update", "crypto_config", "zip_asset_io", "player_media3", "webview",
    "firebase_analytics", "ads_other_mediation", "network",
    "image_loading", "storage_datastore", "json", "ui",
]
ASSIGN_THRESHOLD = 3

# String-content categories: counts only, string values never emitted.
STRING_CATEGORIES = {
    "url_shape": ("http://", "https://", "://"),
    "stream_manifest": (".m3u8", "#extm3u", "#extinf", ".mpd",
                        "application/x-mpegurl", "application/dash+xml"),
    "crypto": ("aes", "cipher", "secretkey", "messagedigest", "sha-256",
               "sha256", "hmac", "rsa"),
    "json_envelope": ("jsonobject", "jsonarray", '"signature"', '"data"'),
    "player": ("exoplayer", "media3", "mediasource"),
    "ads": ("admob", "mbridge", "interstitial", "rewarded", "ca-app-pub-"),
    "network": ("okhttp", "retrofit", "httpurlconnection", "user-agent"),
    "zip_archive": ("zipinputstream", "zipfile", "java.util.zip",
                    "java/util/zip"),
    "asset_io": ("getassets", "assetmanager", "assets/"),
    "reflection_native": ("class.forname", "loadlibrary"),
    "update_install": ("packageinstaller", "canrequestpackageinstalls",
                       ".apk"),
    "dataf_name": ("dataf",),
}


def classify_text(lower):
    """Subsystem guess from marker fingerprints. ``lower`` may be raw
    lowercased source/smali; a slash->dot normalised copy is appended so
    smali descriptors (Landroidx/media3/...) match dotted patterns."""
    hay = lower + "\n" + lower.replace("/", ".")
    scores, hit_labels = {}, {}
    for subsystem, markers in SUBSYSTEM_MARKERS.items():
        total, labels = 0, []
        for label, pattern, weight in markers:
            if pattern in hay:
                total += weight
                labels.append(label)
        if total:
            scores[subsystem] = total
            hit_labels[subsystem] = labels
    if not scores:
        return {"subsystem": "other", "confidence": "none",
                "scores": {}, "markers": []}
    best = max(scores.values())
    if best < ASSIGN_THRESHOLD:
        return {"subsystem": "other", "confidence": "below-threshold",
                "scores": dict(sorted(scores.items(), key=lambda kv: -kv[1])[:4]),
                "markers": []}
    winners = [s for s, v in scores.items() if v == best]
    winners.sort(key=lambda s: SUBSYSTEM_PRIORITY.index(s)
                 if s in SUBSYSTEM_PRIORITY else 99)
    ordered = sorted(scores.values(), reverse=True)
    margin = best - (ordered[1] if len(ordered) > 1 else 0)
    if best >= 8 and margin >= 3:
        conf = "high"
    elif best >= 5 and margin >= 2:
        conf = "medium"
    else:
        conf = "low"
    return {"subsystem": winners[0], "confidence": conf,
            "scores": dict(sorted(scores.items(), key=lambda kv: -kv[1])[:4]),
            "markers": hit_labels.get(winners[0], [])[:12]}


def string_category_counts(lower):
    out = {}
    for label, needles in STRING_CATEGORIES.items():
        n = sum(lower.count(nd) for nd in needles)
        if n:
            out[label] = n
    return out


# --------------------------------------------------------------------------
# Single pass over JADX sources: failed classes + dataf reader patterns
# --------------------------------------------------------------------------

IMPORT_RE = re.compile(r"^import\s+(?:static\s+)?([\w.]+);", re.M)
ASSET_OPEN_LITERAL_RE = re.compile(
    r"getAssets\(\)\.open\s*\(\s*\"([^\"]{1,160})\"")
ASSET_OPEN_ANY_RE = re.compile(r"getAssets\(\)\.open\s*\(")
ASSET_LIST_RE = re.compile(r"getAssets\(\)\.list\s*\(")
ZIP_CTOR_RE = re.compile(
    r"new\s+(ZipInputStream|ZipFile|JarFile|JarInputStream|"
    r"GZIPInputStream|InflaterInputStream|CipherInputStream)\s*\(")
ASSETS_PATH_LITERAL_RE = re.compile(r"\"assets/")

# label -> lowercase substring needle (occurrence counts via str.count)
READER_NEEDLES = {
    "zip_input_stream": "zipinputstream",
    "zip_file": "zipfile",
    "jar_file": "jarfile",
    "jar_input_stream": "jarinputstream",
    "gzip_input_stream": "gzipinputstream",
    "inflater_input_stream": "inflaterinputstream",
    "cipher_input_stream": "cipherinputstream",
    "asset_manager_type": "assetmanager",
    "get_assets_call": "getassets()",
    "asset_open_fd": "openfd(",
    "open_raw_resource": "openrawresource",
    "open_input_stream": "openinputstream(",
    "file_input_stream": "fileinputstream",
    "dex_class_loader": "dexclassloader",
    "in_memory_dex_class_loader": "inmemorydexclassloader",
    "path_class_loader": "pathclassloader",
    "reflection_class_for_name": "class.forname(",
    "native_load_library": "system.loadlibrary",
    "dataf_substring": "dataf",
}
ZIP_LABELS = {"zip_input_stream", "zip_file", "jar_file", "jar_input_stream",
              "gzip_input_stream", "inflater_input_stream",
              "cipher_input_stream", "zip_constructor"}


def empty_scan():
    return {
        "error": None, "total_files": 0, "truncated_files": 0,
        "failed": [], "jadx_warn_files": 0, "jadx_error_files": 0,
        "warn_kinds": collections.Counter(),
        "error_only_classes": [],
        "pattern_files": collections.Counter(),
        "pattern_occurrences": collections.Counter(),
        "pattern_examples": collections.defaultdict(list),
        "pattern_by_package": collections.defaultdict(collections.Counter),
        "asset_open_literals": collections.Counter(),
        "asset_open_nonliteral_files": 0,
        "asset_open_nonliteral_examples": [],
        "hit_classes": [],  # {class, package, patterns, subsystem...}
    }


def scan_sources(jadx_dir, max_failed):
    """Round-2 failure definition (deep.py): a class is JADX-failed iff
    its source contains 'method not decompiled' or 'code decompiled
    incorrectly' (case-insensitive). JADX WARN/ERROR markers are counted
    separately, and ERROR-only classes are listed as a supplement."""
    scan = empty_scan()
    sources = jadx_dir / "sources"
    if not sources.is_dir():
        scan["error"] = "jadx sources dir missing"
        return scan
    for path in sorted(sources.rglob("*.java")):
        rel = path.relative_to(sources)
        package = ".".join(rel.parts[:-1])
        name = path.stem
        fqcn = f"{package}.{name}" if package else name
        scan["total_files"] += 1
        try:
            text, size, truncated = read_capped(path, MAX_SOURCE_BYTES)
        except OSError:
            continue
        if truncated:
            scan["truncated_files"] += 1
        lower = text.lower()

        method_failed = "method not decompiled" in lower
        incorrect = "code decompiled incorrectly" in lower
        has_warn = "jadx warn" in lower
        has_error = "jadx error" in lower
        warn_kinds = collections.Counter()
        if has_warn:
            scan["jadx_warn_files"] += 1
            for kind in re.findall(r"jadx warn:\s*([a-z ]{3,40})", lower):
                warn_kinds[kind.strip()] += 1
                scan["warn_kinds"][kind.strip()] += 1
        if has_error:
            scan["jadx_error_files"] += 1
        if has_error and not (method_failed or incorrect):
            scan["error_only_classes"].append(fqcn)

        # Reader-pattern census (dataf_code_refs).
        hits = {}
        for label, needle in READER_NEEDLES.items():
            n = lower.count(needle)
            if n:
                hits[label] = n
        n_open_any = len(ASSET_OPEN_ANY_RE.findall(text))
        literals = ASSET_OPEN_LITERAL_RE.findall(text)
        if n_open_any:
            hits["asset_open_call"] = n_open_any
        if literals:
            hits["asset_open_literal"] = len(literals)
            for lit in literals:
                scan["asset_open_literals"][lit] += 1
        if n_open_any > len(literals):
            scan["asset_open_nonliteral_files"] += 1
            if len(scan["asset_open_nonliteral_examples"]) < 12:
                scan["asset_open_nonliteral_examples"].append(fqcn)
            hits["asset_open_nonliteral"] = n_open_any - len(literals)
        n_list = len(ASSET_LIST_RE.findall(text))
        if n_list:
            hits["asset_list_call"] = n_list
        ctors = ZIP_CTOR_RE.findall(text)
        if ctors:
            hits["zip_constructor"] = len(ctors)
        n_assets_path = len(ASSETS_PATH_LITERAL_RE.findall(text))
        if n_assets_path:
            hits["assets_path_literal"] = n_assets_path
        if hits:
            top_pkg = ".".join(package.split(".")[:3]) if package else ""
            for label, n in hits.items():
                scan["pattern_files"][label] += 1
                scan["pattern_occurrences"][label] += n
                if len(scan["pattern_examples"][label]) < 8:
                    scan["pattern_examples"][label].append(fqcn)
                scan["pattern_by_package"][label][top_pkg] += 1
            guess = classify_text(lower)
            scan["hit_classes"].append({
                "class": fqcn, "package": package, "patterns": hits,
                "subsystem": guess["subsystem"],
                "confidence": guess["confidence"],
            })

        if method_failed or incorrect:
            import_prefixes = collections.Counter()
            for imp in IMPORT_RE.findall(text):
                import_prefixes[".".join(imp.split(".")[:3])] += 1
            guess = classify_text(lower)
            scan["failed"].append({
                "class": fqcn,
                "package": package,
                "simple_name": name,
                "markers": {
                    "method_not_decompiled": method_failed,
                    "decompiled_incorrectly": incorrect,
                    "jadx_warn": has_warn,
                    "jadx_error": has_error,
                },
                "warn_kinds": dict(warn_kinds.most_common(10)),
                "size_bytes": size,
                "lines": text.count("\n") + 1,
                "import_package_prefixes": dict(import_prefixes.most_common(12)),
                "subsystem_guess": guess,
                "string_categories": string_category_counts(lower),
            })
    scan["failed"].sort(key=lambda r: r["class"])
    scan["failed_total_uncapped"] = len(scan["failed"])
    scan["failed"] = scan["failed"][:max_failed]
    return scan


# --------------------------------------------------------------------------
# External tools (CFR / baksmali): resolution, version, bounded runs
# --------------------------------------------------------------------------

def resolve_jar(explicit, tools_dir, prefixes):
    """Explicit path wins; otherwise first matching jar in --tools-dir.
    Returns (Path|None, how). A named-but-missing explicit jar is
    reported as absent, never silently replaced."""
    if explicit:
        p = Path(explicit)
        return (p, "explicit") if p.is_file() else (None, f"explicit-missing:{explicit}")
    if tools_dir and Path(tools_dir).is_dir():
        cands = sorted(
            (p for p in Path(tools_dir).glob("*.jar")
             if any(p.name.lower().startswith(pre) for pre in prefixes)),
            key=lambda p: (len(p.name), p.name))
        if cands:
            return cands[0], "tools-dir"
    return None, "not-provided"


def run_bounded(argv, timeout):
    """Run argv (list, no shell) with a hard timeout. Raw stdout/stderr
    are NOT returned for emission -- only counts and exception-type
    labels -- except via run_tool_version, which caps tool-owned text."""
    started = time.monotonic()
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,
                              errors="replace", timeout=timeout)
        out, err, code, timed_out = proc.stdout, proc.stderr, proc.returncode, False
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) \
            else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) \
            else (exc.stderr or "")
        code, timed_out = None, True
    except OSError as exc:
        return {"exit_code": None, "timed_out": False,
                "spawn_error_kind": type(exc).__name__,
                "stdout_lines": 0, "stderr_lines": 0,
                "exception_types": [], "duration_sec": 0.0,
                "_stdout": "", "_stderr": ""}
    exc_types = sorted(set(re.findall(
        r"\b([A-Za-z][A-Za-z0-9]*(?:Exception|Error))\b", err + "\n" + out)))[:12]
    return {
        "exit_code": code, "timed_out": timed_out, "spawn_error_kind": None,
        "stdout_lines": out.count("\n") + (1 if out.strip() else 0),
        "stderr_lines": err.count("\n") + (1 if err.strip() else 0),
        "exception_types": exc_types,
        "duration_sec": round(time.monotonic() - started, 2),
        "_stdout": out, "_stderr": err,
    }


def public_run(rec):
    return {k: v for k, v in rec.items() if not k.startswith("_")}


def tool_identity(java, jar, how, kind):
    """Jar size/SHA-256 + version from --version output (fallbacks tried
    in order; first recognisable version token wins)."""
    if jar is None:
        return {"present": False, "resolution": how,
                "note": f"{kind} jar not provided; sub-section skipped"}
    ident = {"present": True, "resolution": how, "jar_name": jar.name,
             "jar_size_bytes": jar.stat().st_size,
             "jar_sha256": sha256_file(jar),
             "version": None, "version_attempts": []}
    version_re = re.compile(
        r"(?i)\b" + kind + r"\b[^\d\n]{0,12}(\d+\.\d+(?:\.\d+)?)")
    for args in (["--version"], ["-v"], ["--help"]):
        rec = run_bounded([java, "-jar", str(jar)] + args, timeout=30)
        text = rec["_stdout"] + "\n" + rec["_stderr"]
        m = version_re.search(text) or re.search(r"\b(\d+\.\d+\.\d+)\b", text)
        ident["version_attempts"].append({
            "args": args, "exit_code": rec["exit_code"],
            "timed_out": rec["timed_out"],
            "spawn_error_kind": rec["spawn_error_kind"],
        })
        if m:
            ident["version"] = m.group(1)
            ident["version_output_first_lines"] = [
                redact_text(line)[:200]
                for line in text.splitlines() if line.strip()][:3]
            break
        if rec["spawn_error_kind"]:
            break
    return ident


def extract_dexes(apk_path, work_dir):
    """Extract classes*.dex entries to temp. Returns list of
    {name, path, size_bytes}; [] when the APK is absent/unreadable."""
    dexes = []
    if not apk_path.is_file():
        return dexes
    dex_dir = work_dir / "dex"
    dex_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(apk_path) as zf:
        infos = [i for i in zf.infolist()
                 if re.fullmatch(r"classes\d*\.dex", i.filename)]
        infos.sort(key=lambda i: (len(i.filename), i.filename))
        for info in infos:
            dest = dex_dir / info.filename
            with zf.open(info) as src, open(dest, "wb") as dst:
                shutil.copyfileobj(src, dst, 1024 * 1024)
            dexes.append({"name": info.filename, "path": dest,
                          "size_bytes": info.file_size})
    return dexes


CFR_ERROR_MARKERS = ("exception decompiling", "unable to fully structure code",
                     "confusedcfrexception", "method not decompiled",
                     "code decompiled incorrectly", "jadx error")


def cfr_section(java, jar, how, dexes, cfr_input_jars, failed_set,
                work_dir, timeout, heap):
    ident = tool_identity(java, jar, how, "cfr")
    out = {"tool": ident, "attempted": False, "runs": [],
           "recovered": [], "partial": [], "recovered_total": 0,
           "partial_total": 0, "java_files_produced": 0}
    if jar is None:
        return out
    inputs = [{"name": Path(p).name, "path": Path(p), "kind": "jar"}
              for p in cfr_input_jars if Path(p).is_file()]
    missing = [str(p) for p in cfr_input_jars if not Path(p).is_file()]
    if missing:
        out["cfr_input_jars_missing"] = missing
    if not inputs:
        inputs = [{"name": d["name"], "path": d["path"], "kind": "dex"}
                  for d in dexes]
        out["input_note"] = (
            "no --cfr-input-jar supplied, so CFR was tried on raw dex; "
            "CFR decompiles JVM .class/.jar, not dex, so zero recovery "
            "is the expected outcome -- supply dex2jar-converted jars "
            "via --cfr-input-jar for a real second-decompiler pass")
    if not inputs:
        out["note"] = "no dex files extracted and no input jars; nothing to run"
        return out
    out["attempted"] = True
    seen = {}
    for idx, inp in enumerate(inputs):
        out_dir = work_dir / "cfr" / f"{idx}-{Path(inp['name']).stem}"
        out_dir.mkdir(parents=True, exist_ok=True)
        argv = [java, f"-Xmx{heap}", "-jar", str(jar), str(inp["path"]),
                "--outputdir", str(out_dir), "--silent", "true"]
        rec = run_bounded(argv, timeout=timeout)
        produced = sorted(out_dir.rglob("*.java"))
        out["java_files_produced"] += len(produced)
        run_rec = {"input": inp["name"], "input_kind": inp["kind"],
                   "java_files_produced": len(produced),
                   **public_run(rec)}
        out["runs"].append(run_rec)
        for java_file in produced:
            rel = java_file.relative_to(out_dir)
            fqcn = ".".join(rel.with_suffix("").parts)
            if fqcn in failed_set and fqcn not in seen:
                try:
                    text, size, _t = read_capped(java_file, MAX_SOURCE_BYTES)
                except OSError:
                    continue
                lower = text.lower()
                has_marker = any(m in lower for m in CFR_ERROR_MARKERS)
                guess = classify_text(lower)
                seen[fqcn] = {
                    "class": fqcn, "size_bytes": size,
                    "lines": text.count("\n") + 1,
                    "error_marker_present": has_marker,
                    "subsystem_guess": guess,
                    "string_categories": string_category_counts(lower),
                }
        if idx == 0 and not produced and len(inputs) > 1:
            out["skipped_remaining_inputs"] = len(inputs) - 1
            out["skip_reason"] = (
                "probe input produced zero .java files; remaining "
                "inputs skipped to bound CI time (see input_note)")
            break
    for fqcn in sorted(seen):
        rec = seen[fqcn]
        if rec["error_marker_present"] or rec["size_bytes"] == 0:
            out["partial"].append(rec)
        else:
            out["recovered"].append(rec)
    out["recovered_total"] = len(out["recovered"])
    out["partial_total"] = len(out["partial"])
    out["recovered_by_subsystem"] = dict(collections.Counter(
        r["subsystem_guess"]["subsystem"] for r in out["recovered"]).most_common())
    out["failed_classes_considered"] = len(failed_set)
    return out


API_REF_RE = re.compile(r"L([A-Za-z0-9_/$]+);")
CONST_STRING_RE = re.compile(r'const-string(?:/jumbo)?\s+\w+,\s*"((?:[^"\\]|\\.)*)"')
B64_SHAPE_RE = re.compile(r"^[A-Za-z0-9+/]{32,}={0,2}$")


def api_ref_category(desc):
    if desc.startswith("androidx/media3/"):
        return "media3"
    if desc.startswith("com/google/android/gms/ads/"):
        return "ads_gms"
    if desc.startswith("com/mbridge/"):
        return "ads_mintegral"
    if desc.startswith(("okhttp3/", "retrofit2/")):
        return "network_http"
    if desc.startswith(("javax/crypto/", "java/security/")):
        return "crypto_security"
    if desc.startswith("java/util/zip/"):
        return "zip"
    if desc.startswith(("org/json/", "com/google/gson/")):
        return "json"
    if desc.startswith("java/lang/reflect/"):
        return "reflection"
    if desc.startswith(("java/io/", "java/nio/")):
        return "io"
    if desc.startswith("defpackage/"):
        return "defpackage"
    if desc.startswith("app/cricfy/"):
        return "app_shell"
    if desc.startswith("android/"):
        return "android_framework"
    if desc.startswith("androidx/"):
        return "androidx_other"
    if desc.startswith("kotlin/"):
        return "kotlin"
    if desc.startswith(("java/", "javax/")):
        return "java_stdlib"
    return "other_library"


def census_smali_file(path):
    text, size, truncated = read_capped(path, MAX_SMALI_BYTES)
    lower = text.lower()
    strings = CONST_STRING_RE.findall(text)
    joined_strings = "\n".join(strings).lower()
    api_cats = collections.Counter(
        api_ref_category(d) for d in API_REF_RE.findall(text))
    guess = classify_text(lower)
    return {
        "size_bytes": size, "truncated": truncated,
        "lines": text.count("\n") + 1,
        "method_count": len(re.findall(r"^\.method\b", text, re.M)),
        "native_method_count": len(re.findall(
            r"^\.method[^\n]*\bnative\b", text, re.M)),
        "field_count": len(re.findall(r"^\.field\b", text, re.M)),
        "const_string_count": len(strings),
        "const_string_total_chars": sum(len(s) for s in strings),
        "const_string_max_chars": max((len(s) for s in strings), default=0),
        "url_shape_string_count": sum(1 for s in strings if "://" in s),
        "long_string_count_gt64": sum(1 for s in strings if len(s) > 64),
        "base64_shape_string_count": sum(
            1 for s in strings if B64_SHAPE_RE.match(s)),
        "invoke_count": len(re.findall(r"\binvoke-", text)),
        "api_ref_categories": dict(api_cats.most_common()),
        "string_categories": string_category_counts(joined_strings),
        "subsystem_guess": guess,
    }


def baksmali_section(java, jar, how, dexes, failed_records,
                     work_dir, timeout, heap):
    ident = tool_identity(java, jar, how, "baksmali")
    out = {"tool": ident, "attempted": False, "runs": [],
           "smali_files_produced": 0, "failed_classes": [],
           "failed_found": 0, "failed_missing": 0}
    if jar is None:
        return out
    if not dexes:
        out["note"] = "no dex files extracted; nothing to disassemble"
        return out
    out["attempted"] = True
    smali_roots = []  # (dex_name, root_dir)
    for dex in dexes:
        root = work_dir / "smali" / Path(dex["name"]).stem
        root.mkdir(parents=True, exist_ok=True)
        attempts = []
        produced = 0
        # v3 syntax first, then the short form, then pre-v3 bare form;
        # stop at the first attempt that yields .smali files.
        for form in (["disassemble", "-o", str(root), str(dex["path"])],
                     ["d", "-o", str(root), str(dex["path"])],
                     ["-o", str(root), str(dex["path"])]):
            rec = run_bounded([java, f"-Xmx{heap}", "-jar", str(jar)] + form,
                              timeout=timeout)
            produced = sum(1 for _ in root.rglob("*.smali"))
            attempts.append({"form": form[0] if form[0] in ("disassemble", "d")
                             else "bare",
                             "smali_files_after": produced,
                             **public_run(rec)})
            if produced or rec["timed_out"] or rec["spawn_error_kind"]:
                break
        out["runs"].append({"dex": dex["name"], "attempts": attempts,
                            "smali_files_produced": produced})
        out["smali_files_produced"] += produced
        smali_roots.append((dex["name"], root))

    for rec in failed_records:
        # JADX labels the default (unnamed) package "defpackage";
        # baksmali writes those classes at the smali root.
        parts = (rec["package"].split(".")
                 if rec["package"] and rec["package"] != "defpackage"
                 else [])
        candidates = [rec["simple_name"] + ".smali"]
        if "$" not in rec["simple_name"]:
            candidates.append(rec["simple_name"] + "$*.smali")
        found = None
        for dex_name, root in smali_roots:
            base = root.joinpath(*parts) if parts else root
            for cand in candidates:
                if "*" in cand:
                    matches = sorted(base.glob(cand)) if base.is_dir() else []
                    match = matches[0] if matches else None
                else:
                    p = base / cand
                    match = p if p.is_file() else None
                if match is not None:
                    found = (dex_name, match)
                    break
            if found:
                break
        entry = {"class": rec["class"], "package": rec["package"],
                 "found": found is not None}
        if found:
            entry["dex"] = found[0]
            entry["smali_file_name"] = found[1].name
            try:
                entry.update(census_smali_file(found[1]))
            except Exception as exc:  # per-class isolation
                entry["census_error_kind"] = type(exc).__name__
            out["failed_found"] += 1
        else:
            out["failed_missing"] += 1
        out["failed_classes"].append(entry)
    out["failed_by_subsystem_smali"] = dict(collections.Counter(
        e["subsystem_guess"]["subsystem"] for e in out["failed_classes"]
        if e.get("subsystem_guess")).most_common())
    out["failed_method_total"] = sum(
        e.get("method_count", 0) for e in out["failed_classes"])
    out["failed_const_string_total"] = sum(
        e.get("const_string_count", 0) for e in out["failed_classes"])
    return out


def failed_classes_section(scan, apk_path, args, work_dir):
    failed = scan["failed"]
    failed_set = {r["class"] for r in failed}
    by_package = collections.Counter(r["package"] for r in failed)
    out = {
        "definition": "round-2 (deep.py): source contains 'method not "
                      "decompiled' or 'code decompiled incorrectly'",
        "total_java_files": scan["total_files"],
        "truncated_large_files": scan["truncated_files"],
        "failed_classes_total": scan.get("failed_total_uncapped", len(failed)),
        "failed_classes_listed": len(failed),
        "failed_classes_by_package": dict(by_package.most_common(30)),
        "method_not_decompiled_count": sum(
            1 for r in failed if r["markers"]["method_not_decompiled"]),
        "decompiled_incorrectly_count": sum(
            1 for r in failed if r["markers"]["decompiled_incorrectly"]),
        "jadx_warn_files": scan["jadx_warn_files"],
        "jadx_error_files": scan["jadx_error_files"],
        "warn_kinds": dict(scan["warn_kinds"].most_common(30)),
        "jadx_error_only_classes_total": len(scan["error_only_classes"]),
        "jadx_error_only_classes_sample": sorted(scan["error_only_classes"])[:40],
        "failed_by_subsystem_partial_source": dict(collections.Counter(
            r["subsystem_guess"]["subsystem"] for r in failed).most_common()),
        "classes": failed,
    }
    if scan["error"]:
        out["scan_error"] = scan["error"]
        out["tools_skipped_reason"] = "jadx scan failed; no failed-class targets"
        return out

    dexes, dex_error = [], None
    try:
        dexes = extract_dexes(apk_path, work_dir)
    except Exception:
        dex_error = traceback.format_exc(limit=3)[-1000:]
    out["dex_extracted"] = [{"name": d["name"], "size_bytes": d["size_bytes"]}
                            for d in dexes]
    if dex_error:
        out["dex_extract_error"] = dex_error

    cfr_jar, cfr_how = resolve_jar(args.cfr_jar, args.tools_dir, ("cfr",))
    bak_jar, bak_how = resolve_jar(args.baksmali_jar, args.tools_dir,
                                   ("baksmali",))
    for name, fn in (
        ("cfr", lambda: cfr_section(
            args.java, cfr_jar, cfr_how, dexes, args.cfr_input_jar,
            failed_set, work_dir, args.tool_timeout, args.heap)),
        ("baksmali", lambda: baksmali_section(
            args.java, bak_jar, bak_how, dexes, failed,
            work_dir, args.tool_timeout, args.heap)),
    ):
        try:
            out[name] = fn()
        except Exception:
            out[name] = {"error": traceback.format_exc(limit=3)[-1500:]}
            print(f"deep3: sub-section {name} failed (recorded, not fatal)",
                  file=sys.stderr, flush=True)
    return out


# --------------------------------------------------------------------------
# (2) assets/dataf central-directory census + size-padding.dat recheck
# --------------------------------------------------------------------------

ZIP_METHOD_NAMES = {0: "stored", 8: "deflate", 9: "deflate64",
                    12: "bzip2", 14: "lzma", 93: "zstd", 95: "xz"}


def compressed_range_entropy(blob, info):
    """Entropy of the entry's compressed byte range, located via its
    local header. Bytes are sliced in memory and discarded; contents
    are never decompressed, extracted, or printed."""
    off = info.header_offset
    if off + 30 > len(blob) or blob[off:off + 4] != b"PK\x03\x04":
        return None, "local-header-not-found"
    name_len, extra_len = struct.unpack_from("<HH", blob, off + 26)
    start = off + 30 + name_len + extra_len
    end = start + info.compress_size
    if end > len(blob):
        return None, "compressed-range-out-of-bounds"
    chunk = blob[start:end]
    return {
        "entropy_bits_per_byte": round(shannon_entropy(chunk), 4),
        "distinct_byte_values": len(set(chunk)),
        "zero_byte_ratio": round(chunk.count(0) / len(chunk), 4) if chunk else None,
    }, None


def dataf_census_section(apk_path):
    out = {"asset": "assets/dataf", "present": False}
    if not apk_path.is_file():
        out["error"] = f"APK not found: {apk_path}"
        return out
    with zipfile.ZipFile(apk_path) as zf:
        names = zf.namelist()
        out["dataf_like_entries"] = [
            n for n in names if Path(n).name == "dataf"][:10]
        # size-padding.dat recheck (streamed; all-zero confirmation).
        pad_names = [n for n in names if Path(n).name == "size-padding.dat"]
        if pad_names:
            pad_name = pad_names[0]
            total = nonzero = 0
            first_nonzero = None
            h = hashlib.sha256()
            with zf.open(pad_name) as fh:
                while True:
                    chunk = fh.read(1024 * 1024)
                    if not chunk:
                        break
                    h.update(chunk)
                    nz = len(chunk) - chunk.count(0)
                    if nz and first_nonzero is None:
                        first_nonzero = total + next(
                            i for i, b in enumerate(chunk) if b)
                    nonzero += nz
                    total += len(chunk)
            out["size_padding_dat"] = {
                "name": pad_name, "size_bytes": total,
                "all_zero": nonzero == 0, "nonzero_bytes": nonzero,
                "zero_ratio": round(1 - nonzero / total, 6) if total else None,
                "first_nonzero_offset": first_nonzero,
                "sha256": h.hexdigest(),
            }
        else:
            out["size_padding_dat"] = {"present": False}
        if "assets/dataf" not in names:
            out["note"] = "assets/dataf absent from APK"
            return out
        info = zf.getinfo("assets/dataf")
        out["present"] = True
        out["outer"] = {
            "size_bytes": info.file_size,
            "compressed_size_bytes": info.compress_size,
            "method": info.compress_type,
            "method_name": ZIP_METHOD_NAMES.get(info.compress_type,
                                                f"method-{info.compress_type}"),
            "timestamp": "%04d-%02d-%02dT%02d:%02d:%02d" % info.date_time,
            "crc_present": info.CRC != 0,
        }
        if info.file_size > MAX_DATAF_BYTES:
            out["error"] = (f"dataf too large for in-memory census: "
                            f"{info.file_size} bytes")
            return out
        blob = zf.read("assets/dataf")
    out["outer"]["sha256"] = hashlib.sha256(blob).hexdigest()
    out["outer"]["entropy_bits_per_byte"] = round(shannon_entropy(blob), 4)
    out["outer"]["starts_with_zip_local_header"] = blob[:4] == b"PK\x03\x04"

    try:
        inner = zipfile.ZipFile(io.BytesIO(blob))
        infos = inner.infolist()
    except Exception as exc:
        out["inner_zip"] = {"parseable": False,
                            "error_kind": type(exc).__name__}
        out["verdict"] = {
            "label": "not-a-parseable-zip",
            "evidence": ["central directory could not be parsed; the "
                         "round-2 ZIP-container reading does not hold "
                         "for these bytes"],
        }
        return out

    entries = []
    for info in infos[:200]:
        shape = entry_name_or_shape(info.filename)
        ratio = (round(info.compress_size / info.file_size, 4)
                 if info.file_size else None)
        ts = info.date_time
        plausible_ts = 1980 <= ts[0] <= 2100 and 1 <= ts[1] <= 12 and 1 <= ts[2] <= 31
        ent, ent_err = compressed_range_entropy(blob, info)
        entries.append({
            "name_or_shape": shape,
            "is_dir": info.is_dir(),
            "size_bytes": info.file_size,
            "compressed_size_bytes": info.compress_size,
            "compression_ratio": ratio,
            "method": info.compress_type,
            "method_name": ZIP_METHOD_NAMES.get(info.compress_type,
                                                f"method-{info.compress_type}"),
            "timestamp": ("%04d-%02d-%02dT%02d:%02d:%02d" % ts)
                         if plausible_ts else None,
            "timestamp_is_zip_epoch": ts[:3] == (1980, 1, 1),
            "crc_present": info.CRC != 0,
            "flag_bits": {
                "encrypted": bool(info.flag_bits & 0x1),
                "data_descriptor": bool(info.flag_bits & 0x8),
                "utf8_name": bool(info.flag_bits & 0x800),
            },
            "extra_field_bytes": len(info.extra),
            "comment_bytes": len(info.comment),
            "create_system": info.create_system,
            "compressed_bytes_shape": ent,
            "compressed_bytes_error": ent_err,
        })

    sizes = [i.file_size for i in infos if not i.is_dir()]
    comp_sizes = [i.compress_size for i in infos if not i.is_dir()]
    methods = collections.Counter(i.compress_type for i in infos)
    timestamps = collections.Counter(
        "%04d-%02d-%02dT%02d:%02d:%02d" % i.date_time for i in infos)
    entropies = [e["compressed_bytes_shape"]["entropy_bits_per_byte"]
                 for e in entries if e["compressed_bytes_shape"]]
    ratios = [e["compression_ratio"] for e in entries
              if e["compression_ratio"] is not None and e["size_bytes"] > 0]
    buckets = collections.Counter()
    for s in sizes:
        if s == 0:
            buckets["0"] += 1
        elif s < 1024:
            buckets["1B-1KiB"] += 1
        elif s < 10 * 1024:
            buckets["1-10KiB"] += 1
        elif s < 100 * 1024:
            buckets["10-100KiB"] += 1
        elif s < 1024 * 1024:
            buckets["100KiB-1MiB"] += 1
        else:
            buckets[">1MiB"] += 1
    crc_groups = collections.Counter(i.CRC for i in infos if i.CRC != 0)
    size_groups = collections.Counter(sizes)
    totals = {
        "entries_total": len(infos),
        "entries_listed": len(entries),
        "entries_truncated": len(infos) > len(entries),
        "directory_entries": sum(1 for i in infos if i.is_dir()),
        "total_uncompressed_bytes": sum(sizes),
        "total_compressed_bytes": sum(comp_sizes),
        "overall_ratio": round(sum(comp_sizes) / sum(sizes), 4) if sizes and sum(sizes) else None,
        "method_mix": {ZIP_METHOD_NAMES.get(m, f"method-{m}"): n
                       for m, n in methods.most_common()},
        "size_distribution": {
            "min": min(sizes) if sizes else None,
            "max": max(sizes) if sizes else None,
            "median": statistics.median(sizes) if sizes else None,
            "mean": round(statistics.mean(sizes), 1) if sizes else None,
            "distinct_sizes": len(size_groups),
            "largest_same_size_group": max(size_groups.values()) if size_groups else 0,
            "zero_size_entries": sum(1 for s in sizes if s == 0),
            "buckets": dict(buckets),
        },
        "timestamps": {
            "distinct": len(timestamps),
            "min": min(timestamps) if timestamps else None,
            "max": max(timestamps) if timestamps else None,
            "most_common_count": max(timestamps.values()) if timestamps else 0,
            "zip_epoch_entries": sum(
                1 for i in infos if i.date_time[:3] == (1980, 1, 1)),
        },
        "compressed_entropy": {
            "min": min(entropies) if entropies else None,
            "max": max(entropies) if entropies else None,
            "mean": round(statistics.mean(entropies), 4) if entropies else None,
            "entries_above_7_5": sum(1 for e in entropies if e > 7.5),
            "entries_above_7_9": sum(1 for e in entropies if e > 7.9),
        },
        "compression_ratios": {
            "median": round(statistics.median(ratios), 4) if ratios else None,
            "entries_ratio_above_0_98": sum(1 for r in ratios if r > 0.98),
            "entries_ratio_below_0_9": sum(1 for r in ratios if r < 0.9),
        },
        "crc_present_entries": sum(1 for i in infos if i.CRC != 0),
        "duplicate_crc_groups": sum(1 for n in crc_groups.values() if n > 1),
        "benign_name_entries": sum(
            1 for e in entries if not e["name_or_shape"]["redacted"]),
        "redacted_name_entries": sum(
            1 for e in entries if e["name_or_shape"]["redacted"]),
        "encrypted_flag_entries": sum(
            1 for e in entries if e["flag_bits"]["encrypted"]),
        "archive_comment_bytes": len(inner.comment),
        "central_directory_offset": inner.start_dir,
        "first_local_header_offset": min(
            (i.header_offset for i in infos), default=None),
    }
    out["inner_zip"] = {"parseable": True, "entries": entries, "totals": totals}
    out["verdict"] = dataf_verdict(totals)
    out["note"] = ("central directory + compressed-range entropy only; "
                   "entry contents were not extracted, decompressed, or "
                   "printed, and no decryption was attempted")
    return out


def dataf_verdict(totals):
    """Payload-vs-decoy shape verdict. An encrypted payload and random
    padding are indistinguishable by shape alone; the verdict says so
    rather than guessing."""
    payload = decoy = 0
    evidence = []
    n = totals["entries_total"]
    sd = totals["size_distribution"]
    ts = totals["timestamps"]
    ent = totals["compressed_entropy"]
    ratios = totals["compression_ratios"]
    if n >= 5:
        payload += 1
        evidence.append(f"{n} entries: a bundle, not a single blob")
    if sd["distinct_sizes"] >= max(2, n // 2):
        payload += 1
        evidence.append(
            f"varied entry sizes ({sd['distinct_sizes']} distinct, "
            f"median {sd['median']} B): content-shaped distribution")
    if n and sd["largest_same_size_group"] >= max(3, int(0.8 * n)):
        decoy += 2
        evidence.append(
            f"{sd['largest_same_size_group']}/{n} entries share one size: "
            "uniform-block / padding shape")
    if ratios["entries_ratio_below_0_9"]:
        payload += 2
        evidence.append(
            f"{ratios['entries_ratio_below_0_9']} entries compress below "
            "0.9: compressible, structured content shape")
    if ent["entries_above_7_9"] and ratios["entries_ratio_above_0_98"]:
        decoy += 1
        evidence.append(
            f"{ent['entries_above_7_9']} entries have compressed entropy "
            ">7.9 and ratio >0.98: encrypted-or-random shape (an "
            "encrypted payload looks exactly like this)")
    if ts["distinct"] <= 2 and ts["zip_epoch_entries"] == 0 and n >= 5:
        payload += 1
        evidence.append(
            "timestamps cluster at one build moment: generated bundle shape")
    if n and ts["zip_epoch_entries"] == n:
        decoy += 1
        evidence.append(
            "all timestamps are the ZIP epoch (1980-01-01): normalised / "
            "synthetic container shape")
    if totals["benign_name_entries"] > totals["redacted_name_entries"]:
        payload += 1
        evidence.append(
            f"{totals['benign_name_entries']} plainly generic entry names: "
            "ordinary asset-bundle shape")
    elif totals["redacted_name_entries"] > totals["benign_name_entries"]:
        decoy += 1
        evidence.append(
            f"{totals['redacted_name_entries']} opaque/host-like entry "
            "names (shape-redacted): obfuscated bundle or decoy shape")
    if sd["zero_size_entries"] >= max(2, n // 2) and n:
        decoy += 1
        evidence.append(f"{sd['zero_size_entries']} zero-size entries")
    if totals["encrypted_flag_entries"]:
        evidence.append(
            f"{totals['encrypted_flag_entries']} entries carry the ZIP "
            "encryption flag")
    if payload - decoy >= 2:
        label = "payload-like"
    elif decoy - payload >= 2:
        label = "decoy-or-padding-like"
    else:
        label = "inconclusive-mixed"
    return {"label": label, "payload_score": payload,
            "decoy_score": decoy, "evidence": evidence,
            "caveat": "shape only: encrypted payload vs random padding "
                      "cannot be separated without reading contents, "
                      "which this census does not do"}


# --------------------------------------------------------------------------
# (3) Who could read dataf? Reader-pattern census over JADX sources
# --------------------------------------------------------------------------

def dataf_code_refs_section(scan):
    if scan["error"]:
        return {"error": scan["error"],
                "note": "no jadx sources to scan for reader patterns"}
    patterns = {}
    for label in sorted(scan["pattern_files"]):
        patterns[label] = {
            "files": scan["pattern_files"][label],
            "occurrences": scan["pattern_occurrences"][label],
            "examples": scan["pattern_examples"][label],
            "by_package_prefix": dict(
                scan["pattern_by_package"][label].most_common(10)),
        }
    benign_literals, redacted_literals = {}, 0
    redacted_shapes = []
    for name, count in scan["asset_open_literals"].most_common():
        shape = entry_name_or_shape(name)
        if shape["redacted"]:
            redacted_literals += count
            if len(redacted_shapes) < 10:
                redacted_shapes.append(shape)
        else:
            benign_literals[name] = count
    candidates, zip_only, asset_only, dataf_classes = [], 0, 0, []
    for rec in scan["hit_classes"]:
        pats = set(rec["patterns"])
        has_zip = bool(pats & ZIP_LABELS)
        has_asset = bool(pats & {"asset_open_call", "asset_manager_type",
                                 "get_assets_call", "asset_list_call",
                                 "asset_open_fd"})
        if "dataf_substring" in pats:
            dataf_classes.append(rec["class"])
        if has_zip and has_asset:
            candidates.append({
                "class": rec["class"], "package": rec["package"],
                "patterns": sorted(pats),
                "subsystem": rec["subsystem"],
                "confidence": rec["confidence"],
            })
        elif has_zip:
            zip_only += 1
        elif has_asset:
            asset_only += 1
    candidates.sort(key=lambda r: r["class"])
    n_dataf = scan["pattern_files"].get("dataf_substring", 0)
    n_nonliteral = scan["asset_open_nonliteral_files"]
    n_zip_files = sum(scan["pattern_files"].get(l, 0) for l in ZIP_LABELS)
    if dataf_classes:
        verdict = (f"{len(dataf_classes)} class(es) reference 'dataf' by "
                   "name in decompiled source; those are the direct "
                   "reader candidates")
    elif candidates and n_nonliteral:
        verdict = ("no class names 'dataf' literally, but "
                   f"{len(candidates)} class(es) combine asset-open with "
                   "zip/inflater/cipher-stream patterns and "
                   f"{n_nonliteral} file(s) open assets by non-literal "
                   "name: the asset name is plausibly constructed or "
                   "decrypted at runtime, with the listed candidates as "
                   "the likely readers")
    elif candidates:
        verdict = ("no class names 'dataf' literally; "
                   f"{len(candidates)} class(es) combine asset-open with "
                   "zip-stream patterns and are the likely readers via a "
                   "runtime-built name")
    elif n_zip_files or n_nonliteral:
        verdict = ("no class names 'dataf' and no class combines "
                   "asset-open with zip-stream patterns in decompiled "
                   "source; a reader may sit in a JADX-failed class, "
                   "native code, reflection, or dynamically loaded dex")
    else:
        verdict = ("no zip-reader or non-literal asset-open patterns in "
                   "decompiled source at all; if dataf is read, the "
                   "reader is outside this source tree (failed classes, "
                   "native, reflection, or dynamic code)")
    return {
        "scope": "jadx sources only; native code, reflection targets, "
                 "and dynamically loaded dex are not covered",
        "total_java_files": scan["total_files"],
        "patterns": patterns,
        "dataf_literal_files": n_dataf,
        "dataf_literal_classes": sorted(dataf_classes)[:40],
        "asset_open_literal_names_benign": dict(
            list(benign_literals.items())[:50]),
        "asset_open_literal_names_redacted_count": redacted_literals,
        "asset_open_literal_redacted_shapes_sample": redacted_shapes,
        "asset_open_nonliteral_files": n_nonliteral,
        "asset_open_nonliteral_examples":
            scan["asset_open_nonliteral_examples"],
        "candidate_reader_classes_total": len(candidates),
        "candidate_reader_classes": candidates[:30],
        "zip_pattern_only_classes": zip_only,
        "asset_pattern_only_classes": asset_only,
        "verdict": verdict,
    }


# --------------------------------------------------------------------------
# (4) Header-only multidex census (counts only; no string table reads)
# --------------------------------------------------------------------------

def dex_census_extra_section(apk_path):
    out = {"dex_files": []}
    if not apk_path.is_file():
        out["error"] = f"APK not found: {apk_path}"
        return out
    with zipfile.ZipFile(apk_path) as zf:
        infos = [i for i in zf.infolist()
                 if re.fullmatch(r"classes\d*\.dex", i.filename)]
        infos.sort(key=lambda i: (len(i.filename), i.filename))
        for info in infos:
            entry = {"name": info.filename, "size_bytes": info.file_size}
            try:
                with zf.open(info) as fh:
                    header = fh.read(0x70)
                if len(header) < 0x70 or not header.startswith(b"dex\n"):
                    entry["error"] = "not a dex header"
                    out["dex_files"].append(entry)
                    continue

                def u32(off):
                    return struct.unpack_from("<I", header, off)[0]

                version = header[4:7].decode("ascii", "replace")
                fields = {
                    "dex_version": version,
                    "file_size_field": u32(0x20),
                    "file_size_matches_entry": u32(0x20) == info.file_size,
                    "header_size": u32(0x24),
                    "endian_tag": "little" if u32(0x28) == 0x12345678
                                  else "other",
                    "link_size": u32(0x2C),
                    "map_offset_present": u32(0x34) != 0,
                    "string_ids": u32(0x38),
                    "type_ids": u32(0x40),
                    "proto_ids": u32(0x48),
                    "field_ids": u32(0x50),
                    "method_ids": u32(0x58),
                    "class_defs": u32(0x60),
                    "data_size": u32(0x68),
                }
                offsets_ok = {}
                for label, count_off in (
                        ("string_ids", 0x38), ("type_ids", 0x40),
                        ("proto_ids", 0x48), ("field_ids", 0x50),
                        ("method_ids", 0x58), ("class_defs", 0x60)):
                    count, off = u32(count_off), u32(count_off + 4)
                    offsets_ok[label] = (count == 0) or (0 < off < info.file_size)
                fields["section_offsets_within_file"] = offsets_ok
                if fields["class_defs"]:
                    fields["method_ids_per_class"] = round(
                        fields["method_ids"] / fields["class_defs"], 2)
                    fields["string_ids_per_class"] = round(
                        fields["string_ids"] / fields["class_defs"], 2)
                    fields["field_ids_per_class"] = round(
                        fields["field_ids"] / fields["class_defs"], 2)
                entry.update(fields)
            except Exception as exc:
                entry["error"] = repr(exc)[:300]
            out["dex_files"].append(entry)
    dexes = [d for d in out["dex_files"] if "class_defs" in d]
    numbers = []
    for d in out["dex_files"]:
        m = re.fullmatch(r"classes(\d*)\.dex", d["name"])
        numbers.append(int(m.group(1)) if m and m.group(1) else 1)
    total_size = sum(d["size_bytes"] for d in out["dex_files"])
    out["multidex_layout"] = {
        "dex_count": len(out["dex_files"]),
        "is_multidex": len(out["dex_files"]) > 1,
        "dex_numbers": numbers,
        "numbering_contiguous_from_1":
            numbers == list(range(1, len(numbers) + 1)),
        "total_size_bytes": total_size,
        "total_class_defs": sum(d["class_defs"] for d in dexes),
        "total_method_ids": sum(d["method_ids"] for d in dexes),
        "total_string_ids": sum(d["string_ids"] for d in dexes),
        "largest_dex_share": round(
            max((d["size_bytes"] for d in out["dex_files"]), default=0)
            / total_size, 4) if total_size else None,
        "note": "header counts only; string/type/method tables were "
                "not read in this section",
    }
    return out


# --------------------------------------------------------------------------
# Markdown + main
# --------------------------------------------------------------------------

def render_md(report):
    sec = report["sections"]

    def section(name):
        return sec.get(name) or {}

    lines = ["# Cricfy TV APK deep RE census (round 3, slice B: "
             "failed classes + dataf)", "",
             "Structure/shape only: no stream URLs, keys, tokens, "
             "decrypted values, or entry contents. Full data in "
             "`deep3-failed-dataf.json`.", ""]
    fc = section("failed_classes")
    lines += ["## (1) JADX-failed classes", ""]
    if "error" in fc:
        lines.append(f"- ERROR: {fc['error']}")
    else:
        lines += [
            f"- java files: {fc.get('total_java_files')}, failed classes: "
            f"{fc.get('failed_classes_total')} by package "
            f"{fc.get('failed_classes_by_package')}",
            f"- method-not-decompiled: "
            f"{fc.get('method_not_decompiled_count')}, "
            f"decompiled-incorrectly: "
            f"{fc.get('decompiled_incorrectly_count')}, jadx warn files: "
            f"{fc.get('jadx_warn_files')}, error files: "
            f"{fc.get('jadx_error_files')}, error-only classes: "
            f"{fc.get('jadx_error_only_classes_total')}",
            f"- subsystem guess (partial source): "
            f"{fc.get('failed_by_subsystem_partial_source')}",
        ]
        for tool in ("cfr", "baksmali"):
            rec = fc.get(tool) or {}
            if "error" in rec:
                lines.append(f"- {tool}: ERROR {rec['error'][:200]}")
            elif not (rec.get("tool") or {}).get("present"):
                lines.append(f"- {tool}: jar not provided, skipped")
            elif tool == "cfr":
                lines.append(
                    f"- cfr {(rec.get('tool') or {}).get('version')}: "
                    f"attempted={rec.get('attempted')}, java produced="
                    f"{rec.get('java_files_produced')}, recovered="
                    f"{rec.get('recovered_total')}/"
                    f"{rec.get('failed_classes_considered')}, partial="
                    f"{rec.get('partial_total')}, by subsystem "
                    f"{rec.get('recovered_by_subsystem')}")
            else:
                lines.append(
                    f"- baksmali {(rec.get('tool') or {}).get('version')}: "
                    f"smali files={rec.get('smali_files_produced')}, "
                    f"failed found={rec.get('failed_found')}, missing="
                    f"{rec.get('failed_missing')}, by subsystem (smali) "
                    f"{rec.get('failed_by_subsystem_smali')}, methods="
                    f"{rec.get('failed_method_total')}, const-strings="
                    f"{rec.get('failed_const_string_total')}")
    dc = section("dataf_census")
    lines += ["", "## (2) assets/dataf census", ""]
    if "error" in dc:
        lines.append(f"- ERROR: {dc['error']}")
    elif not dc.get("present"):
        lines.append("- assets/dataf absent")
    else:
        outer = dc.get("outer") or {}
        totals = (dc.get("inner_zip") or {}).get("totals") or {}
        verdict = dc.get("verdict") or {}
        lines += [
            f"- outer: {outer.get('size_bytes')} B, method "
            f"{outer.get('method_name')}, entropy "
            f"{outer.get('entropy_bits_per_byte')}",
            f"- inner entries: {totals.get('entries_total')}, "
            f"uncompressed {totals.get('total_uncompressed_bytes')} B, "
            f"compressed {totals.get('total_compressed_bytes')} B, "
            f"methods {totals.get('method_mix')}",
            f"- sizes: {totals.get('size_distribution')}",
            f"- timestamps: {totals.get('timestamps')}",
            f"- compressed entropy: {totals.get('compressed_entropy')}",
            f"- names: benign {totals.get('benign_name_entries')}, "
            f"redacted {totals.get('redacted_name_entries')}",
            f"- verdict: {verdict.get('label')} "
            f"(payload {verdict.get('payload_score')} vs decoy "
            f"{verdict.get('decoy_score')})",
        ]
        for ev in verdict.get("evidence", []):
            lines.append(f"  - {ev}")
    pad = dc.get("size_padding_dat") or {}
    if pad.get("size_bytes") is not None:
        lines.append(f"- size-padding.dat: {pad.get('size_bytes')} B, "
                     f"all_zero={pad.get('all_zero')}, nonzero="
                     f"{pad.get('nonzero_bytes')}")
    refs = section("dataf_code_refs")
    lines += ["", "## (3) Who could read dataf", ""]
    if "error" in refs:
        lines.append(f"- ERROR: {refs['error']}")
    else:
        lines += [
            f"- 'dataf' literal files: {refs.get('dataf_literal_files')}, "
            f"non-literal asset-open files: "
            f"{refs.get('asset_open_nonliteral_files')}, candidate "
            f"readers: {refs.get('candidate_reader_classes_total')}",
            f"- verdict: {refs.get('verdict')}",
        ]
        for cand in (refs.get("candidate_reader_classes") or [])[:10]:
            lines.append(f"  - {cand['class']} ({cand['subsystem']}) "
                         f"{cand['patterns']}")
    dex = section("dex_census_extra")
    lines += ["", "## (4) Multidex census (header counts)", ""]
    if "error" in dex:
        lines.append(f"- ERROR: {dex['error']}")
    else:
        for d in dex.get("dex_files", []):
            lines.append(
                f"- {d.get('name')}: {d.get('size_bytes')} B, "
                f"class_defs={d.get('class_defs')}, method_ids="
                f"{d.get('method_ids')}, string_ids={d.get('string_ids')}, "
                f"field_ids={d.get('field_ids')}, type_ids="
                f"{d.get('type_ids')}")
        lines.append(f"- layout: {dex.get('multidex_layout')}")
    lines.append("")
    return redact_text("\n".join(lines)) + "\n"


def run_section(name, fn, sections):
    try:
        sections[name] = fn()
    except Exception:
        sections[name] = {"error": traceback.format_exc(limit=3)[-1500:]}
        print(f"deep3: section {name} failed (recorded, not fatal)",
              file=sys.stderr, flush=True)


def heap_arg(value):
    if not re.fullmatch(r"\d+[mgMG]", value):
        raise argparse.ArgumentTypeError(
            f"heap must look like 512m or 2g, got {value!r}")
    return value.lower()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--apk", required=True)
    ap.add_argument("--jadx-dir", default="out/jadx")
    ap.add_argument("--out-dir", default="out/deep3")
    ap.add_argument("--tools-dir", default="tools")
    ap.add_argument("--cfr-jar", default=None,
                    help="CFR jar path if the workflow fetched one")
    ap.add_argument("--baksmali-jar", default=None,
                    help="baksmali fat jar path if the workflow fetched one")
    ap.add_argument("--cfr-input-jar", action="append", default=[],
                    help="pre-converted dex->jar input for CFR (repeatable)")
    ap.add_argument("--java", default="java")
    ap.add_argument("--tool-timeout", type=int, default=300,
                    help="per-input timeout in seconds for CFR/baksmali")
    ap.add_argument("--heap", type=heap_arg, default="2g")
    ap.add_argument("--max-failed", type=int, default=DEFAULT_MAX_FAILED)
    args = ap.parse_args(argv)
    args.max_failed = max(1, min(args.max_failed, 500))
    args.tool_timeout = max(10, min(args.tool_timeout, 1800))

    apk_path, jadx_dir, out_dir = Path(args.apk), Path(args.jadx_dir), Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    try:
        scan = scan_sources(jadx_dir, args.max_failed)
    except Exception:
        scan = empty_scan()
        scan["error"] = traceback.format_exc(limit=3)[-1500:]

    apk_meta = {"name": apk_path.name, "present": apk_path.is_file()}
    if apk_path.is_file():
        try:
            apk_meta["size_bytes"] = apk_path.stat().st_size
            apk_meta["sha256"] = sha256_file(apk_path)
        except OSError as exc:
            apk_meta["error_kind"] = type(exc).__name__

    # Temp work tree under <out-dir>/../work when possible.
    work_dir = None
    try:
        work_base = out_dir.resolve().parent / "work"
        work_base.mkdir(parents=True, exist_ok=True)
        work_dir = Path(tempfile.mkdtemp(prefix="deep3-", dir=work_base))
    except OSError:
        work_dir = Path(tempfile.mkdtemp(prefix="deep3-"))

    sections = {}
    try:
        run_section("failed_classes",
                    lambda: failed_classes_section(scan, apk_path, args,
                                                   work_dir),
                    sections)
        run_section("dataf_census",
                    lambda: dataf_census_section(apk_path), sections)
        run_section("dataf_code_refs",
                    lambda: dataf_code_refs_section(scan), sections)
        run_section("dex_census_extra",
                    lambda: dex_census_extra_section(apk_path), sections)
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)
        work_cleaned = not work_dir.exists()

    report = {
        "apk": apk_meta,
        "jadx_dir": str(jadx_dir),
        "tools_dir": str(args.tools_dir),
        "java": args.java,
        "work_temp_cleaned": work_cleaned,
        "sections": sections,
        "section_errors": sorted(
            name for name, sec in sections.items()
            if isinstance(sec, dict) and "error" in sec),
    }
    report = redact_obj(report)
    (out_dir / "deep3-failed-dataf.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8")
    (out_dir / "deep3-failed-dataf.md").write_text(
        render_md(report), encoding="utf-8")
    print(f"deep3: wrote {out_dir}/deep3-failed-dataf.json/.md "
          f"(section_errors={report['section_errors']})", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
