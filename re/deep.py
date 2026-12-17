#!/usr/bin/env python3
"""Deep RE census (round 2) for the Cricfy TV APK. CI only.

Consumes the APK zip + the JADX tree produced earlier in the job and
writes derived, redacted evidence only:

  out/deep/deep-census.json       sections (a)-(h) below, machine readable
  out/deep/deep-census.md         human summary of the same
  out/deep/defpackage-mapping.json  per-class subsystem assignment for
                                    every decompiled defpackage class

Sections: (a) JADX failure census, (c) defpackage subsystem clustering
by string/API fingerprints (+ dex fallback census), (d) opaque-asset
shape analysis (entropy/magic/compression), (e) config-envelope
structure, (f) native-library inventory, (g) player internals,
(h) playlist/Xtream/M3U shapes, update flow, ads wiring + AdMob
live-vs-dead verdict evidence, WebView/cleartext surfaces, exported
components.

HARD BOUNDARY: structure/shape only. No stream URLs, API keys, tokens,
decrypted config contents, key material, or bypass detail is emitted.
Evidence strings come from curated marker vocabularies (API names,
algorithm names, protocol field names) or counts; arbitrary string
literals from the target are never copied out. A final redaction sweep
(URLs to scheme://host/first-segment, query/token material, JWTs, long
hex/base64 secrets) runs over every output byte.

Robustness: each section is isolated; a failing section records its
error and the rest still write. Exit 0 whenever outputs could be
written -- only the workflow's APK hash gate is fatal.

Stdlib only.
"""

import argparse
import bz2
import collections
import hashlib
import json
import lzma
import math
import re
import struct
import sys
import traceback
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path
from urllib.parse import urlsplit

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
MAX_SOURCE_BYTES = 4 * 1024 * 1024

# --------------------------------------------------------------------------
# Redaction (keep in sync with census.py / rea_mcp.py / jadx_run.py)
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
# Long opaque base64-ish runs. The predicate in _b64_sub keeps ordinary
# long identifiers / paths (single-case, no digits+symbols mix) intact.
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
        # Long arrays of byte-range values are key/seed material shape;
        # resource-id arrays (large ints) are not.
        if vals and all(-128 <= v <= 255 for v in vals):
            return "{redacted-byte-array}"
        return m.group(0)

    return BYTE_ARRAY_RE.sub(_bytes, text)


def redact_obj(obj):
    return json.loads(redact_text(json.dumps(obj, ensure_ascii=False)))


# --------------------------------------------------------------------------
# Fingerprint vocabularies. Labels are what gets emitted; patterns are
# lowercase substrings matched against lowercased source text. Weights:
# 5 = near-unique, 3 = strong API evidence, 1 = weak/contextual.
# --------------------------------------------------------------------------

# subsystem -> [(label, pattern, weight)]
SUBSYSTEM_MARKERS = {
    "player_media3": [
        ("ExoPlayer", "exoplayer", 5), ("media3", "androidx.media3", 5),
        ("HlsMediaSource", "hlsmediasource", 5), ("DashMediaSource", "dashmediasource", 5),
        ("RtspMediaSource", "rtspmediasource", 5),
        ("SmoothStreamingMediaSource", "smoothstreamingmediasource", 5),
        ("ProgressiveMediaSource", "progressivemediasource", 5),
        ("m3u8-mime", "application/x-mpegurl", 4), ("dash-mime", "application/dash+xml", 4),
        ("MediaItem", "mediaitem", 3), ("MediaSource", "mediasource", 3),
        ("TrackSelection", "trackselection", 3), ("DefaultLoadControl", "defaultloadcontrol", 4),
        ("PlayerView", "playerview", 3), ("DefaultTrackSelector", "defaulttrackselector", 4),
        ("BandwidthMeter", "bandwidthmeter", 3), ("LoadControl", "loadcontrol", 2),
        ("onPlayerError", "onplayererror", 3), ("PlaybackException", "playbackexception", 3),
        ("SubtitleView", "subtitleview", 3), ("video/avc", "video/avc", 2),
        ("audio/mp4a", "audio/mp4a", 2), ("seekTo", "seekto(", 1),
        ("buffering-state", "state_buffering", 2), ("repeat-mode", "repeat_mode", 2),
    ],
    "ads_mintegral": [
        ("mbridge", "mbridge", 5), ("mintegral", "mintegral", 5),
        ("MBridgeSDK", "mbridgesdk", 5), ("reward-video-activity", "rewardvideo", 2),
    ],
    "ads_admaven": [
        ("admaven", "admaven", 5), ("ad-maven-host", "ad-maven", 5),
    ],
    "ads_admob": [
        ("gms-ads-package", "com.google.android.gms.ads", 5),
        ("MobileAds", "mobileads", 5), ("InterstitialAd", "interstitialad", 4),
        ("RewardedAd", "rewardedad", 4), ("AdLoader", "adloader", 3),
        ("admob-name", "admob", 4), ("ad-unit-prefix-shape", "ca-app-pub-", 5),
        ("googlesyndication", "googlesyndication", 3),
        ("googleadservices", "googleadservices", 3),
    ],
    "ads_other_mediation": [
        ("ironsource", "ironsource", 4), ("applovin", "applovin", 4),
        ("unity-ads", "unityads", 4), ("vungle", "vungle", 4),
        ("audience-network", "audiencenetwork", 4), ("mediation", "mediation", 2),
        ("interstitial", "interstitial", 1), ("rewarded", "rewarded", 1),
    ],
    "network": [
        ("OkHttp", "okhttp", 4), ("Retrofit", "retrofit", 4),
        ("HttpURLConnection", "httpurlconnection", 4), ("Cronet", "cronet", 4),
        ("Interceptor", "interceptor", 2), ("RequestBody", "requestbody", 3),
        ("ResponseBody", "responsebody", 3), ("user-agent-header", "user-agent", 2),
        ("content-type-header", "content-type", 1), ("Socket", "java.net.socket", 3),
        ("SSLSocketFactory", "sslsocketfactory", 3), ("HostnameVerifier", "hostnameverifier", 3),
        ("TrustManager", "trustmanager", 2), ("URLConnection", "urlconnection", 3),
    ],
    "ui": [
        ("Fragment", "androidx.fragment", 3), ("RecyclerView", "recyclerview", 3),
        ("ViewHolder", "viewholder", 3), ("LayoutInflater", "layoutinflater", 2),
        ("onCreateView", "oncreateview", 3), ("setContentView", "setcontentview", 2),
        ("AppCompatActivity", "appcompatactivity", 3), ("DialogFragment", "dialogfragment", 3),
        ("ViewPager", "viewpager", 2), ("BottomSheet", "bottomsheet", 2),
        ("ConstraintLayout", "constraintlayout", 2), ("Toolbar", "toolbar", 1),
        ("findViewById", "findviewbyid", 1), ("onBindViewHolder", "onbindviewholder", 3),
        ("Adapter", "adapter", 1), ("R.layout", "r.layout.", 2),
    ],
    "crypto_config": [
        ("Cipher", "javax.crypto.cipher", 4), ("MessageDigest", "messagedigest", 3),
        ("Signature-verify", "signature", 1), ("KeyFactory", "keyfactory", 3),
        ("X509EncodedKeySpec", "x509encodedkeyspec", 5),
        ("SecretKeySpec", "secretkeyspec", 4), ("IvParameterSpec", "ivparameterspec", 4),
        ("SHA256withRSA", "sha256withrsa", 5), ("AES-mode", "aes/", 4),
        ("RSA-mode", "rsa/", 4), ("Hmac", "hmacsha", 4),
        ("Base64", "android.util.base64", 2), ("GZIP", "gzipinputstream", 2),
        ("Mac", "javax.crypto.mac", 3), ("SecureRandom", "securerandom", 2),
        ("getSigningInfo", "signinginfo", 3), ("cert-digest", "getpackageinfo", 2),
    ],
    "update": [
        ("canRequestPackageInstalls", "canrequestpackageinstalls", 5),
        ("package-archive-mime", "application/vnd.android.package-archive", 5),
        ("update_download_url-key", "update_download_url", 5),
        ("PackageInstaller", "packageinstaller", 4),
        ("install-packages-permission", "request_install_packages", 4),
        ("apk-suffix", ".apk\"", 2), ("versionCode", "versioncode", 1),
        ("FileProvider-uri", "geturiforfile", 2), ("DownloadManager", "downloadmanager", 2),
    ],
    "playlist_xtream_m3u": [
        ("EXTM3U", "#extm3u", 5), ("EXTINF", "#extinf", 5),
        ("EXTVLCOPT", "#extvlcopt", 5), ("tvg-id", "tvg-id", 4),
        ("tvg-logo", "tvg-logo", 4), ("group-title", "group-title", 4),
        ("xtream-name", "xtream", 5), ("xtream-player-api-shape", "player_api", 4),
        ("xtream-get-shape", "get.php", 3), ("m3u-name", "m3u", 2),
        ("playlist-name", "playlist", 2), ("catchup", "catchup", 3),
        ("live-stream-action-shape", "get_live_streams", 4),
        ("vod-action-shape", "get_vod_streams", 4),
        ("series-action-shape", "get_series", 3),
    ],
    "webview": [
        ("WebView", "android.webkit.webview", 4), ("WebViewClient", "webviewclient", 4),
        ("WebChromeClient", "webchromeclient", 4),
        ("addJavascriptInterface", "addjavascriptinterface", 4),
        ("shouldOverrideUrlLoading", "shouldoverrideurlloading", 3),
        ("setJavaScriptEnabled", "setjavascriptenabled", 3),
        ("loadUrl", "loadurl(", 2), ("CustomTabs", "customtabs", 3),
    ],
    "firebase_analytics": [
        ("FirebaseAnalytics", "firebaseanalytics", 4),
        ("FirebaseRemoteConfig", "firebaseremoteconfig", 5),
        ("Crashlytics", "crashlytics", 4), ("FirebaseApp", "firebaseapp", 3),
        ("datatransport", "datatransport", 3), ("app-measurement", "app-measurement", 3),
    ],
    "image_loading": [
        ("Glide", "glide", 3), ("Picasso", "picasso", 4), ("Coil", "coil", 2),
        ("BitmapFactory", "bitmapfactory", 2), ("RequestOptions", "requestoptions", 3),
    ],
    "storage_datastore": [
        ("DataStore", "datastore", 3), ("SharedPreferences", "sharedpreferences", 2),
        ("RoomDatabase", "roomdatabase", 4), ("SQLiteOpenHelper", "sqliteopenhelper", 4),
        ("ProtoDataStore", "protodatastore", 4),
    ],
    "json": [
        ("JSONObject", "jsonobject", 2), ("JSONArray", "jsonarray", 2),
        ("Gson", "gson", 3), ("Moshi", "moshi", 3), ("JsonParser", "jsonparser", 3),
    ],
}

# Tie-break / specificity order: earlier wins equal scores.
SUBSYSTEM_PRIORITY = [
    "ads_mintegral", "ads_admaven", "ads_admob", "playlist_xtream_m3u",
    "update", "crypto_config", "player_media3", "webview",
    "firebase_analytics", "ads_other_mediation", "network",
    "image_loading", "storage_datastore", "json", "ui",
]
ASSIGN_THRESHOLD = 3

# Extra evidence vocabularies for sections (g)/(h): label -> pattern.
EVIDENCE_MARKERS = {
    "player_modules": {
        "hls": "hlsmediasource", "dash": "dashmediasource",
        "rtsp": "rtspmediasource", "smoothstreaming": "smoothstreaming",
        "progressive": "progressivemediasource",
        "default_data_source": "defaultdatasource",
        "okhttp_data_source": "okhttpdatasource",
        "cronet_data_source": "cronetdatasource",
        "cache_data_source": "cachedatasource",
        "drm_session_manager": "drmsessionmanager",
        "widevine_name": "widevine", "playready_name": "playready",
        "clearkey_name": "clearkey", "track_selector": "trackselector",
        "load_control": "loadcontrol", "bandwidth_meter": "bandwidthmeter",
        "media_session": "mediasession", "player_view": "playerview",
        "subtitle_view": "subtitleview", "webvtt": "webvtt",
        "ttml": "ttml", "ssa_subtitles": "text/x-ssa",
        "playback_speed": "setplaybackspeed", "resize_mode": "resizemode",
        "pip_enter": "enterpictureinpicturemode",
        "pip_params": "pictureinpictureparams",
        "overlay_window_type": "type_application_overlay",
        "audio_focus": "requestaudiofocus",
        "wake_lock_player": "setwakemode", "repeat_mode": "setrepeatmode",
        "shuffle": "setshufflemodeenabled",
    },
    "playlist_fields": {
        "extm3u": "#extm3u", "extinf": "#extinf", "extvlcopt": "#extvlcopt",
        "extgrp": "#extgrp", "tvg_id": "tvg-id", "tvg_logo": "tvg-logo",
        "tvg_name": "tvg-name", "group_title": "group-title",
        "catchup": "catchup", "http_user_agent_directive": "http-user-agent",
        "http_referrer_directive": "http-referrer",
        "xtream_player_api_shape": "player_api", "xtream_get_shape": "get.php",
        "xtream_live_action": "get_live_streams",
        "xtream_vod_action": "get_vod_streams",
        "xtream_series_action": "get_series",
        "xtream_categories_action": "get_live_categories",
        "xtream_epg_action": "get_short_epg",
        "output_m3u8_shape": "output=m3u8", "output_ts_shape": "output=ts",
        "username_field": "username", "password_field_name": "password",
    },
    "update_flow": {
        "can_request_installs": "canrequestpackageinstalls",
        "package_archive_mime": "application/vnd.android.package-archive",
        "install_package_action": "install_package",
        "file_provider_uri": "geturiforfile",
        "download_manager": "downloadmanager",
        "update_download_url_key": "update_download_url",
        "update_auto_download_key": "update_auto_download",
        "apk_suffix_literal": ".apk\"",
        "version_compare_shape": "versioncode",
        "signer_digest_compare": "messagedigest.isequal",
    },
    "webview_surface": {
        "webview": "android.webkit.webview",
        "js_enabled_call": "setjavascriptenabled",
        "mixed_content_mode": "setmixedcontentmode",
        "dom_storage": "setdomstorageenabled",
        "file_access": "setallowfileaccess",
        "universal_file_access": "setallowuniversalaccessfromfileurls",
        "js_interface": "addjavascriptinterface",
        "load_url": "loadurl(", "load_data": "loaddata",
        "should_override": "shouldoverrideurlloading",
        "custom_tabs": "customtabs",
        "cleartext_manifest_flag": "usescleartexttraffic",
    },
    "ads_wiring": {
        "mintegral_package": "com.mbridge", "admaven_name": "admaven",
        "admob_package": "com.google.android.gms.ads",
        "mobile_ads_init": "mobileads.initialize",
        "mobile_ads_class": "mobileads",
        "interstitial_load": "interstitialad.load",
        "rewarded_load": "rewardedad.load",
        "ad_loader": "adloader", "ad_view": "adview",
        "ad_unit_prefix_shape": "ca-app-pub-",
        "start_ad_key": "start_ad", "support_ad_key": "support_ad",
        "ad_free_window_shape": "ad_free",
    },
}


# --------------------------------------------------------------------------
# Single pass over decompiled sources
# --------------------------------------------------------------------------

IMPORT_RE = re.compile(r"^import\s+(?:static\s+)?([\w.]+);", re.M)
DEF_PACKAGE_REF_RE = re.compile(r"\bdefpackage\.(\w+)")
GET_INSTANCE_RE = re.compile(
    r"\b(Cipher|Signature|MessageDigest|Mac|KeyFactory|KeyGenerator|"
    r"SecretKeyFactory|KeyPairGenerator)\.getInstance\s*\(\s*"
    r"(?:\"([A-Za-z0-9/+.\-]{2,48})\")?"
)
ALGO_TOKEN_RE = re.compile(
    r"(?i)AES|RSA|SHA|Hmac|DES|ChaCha|PBKDF|ECDSA|DSA|MD5|BCrypt|Argon"
)
JSON_FIELD_RE = re.compile(
    r"\.(?:getString|getJSONObject|getJSONArray|optString|optJSONObject|"
    r"optJSONArray|getInt|optInt|getBoolean|optBoolean|getLong|optLong|has)"
    r"\s*\(\s*\"([a-z][a-z0-9_]{1,48})\""
)
NATIVE_METHOD_RE = re.compile(
    r"\bnative\s+[\w<>\[\].]+\s+(\w+)\s*\(([^)]*)\)"
)
LOAD_LIBRARY_RE = re.compile(r"System\.loadLibrary\s*\(\s*\"([\w.\-]+)\"")
ASSET_OPEN_RE = re.compile(r"getAssets\(\)\.open\s*\(\s*\"([^\"]{1,120})\"")
JS_ENABLED_RE = re.compile(r"setJavaScriptEnabled\s*\(\s*(true|false)\s*\)")
MIXED_CONTENT_RE = re.compile(r"setMixedContentMode\s*\(\s*([\w.]+|\d+)\s*\)")
FAILOVER_METHODS = ("onPlayerError", "onPlaybackStateChanged", "onIsPlayingChanged")


class SourceScan:
    def __init__(self):
        self.total_files = 0
        self.truncated_files = 0
        self.package_counts = collections.Counter()
        self.defpackage = {}          # name -> per-class record
        self.app_refs = {}            # app class -> set(defpackage names)
        self.evidence = {             # section -> label -> {files, examples}
            sec: {label: {"files": 0, "examples": []} for label in markers}
            for sec, markers in EVIDENCE_MARKERS.items()
        }
        self.algorithms = collections.Counter()        # "Cipher:AES/CBC/..." -> files
        self.algorithm_examples = collections.defaultdict(list)
        self.nonliteral_getinstance = collections.Counter()
        self.json_fields = collections.Counter()
        self.envelope_classes = []    # both "signature" and "data" literals
        self.verify_classes = []
        self.sign_classes = []
        self.cert_binding_classes = []
        self.native_methods = []      # {class, method, params_shape}
        self.load_library = collections.Counter()
        self.load_library_examples = collections.defaultdict(list)
        self.asset_open_names = collections.Counter()
        self.asset_name_refs = collections.defaultdict(
            lambda: {"files": 0, "examples": []})
        self.js_enabled = collections.Counter()
        self.mixed_content = collections.Counter()
        self.failover_classes = []
        self.admob_signals = collections.Counter()
        self.failure = {
            "method_not_decompiled_files": [],
            "decompiled_incorrectly_files": [],
            "jadx_warn_files": 0,
            "jadx_error_files": 0,
            "warn_kinds": collections.Counter(),
        }

    def _evidence_hit(self, section, label, fqcn):
        rec = self.evidence[section][label]
        rec["files"] += 1
        if len(rec["examples"]) < 6:
            rec["examples"].append(fqcn)


def classify(scores):
    """scores: subsystem -> int. Returns (subsystem, confidence)."""
    if not scores:
        return "other", "none"
    best = max(scores.values())
    if best < ASSIGN_THRESHOLD:
        return "other", "below-threshold"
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
    return winners[0], conf


def scan_sources(jadx_dir, asset_names):
    scan = SourceScan()
    sources = jadx_dir / "sources"
    if not sources.is_dir():
        return scan, "jadx sources dir missing"
    # Asset basenames worth tracing references to (names only, no content).
    trace_assets = sorted({Path(a).name for a in asset_names if Path(a).name})
    for path in sorted(sources.rglob("*.java")):
        rel = path.relative_to(sources)
        package = ".".join(rel.parts[:-1])
        name = path.stem
        fqcn = f"{package}.{name}" if package else name
        scan.total_files += 1
        scan.package_counts[package] += 1
        try:
            size = path.stat().st_size
            if size > MAX_SOURCE_BYTES:
                scan.truncated_files += 1
                with open(path, "rb") as fh:
                    raw = fh.read(MAX_SOURCE_BYTES)
                text = raw.decode("utf-8", errors="replace")
            else:
                text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lower = text.lower()

        # (a) JADX failure markers
        fail = scan.failure
        if "method not decompiled" in lower:
            fail["method_not_decompiled_files"].append(fqcn)
        if "code decompiled incorrectly" in lower:
            fail["decompiled_incorrectly_files"].append(fqcn)
        if "jadx warn" in lower:
            fail["jadx_warn_files"] += 1
            for kind in re.findall(r"jadx warn:\s*([a-z ]{3,40})", lower):
                fail["warn_kinds"][kind.strip()] += 1
        if "jadx error" in lower:
            fail["jadx_error_files"] += 1

        # (c) defpackage fingerprint scoring
        if package == "defpackage" or package.startswith("defpackage."):
            scores = {}
            hit_labels = {}
            for subsystem, markers in SUBSYSTEM_MARKERS.items():
                total = 0
                labels = []
                for label, pattern, weight in markers:
                    if pattern in lower:
                        total += weight
                        labels.append(label)
                if total:
                    scores[subsystem] = total
                    hit_labels[subsystem] = labels
            subsystem, confidence = classify(scores)
            scan.defpackage[name] = {
                "class": fqcn,
                "subsystem": subsystem,
                "confidence": confidence,
                "scores": dict(sorted(scores.items(), key=lambda kv: -kv[1])[:4]),
                "markers": hit_labels.get(subsystem, [])[:12],
                "size_bytes": size,
                "lines": text.count("\n") + 1,
            }

        if package == "app.cricfy.tv" or package.startswith("app.cricfy."):
            refs = set(DEF_PACKAGE_REF_RE.findall(text))
            for imp in IMPORT_RE.findall(text):
                if imp.startswith("defpackage."):
                    refs.add(imp.split(".")[1])
            if refs:
                scan.app_refs[fqcn] = refs

        # (g)/(h) evidence vocabularies
        for section, markers in EVIDENCE_MARKERS.items():
            for label, pattern in markers.items():
                if pattern in lower:
                    scan._evidence_hit(section, label, fqcn)

        # (e) crypto / envelope structure
        for kind, algo in GET_INSTANCE_RE.findall(text):
            if algo and ALGO_TOKEN_RE.search(algo):
                key = f"{kind}:{algo}"
                scan.algorithms[key] += 1
                if len(scan.algorithm_examples[key]) < 6:
                    scan.algorithm_examples[key].append(fqcn)
            else:
                scan.nonliteral_getinstance[kind] += 1
        for field in JSON_FIELD_RE.findall(text):
            scan.json_fields[field] += 1
        if '"signature"' in text and '"data"' in text:
            scan.envelope_classes.append(fqcn)
        if ".verify(" in text and "signature" in lower:
            scan.verify_classes.append(fqcn)
        if ".initsign(" in lower or "initsign(" in lower:
            scan.sign_classes.append(fqcn)
        if ("signinginfo" in lower or "getsignatures" in lower
                or "signatures" in lower and "messagedigest" in lower):
            scan.cert_binding_classes.append(fqcn)

        # (f) native declarations + library loads
        for method, params in NATIVE_METHOD_RE.findall(text):
            param_types = []
            for p in params.split(","):
                p = p.strip()
                if p:
                    param_types.append(p.rsplit(" ", 1)[0] if " " in p else p)
            scan.native_methods.append({
                "class": fqcn, "method": method,
                "param_types": param_types,
            })
        for lib in LOAD_LIBRARY_RE.findall(text):
            scan.load_library[lib] += 1
            if len(scan.load_library_examples[lib]) < 6:
                scan.load_library_examples[lib].append(fqcn)

        # (d) asset references by name
        for opened in ASSET_OPEN_RE.findall(text):
            scan.asset_open_names[opened] += 1
        for asset in trace_assets:
            if asset in text:
                rec = scan.asset_name_refs[asset]
                rec["files"] += 1
                if len(rec["examples"]) < 8:
                    rec["examples"].append(fqcn)

        # (h) WebView settings shapes
        for val in JS_ENABLED_RE.findall(text):
            scan.js_enabled[val] += 1
        for val in MIXED_CONTENT_RE.findall(text):
            scan.mixed_content[val] += 1
        if any(m in text for m in FAILOVER_METHODS) and "exoplayer" in lower:
            scan.failover_classes.append(fqcn)
        if "ca-app-pub-" in lower:
            scan.admob_signals["ad_unit_id_shape_files"] += 1
        if "mobileads.initialize" in lower:
            scan.admob_signals["mobileads_initialize_files"] += 1
        if "interstitialad.load" in lower or "rewardedad.load" in lower:
            scan.admob_signals["ad_load_call_files"] += 1
    return scan, None


def defpackage_section(scan):
    by_subsystem = collections.Counter()
    confidence_counts = collections.Counter()
    marker_totals = collections.defaultdict(collections.Counter)
    representatives = collections.defaultdict(list)
    for rec in scan.defpackage.values():
        by_subsystem[rec["subsystem"]] += 1
        confidence_counts[rec["confidence"]] += 1
        for label in rec["markers"]:
            marker_totals[rec["subsystem"]][label] += 1
    ranked = sorted(scan.defpackage.values(),
                    key=lambda r: (-(max(r["scores"].values()) if r["scores"] else 0),
                                   -r["size_bytes"]))
    for rec in ranked:
        bucket = representatives[rec["subsystem"]]
        if len(bucket) < 15:
            bucket.append({
                "class": rec["class"], "confidence": rec["confidence"],
                "score": max(rec["scores"].values()) if rec["scores"] else 0,
                "markers": rec["markers"][:8], "size_bytes": rec["size_bytes"],
            })
    ads_total = sum(n for s, n in by_subsystem.items() if s.startswith("ads_"))
    # App-shell -> defpackage subsystem wiring (call-site evidence).
    app_wiring = {}
    for app_class, refs in sorted(scan.app_refs.items()):
        counts = collections.Counter()
        for ref in refs:
            rec = scan.defpackage.get(ref)
            counts[rec["subsystem"] if rec else "unresolved"] += 1
        app_wiring[app_class] = {
            "defpackage_refs": len(refs),
            "by_subsystem": dict(counts.most_common()),
            "example_refs": sorted(refs)[:20],
        }
    return {
        "decompiled_defpackage_classes": len(scan.defpackage),
        "by_subsystem": dict(by_subsystem.most_common()),
        "ads_subsystems_total": ads_total,
        "confidence_counts": dict(confidence_counts.most_common()),
        "marker_evidence_by_subsystem": {
            s: dict(c.most_common(15)) for s, c in sorted(marker_totals.items())
        },
        "representatives": {s: representatives[s] for s in sorted(representatives)},
        "app_shell_wiring": app_wiring,
        "method": "weighted substring fingerprints (API names, MIME types, "
                  "protocol field names) over decompiled source; threshold "
                  f"{ASSIGN_THRESHOLD}; full per-class assignment in "
                  "defpackage-mapping.json",
    }


# --------------------------------------------------------------------------
# DEX census (fallback / coverage check when decompile is partial)
# --------------------------------------------------------------------------


def _uleb128(data, off):
    result = shift = 0
    while off < len(data):
        byte = data[off]
        off += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, off
        shift += 7
    return result, off


def dex_census(zf, decompiled_names):
    out = {"dex_files": []}
    for info in zf.infolist():
        if not re.fullmatch(r"classes\d*\.dex", info.filename):
            continue
        entry = {"name": info.filename, "size": info.file_size}
        try:
            data = zf.read(info.filename)
            if len(data) < 0x70 or not data.startswith(b"dex\n"):
                entry["error"] = "not a dex header"
                out["dex_files"].append(entry)
                continue
            def u32(off):
                return struct.unpack_from("<I", data, off)[0]
            string_count, string_off = u32(0x38), u32(0x3C)
            type_count, type_off = u32(0x40), u32(0x44)
            class_count, class_off = u32(0x60), u32(0x64)
            entry.update({"string_ids": string_count, "type_ids": type_count,
                          "class_defs": class_count})
            strings = []
            for i in range(min(string_count, 300000)):
                (s_off,) = struct.unpack_from("<I", data, string_off + 4 * i)
                _len, p = _uleb128(data, s_off)
                end = data.find(b"\x00", p)
                strings.append(data[p:end].decode("utf-8", errors="replace"))
            type_desc = []
            for i in range(min(type_count, 100000)):
                (desc_idx,) = struct.unpack_from("<I", data, type_off + 4 * i)
                type_desc.append(strings[desc_idx] if desc_idx < len(strings) else "")
            defpackage_names = []
            package_counter = collections.Counter()
            for i in range(min(class_count, 100000)):
                (class_idx,) = struct.unpack_from("<I", data, class_off + 32 * i)
                desc = type_desc[class_idx] if class_idx < len(type_desc) else ""
                if desc.startswith("L") and desc.endswith(";"):
                    fqcn = desc[1:-1].replace("/", ".")
                    package_counter[fqcn.rsplit(".", 1)[0] if "." in fqcn else ""] += 1
                    if fqcn.startswith("defpackage."):
                        defpackage_names.append(fqcn.rsplit(".", 1)[1])
            entry["defpackage_class_defs"] = len(defpackage_names)
            missing = sorted(set(defpackage_names) - set(decompiled_names))
            entry["defpackage_missing_from_decompile"] = len(missing)
            entry["defpackage_missing_sample"] = missing[:100]
            entry["top_packages"] = dict(
                collections.Counter(
                    ".".join(p.split(".")[:3]) for p, c in package_counter.items()
                    for _ in range(c)).most_common(20))
            # Curated-marker presence in the string table (counts only;
            # string values themselves are never emitted).
            lowered = [s.lower() for s in strings]
            marker_hits = {}
            for subsystem, markers in SUBSYSTEM_MARKERS.items():
                hits = {}
                for label, pattern, _w in markers:
                    n = sum(1 for s in lowered if pattern in s)
                    if n:
                        hits[label] = n
                if hits:
                    marker_hits[subsystem] = hits
            entry["string_table_marker_hits"] = marker_hits
        except Exception as exc:  # recorded, not fatal
            entry["error"] = repr(exc)[:500]
        out["dex_files"].append(entry)
    return out


# --------------------------------------------------------------------------
# (d) Opaque asset shape analysis
# --------------------------------------------------------------------------

MAGIC_SIGNATURES = {
    "zip_local": b"PK\x03\x04", "zip_eocd": b"PK\x05\x06",
    "gzip": b"\x1f\x8b\x08", "xz": b"\xfd7zXZ\x00", "bzip2": b"BZh",
    "zstd": b"\x28\xb5\x2f\xfd", "7z": b"7z\xbc\xaf\x27\x1c",
    "png": b"\x89PNG", "jpeg": b"\xff\xd8\xff", "sqlite": b"SQLite format 3",
    "dex": b"dex\n", "elf": b"\x7fELF", "pdf": b"%PDF",
    "mp4_ftyp": b"ftyp", "ogg": b"OggS", "riff": b"RIFF",
    "protobuf_unknown": b"", "json_object_start": b'{"', "xml_start": b"<?xml",
}
ZLIB_HEADER_RE = re.compile(rb"\x78[\x01\x5e\x9c\xda]")


def shannon_entropy(data):
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def analyze_asset(name, data):
    size = len(data)
    entropy = shannon_entropy(data)
    block = 65536
    block_entropies = []
    block_hashes = collections.Counter()
    zero_blocks = 0
    for off in range(0, size, block):
        chunk = data[off:off + block]
        block_entropies.append(shannon_entropy(chunk))
        block_hashes[hashlib.sha256(chunk).digest()] += 1
        if not any(chunk):
            zero_blocks += 1
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    zero_bytes = data.count(0)
    # 16-byte block repetition (ECB / padding shape signal).
    chunks16 = [data[i:i + 16] for i in range(0, size - 15, 16)]
    repeated16 = len(chunks16) - len(set(chunks16))
    # Compressibility of a bounded sample.
    sample = data[:1024 * 1024]
    comp_ratio = (len(zlib.compress(sample, 6)) / len(sample)) if sample else None
    magic = {}
    for label, sig in MAGIC_SIGNATURES.items():
        if not sig:
            continue
        count = data.count(sig)
        if count:
            offsets = []
            start = 0
            while len(offsets) < 5:
                idx = data.find(sig, start)
                if idx < 0:
                    break
                offsets.append(idx)
                start = idx + 1
            magic[label] = {"count": count, "first_offsets": offsets}
    decompress = {}
    for label, factory in (
        ("zlib", lambda: zlib.decompressobj()),
        ("gzip", lambda: zlib.decompressobj(31)),
        ("raw_deflate", lambda: zlib.decompressobj(-15)),
        ("bz2", lambda: bz2.BZ2Decompressor()),
        ("lzma", lambda: lzma.LZMADecompressor()),
    ):
        try:
            obj = factory()
            out = obj.decompress(data, 64 * 1024 * 1024)
            decompress[label] = {
                "ok": bool(out), "output_bytes_capped": len(out),
                "output_entropy": round(shannon_entropy(out), 4) if out else None,
                "unused_tail_bytes": len(getattr(obj, "unused_data", b"") or b""),
            }
        except Exception as exc:
            decompress[label] = {"ok": False, "error_kind": type(exc).__name__}
    # Single-byte XOR shape test: best printable ratio over all keys.
    # (Entropy is invariant under XOR; this only tests text-under-XOR.)
    hist = collections.Counter(data)
    best_xor = (0.0, None)
    for key in range(256):
        printable_after = sum(
            c for b, c in hist.items()
            if 32 <= (b ^ key) < 127 or (b ^ key) in (9, 10, 13))
        ratio = printable_after / size if size else 0
        if ratio > best_xor[0]:
            best_xor = (ratio, key)
    if size and zero_bytes / size > 0.9:
        verdict = "mostly zero bytes: zero padding shape"
    elif entropy > 7.9 and comp_ratio and comp_ratio > 0.98:
        verdict = ("near-maximal entropy + incompressible: encrypted, "
                   "compressed-with-header-stripped, or random padding shape")
    elif entropy > 7.5:
        verdict = "high entropy: compressed or encrypted shape"
    elif entropy < 5.0:
        verdict = "low entropy: structured/text-like or sparse shape"
    else:
        verdict = "mid entropy: structured binary shape"
    return {
        "name": name, "size": size,
        "sha256": hashlib.sha256(data).hexdigest(),
        "entropy_bits_per_byte": round(entropy, 4),
        "block_entropy_64k": {
            "blocks": len(block_entropies),
            "min": round(min(block_entropies), 4) if block_entropies else None,
            "max": round(max(block_entropies), 4) if block_entropies else None,
            "mean": round(sum(block_entropies) / len(block_entropies), 4)
                    if block_entropies else None,
            "zero_blocks": zero_blocks,
            "duplicate_blocks": sum(c - 1 for c in block_hashes.values()),
        },
        "printable_ratio": round(printable / size, 4) if size else None,
        "zero_byte_ratio": round(zero_bytes / size, 4) if size else None,
        "distinct_byte_values": len(hist),
        "repeated_16byte_blocks": repeated16,
        "zlib_sample_compression_ratio": round(comp_ratio, 4) if comp_ratio else None,
        "first_32_bytes_hex": data[:32].hex(),
        "last_16_bytes_hex": data[-16:].hex() if size else "",
        "magic_signature_scan": magic,
        "zlib_header_candidates": len(ZLIB_HEADER_RE.findall(data)),
        "whole_file_decompress_attempts": decompress,
        "best_single_byte_xor_printable_ratio": round(best_xor[0], 4),
        "shape_verdict": verdict,
    }


def assets_section(zf, scan):
    infos = [i for i in zf.infolist()
             if i.filename.startswith("assets/") and not i.filename.endswith("/")]
    targets = [i for i in infos if i.file_size >= 512 * 1024
               or Path(i.filename).name in ("dataf", "size-padding.dat", "cache.dat")]
    analyzed = []
    for info in sorted(targets, key=lambda i: -i.file_size):
        try:
            analyzed.append(analyze_asset(info.filename, zf.read(info.filename)))
        except Exception as exc:
            analyzed.append({"name": info.filename, "error": repr(exc)[:500]})
    return {
        "assets_total": len(infos),
        "assets_total_size": sum(i.file_size for i in infos),
        "analyzed": analyzed,
        "asset_open_literal_names": dict(scan.asset_open_names.most_common(50)),
        "code_references_by_asset_name": {
            name: rec for name, rec in sorted(scan.asset_name_refs.items())
            if rec["files"]
        },
        "note": "header hex + entropy + counts only; asset contents are "
                "never emitted or decompressed into the artifact",
    }


# --------------------------------------------------------------------------
# (f) Native libraries
# --------------------------------------------------------------------------

ELF_MACHINES = {3: "x86", 40: "ARM", 62: "x86_64", 183: "AArch64", 243: "RISC-V"}
STRING_CATEGORIES = {
    "jni_register_natives": ("registernatives",),
    "hash_algorithms": ("sha-256", "sha256", "sha-1", "md5"),
    "cipher_algorithms": ("aes", "rsa", "chacha"),
    "anti_debug": ("ptrace", "tracerpid", "frida", "gdb", "debugger"),
    "root_detection": ("magisk", "supersu", "/system/bin/su", "rooted"),
    "emulator_detection": ("emulator", "goldfish", "ranchu", "genymotion"),
    "integrity_paths": ("classes.dex", "resources.arsc", ".apk"),
    "package_identity": ("app.cricfy",),
    "format_strings": ("%",),
}
ALLOWLIST_STRING_RE = re.compile(
    r"^(lib[\w.\-]+\.so|classes\d*\.dex|resources\.arsc|"
    r"app\.cricfy[\w.]*|Java_[\w$]+|JNI_OnLoad|[\w.]+\.so)$")


def elf_detail(data):
    detail = {"is_elf": data[:4] == b"\x7fELF"}
    if not detail["is_elf"] or len(data) < 64:
        return detail
    ei_class, ei_data = data[4], data[5]
    endian = "<" if ei_data == 1 else ">"
    detail["bits"] = 64 if ei_class == 2 else 32
    detail["endianness"] = "little" if ei_data == 1 else "big"
    (machine,) = struct.unpack_from(endian + "H", data, 18)
    detail["machine"] = ELF_MACHINES.get(machine, f"e_machine={machine}")
    if ei_class == 2:
        (e_shoff,) = struct.unpack_from(endian + "Q", data, 0x20)
        e_shentsize, e_shnum, _ = struct.unpack_from(endian + "HHH", data, 0x3A)
        sh_fmt = endian + "IIQQQIIQQ"
    else:
        (e_shoff,) = struct.unpack_from(endian + "I", data, 0x20)
        e_shentsize, e_shnum, _ = struct.unpack_from(endian + "HHH", data, 0x2E)
        sh_fmt = endian + "IIIIIIIIII"
    if not e_shoff or not e_shnum:
        detail["error"] = "no section headers"
        return detail
    sections = []
    for i in range(e_shnum):
        sections.append(struct.unpack_from(
            sh_fmt, data, e_shoff + i * (e_shentsize or struct.calcsize(sh_fmt))))

    def section_strtab(sec):
        link = sec[6]
        if link >= len(sections):
            return b""
        off, size = sections[link][4], sections[link][5]
        return data[off:off + size]

    def cstr(tab, idx):
        if idx >= len(tab):
            return ""
        end = tab.find(b"\x00", idx)
        return tab[idx:end].decode("utf-8", errors="replace")

    exports, imports = [], []
    needed, soname = [], None
    for sec in sections:
        sh_type, sh_off, sh_size, sh_entsize = sec[1], sec[4], sec[5], sec[9]
        if sh_type == 11 and sh_entsize:  # SHT_DYNSYM
            strtab = section_strtab(sec)
            for j in range(sh_size // sh_entsize):
                off = sh_off + j * sh_entsize
                if ei_class == 2:
                    st_name, st_info, _o, st_shndx = struct.unpack_from(
                        endian + "IBBH", data, off)
                else:
                    st_name = struct.unpack_from(endian + "I", data, off)[0]
                    st_info = data[off + 12]
                    st_shndx = struct.unpack_from(endian + "H", data, off + 14)[0]
                name = cstr(strtab, st_name)
                if not name:
                    continue
                if st_shndx == 0:
                    imports.append(name)
                elif (st_info >> 4) in (1, 2) and (st_info & 0xF) in (1, 2):
                    exports.append(name)
        elif sh_type == 6 and sh_entsize:  # SHT_DYNAMIC
            strtab = section_strtab(sec)
            tag_fmt = endian + ("qQ" if ei_class == 2 else "iI")
            for j in range(sh_size // sh_entsize):
                tag, val = struct.unpack_from(tag_fmt, data, sh_off + j * sh_entsize)
                if tag == 1:
                    needed.append(cstr(strtab, val))
                elif tag == 14:
                    soname = cstr(strtab, val)
    detail.update({
        "exports": sorted(set(exports)),
        "export_count": len(set(exports)),
        "jni_exports": sorted({e for e in exports
                               if e.startswith("Java_") or e == "JNI_OnLoad"}),
        "import_count": len(set(imports)),
        "imports_sample": sorted(set(imports))[:60],
        "needed_libraries": needed,
        "soname": soname,
    })
    return detail


def native_string_categories(data):
    strings = [m.group(0).decode("ascii", errors="replace")
               for m in re.finditer(rb"[\x20-\x7e]{4,}", data)]
    categories = {}
    for label, needles in STRING_CATEGORIES.items():
        hits = [s for s in strings
                if any(n in s.lower() for n in needles)]
        if hits:
            categories[label] = {"count": len(hits)}
    allowlisted = sorted({s for s in strings if ALLOWLIST_STRING_RE.match(s)})
    return {
        "printable_strings": len(strings),
        "categories": categories,
        "allowlisted_strings": allowlisted[:80],
        "note": "non-allowlisted native strings are counted by category "
                "only, never copied out",
    }


def native_section(zf, scan):
    libs = []
    for info in sorted(zf.infolist(), key=lambda i: i.filename):
        if not (info.filename.startswith("lib/") and info.filename.endswith(".so")):
            continue
        parts = info.filename.split("/")
        abi = parts[1] if len(parts) > 2 else "(unknown)"
        try:
            data = zf.read(info.filename)
            entry = {
                "name": info.filename, "abi": abi, "size": info.file_size,
                "sha256": hashlib.sha256(data).hexdigest(),
                "entropy_bits_per_byte": round(shannon_entropy(data), 4),
            }
            entry.update(elf_detail(data))
            entry["strings"] = native_string_categories(data)
        except Exception as exc:
            entry = {"name": info.filename, "abi": abi, "error": repr(exc)[:500]}
        libs.append(entry)
    by_basename = collections.defaultdict(list)
    for lib in libs:
        by_basename[Path(lib["name"]).name].append(lib)
    identification = {}
    for base, entries in sorted(by_basename.items()):
        jni = sorted({e for ent in entries for e in ent.get("jni_exports", [])})
        if base == "libdatastore_shared_counter.so":
            ident = "AndroidX DataStore native shared counter (JNI names match)"
        elif base == "libdatastore_profile.so":
            ident = ("app-owned library under a DataStore-like name: "
                     "JNI_OnLoad-only export shape = dynamic registration")
        else:
            ident = "unidentified"
        identification[base] = {
            "identification": ident,
            "abis": sorted({e["abi"] for e in entries}),
            "sizes_by_abi": {e["abi"]: e.get("size") for e in entries},
            "jni_exports_union": jni,
            "export_counts_by_abi": {e["abi"]: e.get("export_count")
                                     for e in entries},
        }
    return {
        "libraries": libs,
        "identification": identification,
        "java_native_method_declarations": scan.native_methods[:200],
        "java_native_method_count": len(scan.native_methods),
        "load_library_calls": {
            lib: {"files": n, "examples": scan.load_library_examples[lib]}
            for lib, n in scan.load_library.most_common()
        },
        "hash_check_flow_shape": {
            "cert_binding_classes": sorted(set(scan.cert_binding_classes))[:30],
            "note": "flow shape only: which classes bind cert/package/"
                    "version and hash artifacts; expected digests and "
                    "seed values are never emitted",
        },
    }


# --------------------------------------------------------------------------
# Manifest surfaces (h) + config envelope (e) + player/ads (g)/(h)
# --------------------------------------------------------------------------


def _attr(el, name):
    return el.get(ANDROID_NS + name) or el.get(name)


def manifest_section(jadx_dir):
    path = jadx_dir / "resources" / "AndroidManifest.xml"
    out = {"found": path.is_file()}
    if not out["found"]:
        out["error"] = "decoded manifest missing"
        return out
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        out["error"] = f"manifest parse failed: {exc!r}"[:500]
        return out
    out["package"] = root.get("package")
    app = root.find("application")
    if app is not None:
        out["application_flags"] = {
            k: _attr(app, k) for k in
            ("name", "debuggable", "allowBackup", "usesCleartextTraffic",
             "networkSecurityConfig", "extractNativeLibs", "largeHeap")
            if _attr(app, k) is not None
        }
        out["meta_data_names"] = sorted({
            _attr(el, "name") for el in app.iter("meta-data") if _attr(el, "name")})
    out["permissions"] = sorted({
        _attr(el, "name") for el in root.iter("uses-permission")
        if _attr(el, "name")})
    exported, components = [], {}
    for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
        rows = []
        for el in root.iter(tag):
            filters = []
            for intent in el.findall("intent-filter"):
                filters.append({
                    "actions": [_attr(a, "name") for a in intent.findall("action")],
                    "categories": [_attr(c, "name")
                                   for c in intent.findall("category")],
                    "data": [{k: _attr(d, k) for k in ("scheme", "host", "mimeType")
                              if _attr(d, k)} for d in intent.findall("data")],
                })
            row = {"name": _attr(el, "name"), "exported": _attr(el, "exported"),
                   "permission": _attr(el, "permission"),
                   "authorities": _attr(el, "authorities"),
                   "intent_filters": filters}
            rows.append(row)
            # Explicit exported=true, or implicit (intent-filter present
            # and no exported attribute: pre-API-31 shape).
            if row["exported"] == "true" or (row["exported"] is None and filters):
                exported.append({"type": tag, **row})
        components[tag] = rows
    out["component_counts"] = {k: len(v) for k, v in components.items()}
    out["exported_components"] = exported
    out["admob_application_id_meta_present"] = (
        "com.google.android.gms.ads.APPLICATION_ID" in out.get("meta_data_names", []))
    out["admaven_app_id_meta_present"] = any(
        "admaven" in n.lower() for n in out.get("meta_data_names", []))
    return out


def envelope_section(scan):
    return {
        "algorithm_literals_by_call_site": {
            algo: {"files": n, "examples": scan.algorithm_examples[algo]}
            for algo, n in scan.algorithms.most_common()
        },
        "nonliteral_or_noncurated_getinstance_files": dict(
            scan.nonliteral_getinstance.most_common()),
        "envelope_field_classes": {
            "classes_with_signature_and_data_fields":
                sorted(set(scan.envelope_classes))[:30],
            "count": len(set(scan.envelope_classes)),
            "field_names_shape": ["signature", "data"],
        },
        "verify_flow_shape": {
            "signature_verify_classes": sorted(set(scan.verify_classes))[:30],
            "count": len(set(scan.verify_classes)),
            "init_sign_classes": sorted(set(scan.sign_classes))[:30],
            "init_sign_count": len(set(scan.sign_classes)),
        },
        "cert_version_binding_shape": {
            "cert_binding_classes": sorted(set(scan.cert_binding_classes))[:30],
            "count": len(set(scan.cert_binding_classes)),
            "note": "classes touching SigningInfo/signatures + digest; "
                    "binding inputs are shape only, digests withheld",
        },
        "json_field_names_top": dict(scan.json_fields.most_common(200)),
        "json_field_names_total_distinct": len(scan.json_fields),
        "note": "field/algorithm names and call-site classes only; no key "
                "material, no decrypted values, no endpoint values",
    }


def player_section(scan, defpackage):
    media3_packages = {
        pkg: n for pkg, n in scan.package_counts.most_common()
        if pkg.startswith("androidx.media3") or pkg.startswith("com.google.android.exoplayer")
    }
    return {
        "media3_packages_present": media3_packages,
        "defpackage_player_cluster": defpackage["by_subsystem"].get("player_media3", 0),
        "module_evidence": scan.evidence["player_modules"],
        "failover_evidence": {
            "classes_with_player_callbacks_and_exoplayer":
                sorted(set(scan.failover_classes))[:40],
            "count": len(set(scan.failover_classes)),
            "callback_methods": list(FAILOVER_METHODS),
            "note": "failover logic shape = error/state callbacks in these "
                    "classes; thresholds/counters are in the app-shell "
                    "evidence from round 1",
        },
        "representatives": defpackage["representatives"].get("player_media3", []),
    }


def protocol_ads_section(scan, manifest, defpackage):
    admob_meta = manifest.get("admob_application_id_meta_present", False)
    signals = dict(scan.admob_signals)
    live_signals = sum(1 for k in ("mobileads_initialize_files",
                                   "ad_load_call_files",
                                   "ad_unit_id_shape_files") if signals.get(k))
    if admob_meta and live_signals:
        verdict = "LIVE evidence: APPLICATION_ID meta-data + init/load/ad-unit signals"
    elif admob_meta or live_signals >= 2:
        verdict = "PROBABLY LIVE: partial init/load/meta evidence"
    elif live_signals == 1:
        verdict = "WEAK: single AdMob signal, no APPLICATION_ID meta-data"
    else:
        verdict = ("DEAD/ABSENT evidence: no APPLICATION_ID meta-data, no "
                   "MobileAds.initialize, no ad load calls, no ad-unit-id "
                   "shape; any AdMob marker is residual/mediation code")
    return {
        "playlist_xtream_m3u": {
            "evidence": scan.evidence["playlist_fields"],
            "defpackage_cluster": defpackage["by_subsystem"].get(
                "playlist_xtream_m3u", 0),
            "representatives": defpackage["representatives"].get(
                "playlist_xtream_m3u", []),
            "note": "protocol vocabulary/field names only; no server, "
                    "credential, or playlist values",
        },
        "update_flow": {
            "evidence": scan.evidence["update_flow"],
            "defpackage_cluster": defpackage["by_subsystem"].get("update", 0),
            "representatives": defpackage["representatives"].get("update", []),
        },
        "ads": {
            "evidence": scan.evidence["ads_wiring"],
            "defpackage_clusters": {
                s: defpackage["by_subsystem"].get(s, 0)
                for s in ("ads_mintegral", "ads_admaven", "ads_admob",
                          "ads_other_mediation")
            },
            "mintegral_package_classes": sum(
                n for p, n in scan.package_counts.items()
                if p.startswith("com.mbridge")),
            "admaven_app_id_meta_present":
                manifest.get("admaven_app_id_meta_present", False),
            "admob": {
                "application_id_meta_present": admob_meta,
                "signals": signals,
                "verdict": verdict,
            },
        },
        "webview_cleartext": {
            "evidence": scan.evidence["webview_surface"],
            "js_enabled_literal_counts": dict(scan.js_enabled),
            "mixed_content_mode_values": dict(scan.mixed_content),
            "manifest_cleartext_flag": (manifest.get("application_flags") or {})
                .get("usesCleartextTraffic"),
            "network_security_config_present":
                "networkSecurityConfig" in (manifest.get("application_flags") or {}),
        },
        "exported_components": manifest.get("exported_components", []),
        "component_counts": manifest.get("component_counts", {}),
        "permissions": manifest.get("permissions", []),
    }


def jadx_failure_section(scan, jadx_run, jadx_log_path):
    fail = scan.failure
    log_tail = []
    error_lines = 0
    finished_with_errors = None
    if jadx_log_path and Path(jadx_log_path).is_file():
        try:
            lines = Path(jadx_log_path).read_text(
                encoding="utf-8", errors="replace").splitlines()
            error_lines = sum(1 for l in lines if "ERROR" in l)
            for line in lines:
                m = re.search(r"finished with errors, count:\s*(\d+)", line)
                if m:
                    finished_with_errors = int(m.group(1))
            log_tail = [redact_text(l)[:300] for l in lines[-20:]]
        except OSError:
            pass
    failed = sorted(set(fail["method_not_decompiled_files"])
                    | set(fail["decompiled_incorrectly_files"]))
    by_package = collections.Counter(
        c.rsplit(".", 1)[0] if "." in c else "" for c in failed)
    return {
        "jadx_run": jadx_run,
        "total_java_files": scan.total_files,
        "truncated_large_files": scan.truncated_files,
        "failed_classes_total": len(failed),
        "failed_classes_by_package": dict(by_package.most_common(30)),
        "failed_class_names": failed,
        "method_not_decompiled_count": len(set(fail["method_not_decompiled_files"])),
        "decompiled_incorrectly_count":
            len(set(fail["decompiled_incorrectly_files"])),
        "jadx_warn_files": fail["jadx_warn_files"],
        "jadx_error_files": fail["jadx_error_files"],
        "warn_kinds": dict(fail["warn_kinds"].most_common(30)),
        "log_error_lines": error_lines,
        "log_finished_with_errors_count": finished_with_errors,
        "log_tail_redacted": log_tail,
        "note": "bounded partial decompile is acceptable when this census "
                "is exact; class names only, no source bodies",
    }


# --------------------------------------------------------------------------
# Markdown + main
# --------------------------------------------------------------------------


def render_md(deep):
    lines = ["# Cricfy TV APK deep RE census (round 2)", "",
             "Structure/shape only: no stream URLs, keys, tokens, decrypted "
             "config, or bypass detail. Full data in `deep-census.json`; "
             "per-class assignment in `defpackage-mapping.json`.", ""]
    sec = deep["sections"]

    def section(name):
        return sec.get(name) or {}

    jf = section("jadx_failure")
    lines += ["## (a) JADX failure census", ""]
    if "error" in jf:
        lines.append(f"- ERROR: {jf['error']}")
    else:
        run = jf.get("jadx_run") or {}
        lines += [
            f"- chosen attempt exit: {run.get('chosen_exit_code')}, "
            f"attempts: {len(run.get('attempts', []))}, "
            f"java files: {jf.get('total_java_files')}",
            f"- failed classes (method-not-decompiled or decompiled-"
            f"incorrectly): {jf.get('failed_classes_total')} "
            f"by package {jf.get('failed_classes_by_package')}",
            f"- jadx warn files: {jf.get('jadx_warn_files')}, "
            f"error files: {jf.get('jadx_error_files')}, "
            f"log 'finished with errors' count: "
            f"{jf.get('log_finished_with_errors_count')}",
        ]
    dp = section("defpackage")
    lines += ["", "## (c) defpackage subsystem clustering", ""]
    if "error" in dp:
        lines.append(f"- ERROR: {dp['error']}")
    else:
        lines += [f"- decompiled defpackage classes: "
                  f"{dp.get('decompiled_defpackage_classes')}",
                  f"- confidence: {dp.get('confidence_counts')}", "",
                  "| subsystem | classes |", "|---|---|"]
        lines += [f"| {s} | {n} |" for s, n in dp.get("by_subsystem", {}).items()]
        for subsystem, reps in sorted(dp.get("representatives", {}).items()):
            names = ", ".join(r["class"] for r in reps[:5])
            lines.append(f"- {subsystem} representatives: {names}")
    dex = section("dex")
    for entry in dex.get("dex_files", []):
        lines.append(f"- dex {entry.get('name')}: class_defs="
                     f"{entry.get('class_defs')} defpackage="
                     f"{entry.get('defpackage_class_defs')} missing_from_"
                     f"decompile={entry.get('defpackage_missing_from_decompile')}")
    assets = section("assets")
    lines += ["", "## (d) Opaque assets", ""]
    for a in assets.get("analyzed", []):
        if "error" in a:
            lines.append(f"- {a.get('name')}: ERROR {a['error']}")
        else:
            lines.append(
                f"- `{a['name']}` {a['size']} B entropy "
                f"{a['entropy_bits_per_byte']} printable {a['printable_ratio']} "
                f"zero {a['zero_byte_ratio']} magic "
                f"{list(a['magic_signature_scan'])} -> {a['shape_verdict']}")
    asset_refs = {k: v["files"] for k, v in
                  assets.get("code_references_by_asset_name", {}).items()}
    lines.append(f"- code references by asset name: {asset_refs}")
    env = section("config_envelope")
    lines += ["", "## (e) Config envelope structure", "",
              f"- algorithms: {list(env.get('algorithm_literals_by_call_site', {}))}",
              f"- envelope-field classes: "
              f"{env.get('envelope_field_classes', {}).get('count')}, "
              f"verify classes: {env.get('verify_flow_shape', {}).get('count')}, "
              f"cert-binding classes: "
              f"{env.get('cert_version_binding_shape', {}).get('count')}",
              f"- distinct JSON field names: "
              f"{env.get('json_field_names_total_distinct')}"]
    native = section("native")
    lines += ["", "## (f) Native libraries", ""]
    for base, ident in native.get("identification", {}).items():
        lines.append(f"- `{base}` ABIs {ident['abis']} sizes "
                     f"{ident['sizes_by_abi']} JNI {ident['jni_exports_union']} "
                     f"-> {ident['identification']}")
    lines.append(f"- Java native declarations: "
                 f"{native.get('java_native_method_count')}, loadLibrary: "
                 f"{list(native.get('load_library_calls', {}))}")
    player = section("player")
    lines += ["", "## (g) Player internals", "",
              f"- Media3 packages: {player.get('media3_packages_present')}",
              f"- defpackage player cluster: "
              f"{player.get('defpackage_player_cluster')}, failover-callback "
              f"classes: {player.get('failover_evidence', {}).get('count')}"]
    for label, rec in player.get("module_evidence", {}).items():
        if rec["files"]:
            lines.append(f"- {label}: {rec['files']} files, e.g. {rec['examples'][:3]}")
    proto = section("protocol_ads_surfaces")
    lines += ["", "## (h) Playlist / update / ads / surfaces", ""]
    ads = proto.get("ads", {})
    lines += [f"- ads clusters: {ads.get('defpackage_clusters')}, "
              f"Mintegral package classes: {ads.get('mintegral_package_classes')}",
              f"- AdMob verdict: {ads.get('admob', {}).get('verdict')} "
              f"(signals {ads.get('admob', {}).get('signals')})",
              f"- playlist cluster: "
              f"{proto.get('playlist_xtream_m3u', {}).get('defpackage_cluster')}, "
              f"update cluster: {proto.get('update_flow', {}).get('defpackage_cluster')}",
              f"- WebView JS-enabled literals: "
              f"{proto.get('webview_cleartext', {}).get('js_enabled_literal_counts')}, "
              f"mixed-content values: "
              f"{proto.get('webview_cleartext', {}).get('mixed_content_mode_values')}, "
              f"cleartext flag: "
              f"{proto.get('webview_cleartext', {}).get('manifest_cleartext_flag')}",
              f"- exported components: "
              f"{[c.get('name') for c in proto.get('exported_components', [])]}"]
    lines.append("")
    return redact_text("\n".join(lines)) + "\n"


def run_section(name, fn, sections):
    try:
        sections[name] = fn()
    except Exception:
        sections[name] = {"error": traceback.format_exc(limit=3)[-1500:]}
        print(f"deep: section {name} failed (recorded, not fatal)",
              file=sys.stderr, flush=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--apk", required=True)
    ap.add_argument("--jadx-dir", default="out/jadx")
    ap.add_argument("--out-dir", default="out/deep")
    ap.add_argument("--jadx-run-json", default="out/deep/jadx-run.json")
    ap.add_argument("--jadx-log", default="out/rea/jadx.log")
    args = ap.parse_args(argv)

    apk_path, jadx_dir, out_dir = Path(args.apk), Path(args.jadx_dir), Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    sections = {}
    scan_holder = {}

    def do_scan():
        asset_names = []
        if apk_path.is_file():
            with zipfile.ZipFile(apk_path) as zf:
                asset_names = [i.filename for i in zf.infolist()
                               if i.filename.startswith("assets/")]
        scan, err = scan_sources(jadx_dir, asset_names)
        scan_holder["scan"] = scan
        return err

    scan_err = None
    try:
        scan_err = do_scan()
    except Exception:
        scan_err = traceback.format_exc(limit=3)[-1500:]
        scan_holder["scan"] = SourceScan()
    scan = scan_holder["scan"]
    if scan_err:
        sections["source_scan"] = {"error": scan_err}

    jadx_run = None
    if Path(args.jadx_run_json).is_file():
        try:
            jadx_run = json.loads(Path(args.jadx_run_json).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            jadx_run = None

    def with_apk(fn):
        def inner():
            if not apk_path.is_file():
                return {"error": f"APK not found: {apk_path}"}
            with zipfile.ZipFile(apk_path) as zf:
                return fn(zf)
        return inner

    run_section("jadx_failure",
                lambda: jadx_failure_section(scan, jadx_run, args.jadx_log),
                sections)
    run_section("defpackage", lambda: defpackage_section(scan), sections)
    run_section("dex", with_apk(lambda zf: dex_census(zf, set(scan.defpackage))),
                sections)
    run_section("assets", with_apk(lambda zf: assets_section(zf, scan)), sections)
    run_section("config_envelope", lambda: envelope_section(scan), sections)
    run_section("native", with_apk(lambda zf: native_section(zf, scan)), sections)
    manifest_holder = {}

    def do_manifest():
        manifest_holder["m"] = manifest_section(jadx_dir)
        return manifest_holder["m"]
    run_section("manifest", do_manifest, sections)
    manifest = manifest_holder.get("m") or {}
    defpackage = sections.get("defpackage") or {}
    if "error" in defpackage:
        defpackage = {"by_subsystem": {}, "representatives": {}}
    run_section("player", lambda: player_section(scan, defpackage), sections)
    run_section("protocol_ads_surfaces",
                lambda: protocol_ads_section(scan, manifest, defpackage),
                sections)

    deep = {
        "apk": str(apk_path),
        "jadx_dir": str(jadx_dir),
        "total_java_files": scan.total_files,
        "sections": sections,
        "section_errors": sorted(
            name for name, sec in sections.items()
            if isinstance(sec, dict) and "error" in sec),
    }
    deep = redact_obj(deep)
    (out_dir / "deep-census.json").write_text(
        json.dumps(deep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (out_dir / "deep-census.md").write_text(render_md(deep), encoding="utf-8")

    mapping = {
        "total_defpackage_classes": len(scan.defpackage),
        "by_subsystem": (sections.get("defpackage") or {}).get("by_subsystem", {}),
        "classes": [scan.defpackage[name] for name in sorted(scan.defpackage)],
    }
    mapping = redact_obj(mapping)
    (out_dir / "defpackage-mapping.json").write_text(
        json.dumps(mapping, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"deep: wrote {out_dir}/deep-census.json/.md + "
          f"defpackage-mapping.json (defpackage={len(scan.defpackage)}, "
          f"section_errors={deep['section_errors']})", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
