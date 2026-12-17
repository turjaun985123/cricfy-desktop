#!/usr/bin/env python3
"""Deep RE round 3 (sources) for the Cricfy TV APK. CI only.

Consumes the APK zip + the JADX tree produced earlier in the job and
writes derived, redacted evidence only:

  <out-dir>/deep3-sources.json    sections below, machine readable
  <out-dir>/deep3-sources.md      human summary of the same

With the default --out-dir (``out``) that is ``out/deep3-sources.json``
+ ``out/deep3-sources.md``.

Sections:
  1. clustering_v2        defpackage subsystem assignment v2: expanded
                          API/string/resource fingerprints + named-package
                          anchors as seeds, label propagation over the
                          extends / type-reference / call-reference graph.
                          Round 2 assigned 855 of 4,272 (3,417 other);
                          this reports the new total, the delta, the
                          subsystem x confidence-tier table and the
                          honest remainder.
  2. config_path          config/catalogue-touching classes (crypto +
                          JSON + network co-occurrence), model schema
                          field names/types, cache/storage shape,
                          cert-binding flow labels, update-check flow
                          and forced-vs-optional evidence.
  3. player_depth         Link-N selection/failover/retry shape, Media3
                          module census, DRM/Widevine presence shape,
                          subtitle/track handling, PiP/overlay wiring,
                          ExternalPlayback intent contract.
  4. ads_webview_network  Mintegral/AdMaven wiring, mediation/consent,
                          JS bridge interfaces, OkHttp interceptor
                          census, TLS pinning presence/absence,
                          cleartext scope, Firebase analytics event
                          names + project identity shape.
  5. screens_inventory    layouts/strings/manifest census, activity/
                          fragment list, drawer/menu labels, settings
                          keys shape, dialog labels, feature-delta hints
                          vs CricDesk (legal features it lacks flagged).

HARD BOUNDARY: structure/shape only. No stream URLs, keys, tokens,
decrypted values, or bypass detail is emitted. Schema field NAMES are
evidence; values are not. SDK hosts may be named; app-backend /
unknown hosts are redacted to shape (label count + TLD). Evidence
strings come from curated marker vocabularies (API names, algorithm
names, protocol field names), safe-shaped identifiers (field/key/event
names), short non-URL UI labels, or counts. A final redaction sweep
(URLs, query/token material, JWTs, UUIDs, IPs, TLS pins, ad-unit ids,
long hex/base64 secrets) runs over every output byte. The redactors
are copied from re/deep.py (segment_pattern / redact_url /
redact_text) with one tightening: redact_url keeps only allowlisted
SDK hostnames, where deep.py kept every hostname.

Robustness: the source scan is a single pass; each section is
isolated -- a failing section records its error and the rest still
write. Exit 0 whenever outputs could be written; only the workflow's
APK hash gate is fatal. Deterministic: sorted iteration everywhere,
synchronous propagation rounds, capped examples/lists.

Stdlib only.
"""

import argparse
import collections
import json
import re
import sys
import traceback
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
MAX_SOURCE_BYTES = 4 * 1024 * 1024
MAX_STRINGS_PER_FILE = 3000
ROUND2_TOTAL = 4272
ROUND2_ASSIGNED = 855
ROUND2_OTHER = 3417

# --------------------------------------------------------------------------
# Redaction (copied from deep.py; redact_url tightened to SDK hosts only)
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
# Round-3 additions: values that must never ride out inside a label.
UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TLS_PIN_RE = re.compile(r"sha256/[A-Za-z0-9+/=]{20,}")
AD_UNIT_RE = re.compile(r"ca-app-pub-\d+[/~][\w-]+")
GOOGLE_APP_ID_RE = re.compile(r"\b1:\d+:android:[0-9a-fA-F]+\b")

SDK_HOST_SUFFIXES = (
    "google.com", "googleapis.com", "gstatic.com",
    "googlesyndication.com", "googleadservices.com", "doubleclick.net",
    "firebaseio.com", "firebase.com", "crashlytics.com",
    "mbridge.com", "mintegral.com", "ad-maven.com", "admaven.com",
    "facebook.com", "fbcdn.net", "unity3d.com", "applovin.com",
    "ironsrc.com", "vungle.com", "amazonaws.com",
)


def is_sdk_host(host):
    if not host:
        return False
    host = host.lower().rstrip(".")
    return any(host == s or host.endswith("." + s) for s in SDK_HOST_SUFFIXES)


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
    # SDK hosts may be named; every other host is shape only.
    host = parts.hostname if is_sdk_host(parts.hostname) else "{host}"
    stripped = parts.path.strip("/")
    first = stripped.split("/", 1)[0] if stripped else ""
    pat = segment_pattern(first)
    suffix = f"/{pat}" if pat else ""
    if stripped and "/" in stripped:
        suffix += "/..."
    return f"{parts.scheme}://{host}{suffix}"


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
    text = UUID_RE.sub("{redacted-uuid}", text)
    text = TLS_PIN_RE.sub("sha256/{redacted-pin}", text)
    text = AD_UNIT_RE.sub("ca-app-pub-{redacted}", text)
    text = GOOGLE_APP_ID_RE.sub("{redacted-google-app-id}", text)
    text = IPV4_RE.sub("{ip}", text)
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
# Safe-shape helpers: names/labels that may be emitted, everything else
# collapses to a pattern/count.
# --------------------------------------------------------------------------

SAFE_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{1,48}$")
SAFE_CAMEL_RE = re.compile(r"^[a-z][a-zA-Z0-9]{1,48}$")
SENSITIVE_WORD_RE = re.compile(
    r"(?i)token|secret|password|passwd|credential|private|auth|cookie|session")


def key_pattern(s):
    if not s:
        return "empty"
    if len(s) > 48 or re.search(r"\d{5,}", s):
        return "long_or_opaque"
    if re.fullmatch(r"[a-z][a-z0-9_]*", s):
        return "snake_case"
    if re.fullmatch(r"[A-Z][A-Z0-9_]*", s):
        return "upper_snake"
    if re.fullmatch(r"[a-z][a-zA-Z0-9]*", s):
        return "camel_case"
    if re.fullmatch(r"[a-z][a-z0-9_.]*", s):
        return "dotted"
    if re.fullmatch(r"[A-Za-z0-9+/=_-]+", s) and len(s) >= 20:
        return "long_or_opaque"
    return "other"


def is_safe_key_name(s):
    """Field/key/event NAMES are evidence; opaque values are not."""
    if not isinstance(s, str) or not (SAFE_KEY_RE.match(s) or SAFE_CAMEL_RE.match(s)):
        return False
    if re.search(r"\d{4,}", s):
        return False
    # Long vowel-less mixed-case strings look like generated ids, not names.
    if len(s) > 20 and "_" not in s and not re.search(r"[aeiou]", s):
        return False
    return True


def shape_name(s):
    return s if is_safe_key_name(s) else f"{{opaque-{key_pattern(s or '')}}}"


def is_safe_ui_string(s):
    """Short, non-URL, human-looking label. Anything else: category only."""
    if not isinstance(s, str) or not (2 <= len(s) <= 48):
        return False
    if "://" in s or "@" in s or "=" in s or SENSITIVE_WORD_RE.search(s):
        return False
    if re.search(r"\d{4,}", s) or re.fullmatch(r"[0-9a-fA-F]+", s):
        return False
    if not re.search(r"[A-Za-z]{2,}", s):
        return False
    # Mostly letters/spaces/common punctuation; reject code-ish strings.
    good = sum(1 for c in s if c.isalpha() or c in " .,'!?()-:&/+%")
    return good / len(s) >= 0.9


def path_shape(p):
    parts = [segment_pattern(seg) for seg in str(p).strip("/").split("/") if seg]
    if len(parts) > 6:
        parts = parts[:6] + ["..."]
    return "/" + "/".join(parts) if parts else "/"


def host_shape(host):
    labels = [x for x in (host or "").lower().split(".") if x]
    if not labels:
        return "{host}"
    tld = labels[-1] if re.fullmatch(r"[a-z]{2,10}", labels[-1]) else "{tld}"
    return "{host:%d-labels.%s}" % (len(labels), tld)


def capped(counter, n=30):
    return dict(counter.most_common(n))


def examples(records, n=8):
    return sorted({r["fqcn"] for r in records})[:n]


# --------------------------------------------------------------------------
# Fingerprint vocabularies (expanded beyond deep.py). Labels are what
# gets emitted; patterns are lowercase substrings matched against
# lowercased source. Weights: 5 near-unique, 3 strong API, 1 weak.
# --------------------------------------------------------------------------

SUBSYSTEM_MARKERS = {
    "player_media3": [
        ("ExoPlayer", "exoplayer", 5), ("media3", "androidx.media3", 5),
        ("HlsMediaSource", "hlsmediasource", 5), ("DashMediaSource", "dashmediasource", 5),
        ("RtspMediaSource", "rtspmediasource", 5),
        ("SmoothStreamingMediaSource", "smoothstreamingmediasource", 5),
        ("ProgressiveMediaSource", "progressivemediasource", 5),
        ("m3u8-mime", "application/x-mpegurl", 4), ("dash-mime", "application/dash+xml", 4),
        ("MediaItem", "mediaitem", 3), ("MediaSource", "mediasource", 3),
        ("TrackSelection", "trackselection", 3),
        ("DefaultTrackSelector", "defaulttrackselector", 4),
        ("DefaultLoadControl", "defaultloadcontrol", 4),
        ("PlayerView", "playerview", 3), ("BandwidthMeter", "bandwidthmeter", 3),
        ("onPlayerError", "onplayererror", 3), ("PlaybackException", "playbackexception", 3),
        ("SubtitleView", "subtitleview", 3), ("MediaSession", "mediasession", 3),
        ("enterPictureInPictureMode", "enterpictureinpicturemode", 4),
        ("PictureInPictureParams", "pictureinpictureparams", 4),
        ("DrmSessionManager", "drmsessionmanager", 3),
        ("setPlaybackSpeed", "setplaybackspeed", 2), ("resize-mode", "resizemode", 2),
        ("buffering-state", "state_buffering", 2), ("repeat-mode", "repeat_mode", 2),
        ("video/avc", "video/avc", 2), ("audio/mp4a", "audio/mp4a", 2),
        ("seekTo", "seekto(", 1), ("track-group", "trackgroup", 2),
        ("CueGroup", "cuegroup", 3), ("TextRenderer", "textrenderer", 3),
    ],
    "ads_mintegral": [
        ("mbridge", "mbridge", 5), ("mintegral", "mintegral", 5),
        ("MBridgeSDK", "mbridgesdk", 5), ("reward-video", "rewardvideo", 2),
        ("MBRewardVideo", "mbrewardvideo", 4), ("MBInterstitial", "mbinterstitial", 4),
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
    ],
    "ads_other_mediation": [
        ("ironsource", "ironsource", 4), ("applovin", "applovin", 4),
        ("unity-ads", "unityads", 4), ("vungle", "vungle", 4),
        ("audience-network", "audiencenetwork", 4), ("mediation", "mediation", 2),
        ("consent-manager", "consentmanager", 3), ("ump-consent", "usermessagingplatform", 4),
        ("interstitial", "interstitial", 1), ("rewarded", "rewarded", 1),
    ],
    "network_okhttp_retrofit": [
        ("okhttp3", "okhttp3", 5), ("OkHttp", "okhttp", 4),
        ("retrofit2", "retrofit2", 5), ("Retrofit", "retrofit", 4),
        ("CertificatePinner", "certificatepinner", 5),
        ("HttpLoggingInterceptor", "httplogginginterceptor", 4),
        ("HttpURLConnection", "httpurlconnection", 4), ("Cronet", "cronet", 4),
        ("Interceptor", "interceptor", 2), ("RequestBody", "requestbody", 3),
        ("ResponseBody", "responsebody", 3), ("addInterceptor", "addinterceptor", 3),
        ("user-agent-header", "user-agent", 2), ("Socket", "java.net.socket", 3),
        ("SSLSocketFactory", "sslsocketfactory", 3),
        ("HostnameVerifier", "hostnameverifier", 3), ("TrustManager", "trustmanager", 2),
        ("URLConnection", "urlconnection", 3),
    ],
    "image_glide_coil": [
        ("Glide", "glide", 3), ("glide-package", "com.bumptech.glide", 5),
        ("Coil3", "coil3", 4), ("coil-package", "coil.", 3),
        ("ImageLoader", "imageloader", 3), ("Picasso", "picasso", 4),
        ("Fresco", "fresco", 4), ("RequestOptions", "requestoptions", 3),
        ("BitmapFactory", "bitmapfactory", 2), ("DiskCacheStrategy", "diskcachestrategy", 3),
    ],
    "json_serialization": [
        ("Gson", "gson", 3), ("gson-package", "com.google.gson", 5),
        ("Moshi", "moshi", 3), ("JsonClass", "@jsonclass", 4),
        ("kotlinx-serialization", "kotlinx.serialization", 5),
        ("Serializable-annotation", "@serializable", 3), ("SerialName", "@serialname", 4),
        ("JSONObject", "jsonobject", 2), ("JSONArray", "jsonarray", 2),
        ("JsonParser", "jsonparser", 3), ("SerializedName", "@serializedname", 4),
        ("TypeAdapter", "typeadapter", 2),
    ],
    "storage_room_sqlite": [
        ("room-package", "androidx.room", 5), ("RoomDatabase", "roomdatabase", 4),
        ("SQLiteOpenHelper", "sqliteopenhelper", 4), ("SQLiteDatabase", "sqlitedatabase", 3),
        ("Entity-annotation", "@entity", 3), ("Dao-annotation", "@dao", 3),
        ("Query-annotation", "@query", 2), ("SupportSQLite", "supportsqlite", 3),
        ("ContentValues", "contentvalues", 1),
    ],
    "storage_datastore_prefs": [
        ("datastore-package", "androidx.datastore", 5), ("DataStore", "datastore", 3),
        ("ProtoDataStore", "protodatastore", 4),
        ("SharedPreferences", "sharedpreferences", 2),
        ("getSharedPreferences", "getsharedpreferences", 3),
        ("PreferenceManager", "preferencemanager", 3),
    ],
    "workmanager": [
        ("work-package", "androidx.work", 5), ("WorkManager", "workmanager", 4),
        ("WorkRequest", "workrequest", 3), ("ListenableWorker", "listenableworker", 4),
        ("CoroutineWorker", "coroutineworker", 4), ("PeriodicWork", "periodicwork", 3),
        ("OneTimeWork", "onetimework", 3),
    ],
    "firebase_analytics": [
        ("FirebaseAnalytics", "firebaseanalytics", 4),
        ("FirebaseRemoteConfig", "firebaseremoteconfig", 5),
        ("Crashlytics", "crashlytics", 4), ("FirebaseApp", "firebaseapp", 3),
        ("FirebaseMessaging", "firebasemessaging", 4),
        ("datatransport", "datatransport", 3), ("app-measurement", "app-measurement", 3),
        ("logEvent", "logevent(", 2),
    ],
    "webview": [
        ("WebView", "android.webkit.webview", 4), ("WebViewClient", "webviewclient", 4),
        ("WebChromeClient", "webchromeclient", 4),
        ("addJavascriptInterface", "addjavascriptinterface", 4),
        ("JavascriptInterface", "@javascriptinterface", 4),
        ("shouldOverrideUrlLoading", "shouldoverrideurlloading", 3),
        ("setJavaScriptEnabled", "setjavascriptenabled", 3),
        ("loadUrl", "loadurl(", 2), ("CustomTabs", "customtabs", 3),
        ("evaluateJavascript", "evaluatejavascript", 3),
    ],
    "crypto_config": [
        ("Cipher", "javax.crypto.cipher", 4), ("MessageDigest", "messagedigest", 3),
        ("KeyFactory", "keyfactory", 3), ("X509EncodedKeySpec", "x509encodedkeyspec", 5),
        ("SecretKeySpec", "secretkeyspec", 4), ("IvParameterSpec", "ivparameterspec", 4),
        ("SHA256withRSA", "sha256withrsa", 5), ("AES-mode", "aes/", 4),
        ("RSA-mode", "rsa/", 4), ("Hmac", "hmacsha", 4),
        ("Mac", "javax.crypto.mac", 3), ("SecureRandom", "securerandom", 2),
        ("getSigningInfo", "signinginfo", 3), ("Signature-verify", ".verify(", 2),
        ("Base64", "android.util.base64", 2), ("GZIP", "gzipinputstream", 2),
    ],
    "update_installer": [
        ("canRequestPackageInstalls", "canrequestpackageinstalls", 5),
        ("package-archive-mime", "application/vnd.android.package-archive", 5),
        ("update_download_url-key", "update_download_url", 5),
        ("PackageInstaller", "packageinstaller", 4),
        ("install-packages-permission", "request_install_packages", 4),
        ("apk-suffix", ".apk\"", 2), ("FileProvider-uri", "geturiforfile", 2),
        ("DownloadManager", "downloadmanager", 2), ("versionCode", "versioncode", 1),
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
    "kotlin_lifecycle": [
        ("coroutines", "kotlinx.coroutines", 4), ("ViewModel", "viewmodel", 3),
        ("LiveData", "livedata", 3), ("lifecycleScope", "lifecyclescope", 3),
        ("StateFlow", "stateflow", 3), ("suspend-marker", "continuation", 1),
    ],
    "ui": [
        ("Fragment", "androidx.fragment", 3), ("RecyclerView", "recyclerview", 3),
        ("ViewHolder", "viewholder", 3), ("LayoutInflater", "layoutinflater", 2),
        ("onCreateView", "oncreateview", 3), ("setContentView", "setcontentview", 2),
        ("AppCompatActivity", "appcompatactivity", 3), ("DialogFragment", "dialogfragment", 3),
        ("ViewPager", "viewpager", 2), ("BottomSheet", "bottomsheet", 2),
        ("ConstraintLayout", "constraintlayout", 2), ("DrawerLayout", "drawerlayout", 3),
        ("TabLayout", "tablayout", 2), ("Toolbar", "toolbar", 1),
        ("findViewById", "findviewbyid", 1), ("onBindViewHolder", "onbindviewholder", 3),
        ("R.layout", "r.layout.", 2),
    ],
}

SUBSYSTEM_PRIORITY = [
    "ads_mintegral", "ads_admaven", "ads_admob", "playlist_xtream_m3u",
    "update_installer", "crypto_config", "player_media3", "webview",
    "firebase_analytics", "workmanager", "storage_room_sqlite",
    "ads_other_mediation", "network_okhttp_retrofit", "image_glide_coil",
    "storage_datastore_prefs", "json_serialization", "kotlin_lifecycle", "ui",
]
ASSIGN_THRESHOLD = 3

# Named-package anchors: import/supertype prefix -> subsystem. A class
# referencing e.g. androidx.media3.* is anchored to the player even if
# its own fingerprint strings are thin.
ANCHOR_PREFIXES = [
    ("androidx.media3", "player_media3"),
    ("com.google.android.exoplayer", "player_media3"),
    ("com.mbridge", "ads_mintegral"), ("com.mintegral", "ads_mintegral"),
    ("com.google.android.gms.ads", "ads_admob"),
    ("okhttp3", "network_okhttp_retrofit"), ("retrofit2", "network_okhttp_retrofit"),
    ("com.squareup.okhttp", "network_okhttp_retrofit"),
    ("com.bumptech.glide", "image_glide_coil"), ("coil3", "image_glide_coil"),
    ("coil", "image_glide_coil"), ("com.squareup.picasso", "image_glide_coil"),
    ("com.google.gson", "json_serialization"),
    ("com.squareup.moshi", "json_serialization"),
    ("kotlinx.serialization", "json_serialization"),
    ("androidx.room", "storage_room_sqlite"),
    ("android.database.sqlite", "storage_room_sqlite"),
    ("androidx.work", "workmanager"),
    ("com.google.firebase", "firebase_analytics"),
    ("com.google.android.gms.measurement", "firebase_analytics"),
    ("android.webkit", "webview"), ("androidx.browser", "webview"),
    ("javax.crypto", "crypto_config"), ("java.security", "crypto_config"),
    ("androidx.datastore", "storage_datastore_prefs"),
    ("android.content.SharedPreferences", "storage_datastore_prefs"),
    ("kotlinx.coroutines", "kotlin_lifecycle"),
    ("androidx.lifecycle", "kotlin_lifecycle"),
    ("androidx.fragment", "ui"), ("androidx.recyclerview", "ui"),
    ("androidx.appcompat", "ui"), ("com.google.android.material", "ui"),
    ("android.app.DownloadManager", "update_installer"),
]


def anchor_for(fqcn):
    for prefix, subsystem in ANCHOR_PREFIXES:
        if fqcn == prefix or fqcn.startswith(prefix + "."):
            return subsystem
    return None


# Evidence vocabularies for sections 2-5: section -> label -> pattern.
EVIDENCE_MARKERS = {
    "player": {
        "hls": "hlsmediasource", "dash": "dashmediasource",
        "rtsp": "rtspmediasource", "smoothstreaming": "smoothstreaming",
        "progressive": "progressivemediasource",
        "default_data_source": "defaultdatasource",
        "okhttp_data_source": "okhttpdatasource",
        "cronet_data_source": "cronetdatasource",
        "cache_data_source": "cachedatasource",
        "load_control": "loadcontrol", "bandwidth_meter": "bandwidthmeter",
        "media_session": "mediasession", "player_view": "playerview",
        "playback_speed": "setplaybackspeed", "resize_mode": "resizemode",
        "audio_focus": "requestaudiofocus", "wake_mode": "setwakemode",
        "repeat_mode": "setrepeatmode", "shuffle": "setshufflemodeenabled",
        "on_player_error": "onplayererror",
        "on_playback_state_changed": "onplaybackstatechanged",
        "prepare_call": ".prepare(", "set_media_item": "setmediaitem",
        "set_media_source": "setmediasource",
    },
    "drm_subtitle_track": {
        "drm_session_manager": "drmsessionmanager",
        "media_drm": "mediadrm", "widevine_name": "widevine",
        "playready_name": "playready", "clearkey_name": "clearkey",
        "drm_callback": "drmcallback", "licence_word": "licenseurl",
        "key_request_property": "setkeyrequestproperty",
        "subtitle_view": "subtitleview", "webvtt": "webvtt",
        "ttml": "ttml", "ssa_subtitles": "text/x-ssa",
        "subrip": "application/x-subrip", "cue": "cuegroup",
        "text_renderer": "textrenderer", "track_selector": "trackselector",
        "track_selection_parameters": "trackselectionparameters",
        "max_video_size": "setmaxvideosize", "max_video_bitrate": "setmaxvideobitrate",
        "preferred_audio_language": "setpreferredaudiolanguage",
        "preferred_text_language": "setpreferredtextlanguage",
        "renderer_capabilities": "renderercapabilities",
    },
    "pip_overlay": {
        "pip_enter": "enterpictureinpicturemode",
        "pip_params": "pictureinpictureparams",
        "pip_mode_changed": "onpictureinpicturemodechanged",
        "overlay_window_type": "type_application_overlay",
        "overlay_permission": "system_alert_window",
        "can_draw_overlays": "candraw",
        "window_manager_add_view": "addview(",
        "foreground_service": "startforeground",
    },
    "playlist": {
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
    },
    "update": {
        "can_request_installs": "canrequestpackageinstalls",
        "package_archive_mime": "application/vnd.android.package-archive",
        "install_package_action": "install_package",
        "file_provider_uri": "geturiforfile",
        "download_manager": "downloadmanager",
        "update_download_url_key": "update_download_url",
        "update_auto_download_key": "update_auto_download",
        "apk_suffix_literal": ".apk\"", "version_code": "versioncode",
        "version_name": "versionname",
        "signer_digest_compare": "messagedigest.isequal",
        "set_cancelable": "setcancelable",
        "set_canceled_on_touch_outside": "setcanceledontouchoutside",
    },
    "webview": {
        "webview": "android.webkit.webview",
        "js_enabled_call": "setjavascriptenabled",
        "mixed_content_mode": "setmixedcontentmode",
        "dom_storage": "setdomstorageenabled",
        "file_access": "setallowfileaccess",
        "universal_file_access": "setallowuniversalaccessfromfileurls",
        "js_interface": "addjavascriptinterface",
        "javascript_interface_annotation": "@javascriptinterface",
        "load_url": "loadurl(", "load_data": "loaddata",
        "should_override": "shouldoverrideurlloading",
        "should_intercept_request": "shouldinterceptrequest",
        "evaluate_javascript": "evaluatejavascript",
        "custom_tabs": "customtabs",
        "cleartext_manifest_flag": "usescleartexttraffic",
        "network_security_config_attr": "networksecurityconfig",
    },
    "ads": {
        "mintegral_package": "com.mbridge", "admaven_name": "admaven",
        "admob_package": "com.google.android.gms.ads",
        "mobile_ads_init": "mobileads.initialize",
        "interstitial_load": "interstitialad.load",
        "rewarded_load": "rewardedad.load",
        "ad_loader": "adloader", "ad_view": "adview",
        "ad_unit_prefix_shape": "ca-app-pub-",
        "start_ad_key": "start_ad", "support_ad_key": "support_ad",
        "ad_free_window_shape": "ad_free",
        "mbridge_sdk_init": "mbridgesdk", "reward_video": "rewardvideo",
        "splash_ad": "splashad", "banner_ad": "bannerad",
        "native_ad": "nativead", "placement_word": "placement",
    },
    "consent_mediation": {
        "mediation": "mediation", "consent_manager": "consentmanager",
        "user_messaging_platform": "usermessagingplatform",
        "gdpr_word": "gdpr", "ccpa_word": "ccpa",
        "consent_information": "consentinformation",
        "adapter_word": "adapter",
    },
    "network_tls": {
        "okhttp_client": "okhttpclient", "retrofit": "retrofit",
        "certificate_pinner": "certificatepinner",
        "pin_literal_shape": "sha256/",
        "hostname_verifier": "hostnameverifier",
        "trust_manager": "trustmanager",
        "ssl_socket_factory": "sslsocketfactory",
        "x509_trust_manager": "x509trustmanager",
        "add_interceptor": "addinterceptor",
        "add_network_interceptor": "addnetworkinterceptor",
        "http_logging_interceptor": "httplogginginterceptor",
        "cronet": "cronet", "http_url_connection": "httpurlconnection",
        "connect_timeout": "connecttimeout", "read_timeout": "readtimeout",
    },
    "firebase": {
        "firebase_analytics": "firebaseanalytics",
        "remote_config": "firebaseremoteconfig",
        "crashlytics": "crashlytics", "firebase_app": "firebaseapp",
        "firebase_messaging": "firebasemessaging",
        "log_event": "logevent(", "set_user_property": "setuserproperty",
        "set_user_id": "setuserid", "remote_config_fetch": "fetchandactivate",
        "crashlytics_custom_key": "setcustomkey",
        "google_services_name": "google-services",
        "google_app_id_name": "google_app_id",
    },
    "storage_work_image_json": {
        "room_database": "roomdatabase", "sqlite_open_helper": "sqliteopenhelper",
        "datastore": "datastore", "shared_preferences": "sharedpreferences",
        "work_manager": "workmanager", "listenable_worker": "listenableworker",
        "glide": "glide", "coil": "coil3", "gson": "gson", "moshi": "moshi",
        "kotlinx_serialization": "kotlinx.serialization",
    },
}

# Coarse per-class flags for section queries: flag -> any-of patterns.
FLAGS = {
    "crypto": ("javax.crypto", "messagedigest", "cipher", "secretkeyspec",
               "keyfactory", "hmacsha", "aes/", "rsa/"),
    "json": ("jsonobject", "jsonarray", "gson", "moshi", "kotlinx.serialization"),
    "network": ("okhttp", "retrofit", "httpurlconnection", "urlconnection",
                "cronet"),
    "config_word": ("config",),
    "catalogue_word": ("catalog", "channel", "event", "fixture", "match"),
    "player": ("exoplayer", "androidx.media3", "mediaitem", "mediasource"),
    "player_callback": ("onplayererror", "onplaybackstatechanged",
                        "onisplayingchanged"),
    "link_word": ("link",),
    "retry_word": ("retry", "backoff", "failover"),
    "cert_binding": ("signinginfo", "getsignatures", "getpackageinfo"),
    "signature_verify": (".verify(",),
    "update": ("update", "versioncode", "canrequestpackageinstalls",
               "packageinstaller"),
    "dialog": ("alertdialog", "dialogfragment", "setcancelable"),
    "webview": ("webview",),
    "mintegral": ("mbridge", "mintegral"),
    "admaven": ("admaven", "ad-maven"),
    "firebase": ("firebase", "crashlytics"),
    "settings_word": ("settings", "preference"),
    "notification_word": ("notification",),
    "external_playback": ("externalplayback",),
}


# --------------------------------------------------------------------------
# Single pass over decompiled sources
# --------------------------------------------------------------------------

IMPORT_RE = re.compile(r"^import\s+(?:static\s+)?([\w.]+);", re.M)
DECL_RE = re.compile(
    r"\b(class|interface|enum)\s+(\w+)(?:\s*<[^>{}]*>)?"
    r"(?:\s+extends\s+([\w.]+)(?:\s*<[^>{}]*>)?)?"
    r"(?:\s+implements\s+([^{]+?))?\s*\{")
# JADX indents top-level class members by exactly 4 spaces; locals sit
# deeper. Field/method shape extraction relies on that (inner-class
# members at 8 spaces are missed -- noted in the method notes).
FIELD_RE = re.compile(
    r"^    (?:(?:public|private|protected|static|final|volatile|transient)\s+)+"
    r"([\w.]+(?:\s*<[^;{}()]*>)?(?:\[\])?)\s+(\w+)\s*(?:=|;)", re.M)
METHOD_RE = re.compile(
    r"^    (?:@\w+(?:\([^)]*\))?\s*)*"
    r"(?:(?:public|private|protected|static|final|abstract|synchronized|native|default)\s+)*"
    r"([\w.<>\[\]]+)\s+(\w+)\s*\(([^)]*)\)\s*(?:throws [\w., ]+)?\{", re.M)
ANNOTATION_RE = re.compile(r"@(\w+)")
STRING_RE = re.compile(r'"((?:\\.|[^"\\])*)"')
R_REF_RE = re.compile(
    r"\bR\.(layout|string|id|drawable|menu|array|color|dimen|style|attr|"
    r"raw|xml|plurals|bool|integer|anim|mipmap)\.(\w+)")
DEF_PACKAGE_REF_RE = re.compile(r"\bdefpackage\.(\w+)")
NEW_RE = re.compile(r"\bnew\s+(\w+)\s*[<(]")
STATIC_CALL_RE = re.compile(r"\b(\w+)\.(\w+)\s*\(")
CLASS_LIT_RE = re.compile(r"\b(\w+)\.class\b")
INSTANCEOF_RE = re.compile(r"\binstanceof\s+(\w+)")
CAST_RE = re.compile(r"\(\s*([A-Za-z_]\w*)\s*\)\s*[A-Za-z_(]")
JSON_FIELD_RE = re.compile(
    r"\.(?:getString|getJSONObject|getJSONArray|optString|optJSONObject|"
    r"optJSONArray|getInt|optInt|getBoolean|optBoolean|getLong|optLong|has)"
    r"\s*\(\s*\"([a-z][a-z0-9_]{1,48})\"")
SERIALIZED_NAME_RE = re.compile(
    r"@(?:SerializedName|Json|SerialName)\s*\(\s*(?:name\s*=\s*)?"
    r"\"([a-z][a-z0-9_]{1,48})\"")
GET_INSTANCE_RE = re.compile(
    r"\b(Cipher|Signature|MessageDigest|Mac|KeyFactory|KeyGenerator|"
    r"SecretKeyFactory|KeyPairGenerator)\.getInstance\s*\(\s*"
    r"(?:\"([A-Za-z0-9/+.\-]{2,48})\")?")
ALGO_TOKEN_RE = re.compile(r"(?i)AES|RSA|SHA|Hmac|DES|ChaCha|PBKDF|ECDSA|DSA|MD5")
PREF_FILE_RE = re.compile(
    r"getSharedPreferences\s*\(\s*\"([^\"]{1,80})\"")
PREF_KEY_RE = re.compile(
    r"\.(?:getString|getInt|getLong|getBoolean|getFloat|getStringSet|"
    r"putString|putInt|putLong|putBoolean|putFloat|putStringSet|"
    r"contains|remove)\s*\(\s*\"([^\"]{1,80})\"")
DATASTORE_NAME_RE = re.compile(
    r"(?:preferencesDataStore|dataStore)\s*\(\s*(?:name\s*=\s*)?\"([^\"]{1,80})\"")
ROOM_TABLE_RE = re.compile(r"@Entity\s*\([^)]*tableName\s*=\s*\"([^\"]{1,80})\"")
ROOM_QUERY_RE = re.compile(r"@Query\s*\(\s*\"([^\"]{1,300})\"")
SQLITE_DB_RE = re.compile(
    r"(?:openOrCreateDatabase|getWritableDatabase|SQLiteOpenHelper)\s*\("
    r"[^)]*?\"([^\"]{1,80})\"")
FILE_PATH_RE = re.compile(
    r"(?:getFilesDir|getCacheDir|getExternalFilesDir|getExternalCacheDir)"
    r"\s*\(\s*\)\s*(?:,\s*\"([^\"]{1,120})\")?")
NEW_FILE_RE = re.compile(r"new\s+File\s*\([^,)]*,\s*\"([^\"]{1,120})\"")
HEADER_CALL_RE = re.compile(
    r"\.(?:addHeader|header|setRequestProperty|addRequestProperty)\s*\(\s*"
    r"\"([A-Za-z][A-Za-z0-9-]{1,40})\"")
KNOWN_HEADERS = {
    "user-agent", "referer", "referrer", "origin", "cookie",
    "authorization", "accept", "content-type", "x-requested-with",
    "range", "host", "connection", "accept-encoding", "accept-language",
}
EXTRA_KEY_RE = re.compile(
    r"\.(?:getStringExtra|getIntExtra|getLongExtra|getBooleanExtra|"
    r"getParcelableExtra|getSerializableExtra|hasExtra|putExtra|"
    r"getExtra)\s*\(\s*\"([^\"]{1,80})\"")
RETROFIT_ENDPOINT_RE = re.compile(
    r"@(GET|POST|PUT|DELETE|PATCH|HEAD)\s*\(\s*\"([^\"]{0,200})\"")
RETROFIT_HEADERS_RE = re.compile(r"@Headers\s*\(\s*\{?([^)]*)\)")
JS_BRIDGE_RE = re.compile(
    r"addJavascriptInterface\s*\([^,]+,\s*\"([^\"]{1,80})\"")
JS_METHOD_RE = re.compile(
    r"@JavascriptInterface\s+(?:public\s+)?[\w<>\[\].]+\s+(\w+)\s*\(")
WEBVIEW_SETTING_RE = re.compile(
    r"\b(setJavaScriptEnabled|setDomStorageEnabled|setAllowFileAccess|"
    r"setAllowUniversalAccessFromFileURLs|setAllowFileAccessFromFileURLs|"
    r"setMixedContentMode|setLoadWithOverviewMode|setUseWideViewPort|"
    r"setSupportZoom|setBuiltInZoomControls)\s*\(\s*([\w.]+|\d+)\s*\)")
CANCELABLE_RE = re.compile(
    r"\b(setCancelable|setCanceledOnTouchOutside)\s*\(\s*(true|false)\s*\)")
RETRY_CONST_RE = re.compile(
    r"(?i)\b(\w*(?:retry|backoff|attempt|failover|max_?link|link_?count)\w*)"
    r"\s*=\s*(\d{1,7})\b")
POST_DELAYED_RE = re.compile(r"postDelayed\s*\([^,]+,\s*(\d{1,7})\s*\)")
MAX_HEIGHT_RE = re.compile(
    r"(?:setMaxVideoSize|maxHeight|video_setting|forceLowQuality|"
    r"setMaxVideoBitrate)\D{0,30}?(\d{3,5})\b")
FIREBASE_EVENT_RE = re.compile(
    r"\.logEvent\s*\(\s*(?:\"([^\"]{1,80})\"|[\w.]*Event\.(\w+))")
USER_PROPERTY_RE = re.compile(r"\.setUserProperty\s*\(\s*\"([^\"]{1,80})\"")
REMOTE_CONFIG_KEY_RE = re.compile(
    r"(?:getString|getBoolean|getLong|getDouble|getValue)\s*\(\s*"
    r"\"([a-z][a-z0-9_]{1,48})\"")
CRASH_KEY_RE = re.compile(r"\.setCustomKey\s*\(\s*\"([^\"]{1,80})\"")
DIALOG_TITLE_REF_RE = re.compile(
    r"\.(?:setTitle|setMessage)\s*\(\s*R\.string\.(\w+)")
DIALOG_TITLE_LIT_RE = re.compile(
    r"\.(?:setTitle|setMessage)\s*\(\s*\"([^\"]{1,80})\"")
VERSION_COMPARE_RE = re.compile(
    r"(?i)\b(\w*version\w*)\s*(<|>|<=|>=|==|!=)\s*(\w+|\d+)")
INTENT_ACTION_RE = re.compile(r"^(android\.(?:intent|settings|provider)\.[\w.]+)$")
SCHEME_RE = re.compile(r"^([a-z][a-z0-9+.-]{1,20})://")
MIME_RE = re.compile(
    r"^(?:application|video|audio|image|text|multipart)/[\w.+-]+$")


def categorize_string(s):
    """Category label for a string literal; the literal itself is only
    ever emitted when it passes is_safe_ui_string / is_safe_key_name."""
    if not s:
        return "empty"
    if "://" in s:
        return "url_shape"
    if s.startswith("#EXT"):
        return "m3u_directive"
    if MIME_RE.match(s):
        return "mime_type"
    if s.lower() in KNOWN_HEADERS or re.fullmatch(r"X-[A-Za-z0-9-]{2,40}", s):
        return "header_name"
    if INTENT_ACTION_RE.match(s):
        return "intent_action"
    if re.match(r"(?i)^(SELECT|INSERT|UPDATE|DELETE|CREATE TABLE)\b", s):
        return "sql_shape"
    if re.fullmatch(r"(?:[a-z][a-z0-9]*\.){2,}[a-z][a-z0-9]*", s):
        return "package_name"
    if ALGO_TOKEN_RE.search(s) and len(s) <= 48 and " " not in s:
        return "algorithm_name"
    if "%s" in s or "%d" in s or "%1$" in s:
        return "format_string"
    if "/" in s and ("." in s.rsplit("/", 1)[-1] or s.startswith("/")):
        return "file_path_shape"
    if len(s) >= 32 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", s):
        return "long_opaque"
    if re.fullmatch(r"\d+", s):
        return "numeric"
    if is_safe_key_name(s):
        return "identifier_like"
    if is_safe_ui_string(s):
        return "ui_text_like"
    return "other"


def classify_fingerprint(scores):
    """Round-2-style classification. Returns (subsystem, confidence)."""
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


class SourceScan:
    def __init__(self):
        self.total_files = 0
        self.truncated_files = 0
        self.read_errors = 0
        self.package_counts = collections.Counter()
        self.records = []               # every .java file, dict per class
        self.defpackage = {}            # simple name -> record
        self.evidence = {
            sec: {label: {"files": 0, "defpackage_files": 0, "examples": []}
                  for label in markers}
            for sec, markers in EVIDENCE_MARKERS.items()
        }

    def evidence_hit(self, section, label, record):
        rec = self.evidence[section][label]
        rec["files"] += 1
        if record["package"].startswith("defpackage"):
            rec["defpackage_files"] += 1
        if len(rec["examples"]) < 6:
            rec["examples"].append(record["fqcn"])


def _type_refs(type_text, defpackage_names):
    """Defpackage names appearing inside a type expression (generics too)."""
    return {t for t in re.findall(r"\b(\w+)\b", type_text)
            if t in defpackage_names}


def scan_sources(jadx_dir):
    scan = SourceScan()
    sources = jadx_dir / "sources"
    if not sources.is_dir():
        return scan, "jadx sources dir missing"
    paths = sorted(sources.rglob("*.java"))
    # Known defpackage simple names first, so bare same-package
    # references (the common R8 shape) can be recognised in one pass.
    defpackage_names = set()
    for path in paths:
        rel = path.relative_to(sources)
        if rel.parts and rel.parts[0] == "defpackage":
            defpackage_names.add(path.stem)

    for path in paths:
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
            scan.read_errors += 1
            continue
        lower = text.lower()
        is_defpackage = package == "defpackage" or package.startswith("defpackage.")

        record = {
            "fqcn": fqcn, "package": package, "name": name,
            "size_bytes": size, "lines": text.count("\n") + 1,
            "imports": [], "decl_kinds": [], "supertypes": [],
            "fields": [], "methods": [], "annotations": {},
            "scores": {}, "marker_labels": {}, "anchors": {},
            "anchor_labels": [], "refs": {}, "ref_kinds": {},
            "string_categories": {}, "string_total": 0,
            "safe_ui_strings": {}, "r_refs": {}, "json_fields": {},
            "flags": [], "evidence_labels": [], "extracts": {},
        }
        extracts = record["extracts"]

        imports = IMPORT_RE.findall(text)
        record["imports"] = imports[:80]
        anchors = collections.Counter()
        anchor_labels = []
        for imp in imports:
            sub = anchor_for(imp)
            if sub:
                anchors[sub] += 2
                anchor_labels.append(imp.rsplit(".", 1)[0])

        # Declarations: extends (strong) / implements (strong) edges.
        ref_weights = {}
        ref_kinds = collections.Counter()

        def add_ref(target, weight, kind):
            if target == name or target not in defpackage_names:
                return
            if weight > ref_weights.get(target, 0):
                ref_weights[target] = weight
            ref_kinds[kind] += 1

        for kind, decl_name, extends, implements in DECL_RE.findall(text):
            record["decl_kinds"].append(kind)
            supers = []
            if extends:
                supers.append(extends)
            if implements:
                supers += [p.strip().split("<")[0].strip()
                           for p in implements.split(",") if p.strip()]
            for sup in supers:
                record["supertypes"].append(sup)
                simple = sup.rsplit(".", 1)[-1]
                if "." in sup:
                    sub = anchor_for(sup)
                    if sub:
                        anchors[sub] += 4
                        anchor_labels.append(sup)
                add_ref(simple, 3.0, "extends_implements")

        # Fields / methods (4-space indent shape) + type-reference edges.
        fields = []
        for ftype, fname in FIELD_RE.findall(text)[:120]:
            fields.append({"name": fname, "type": ftype.strip()})
            for target in _type_refs(ftype, defpackage_names):
                add_ref(target, 1.5, "field_type")
        record["fields"] = fields
        methods = []
        for rtype, mname, params in METHOD_RE.findall(text)[:160]:
            if mname in ("if", "for", "while", "switch", "catch", "return"):
                continue
            methods.append(mname)
            for target in _type_refs(rtype, defpackage_names):
                add_ref(target, 1.5, "return_type")
            for param in params.split(","):
                param = param.strip()
                if param:
                    ptype = param.rsplit(" ", 1)[0] if " " in param else param
                    for target in _type_refs(ptype, defpackage_names):
                        add_ref(target, 1.5, "param_type")
        record["methods"] = methods
        record["annotations"] = capped(collections.Counter(
            ANNOTATION_RE.findall(text)), 40)

        # Weak references: construction, static calls, class literals,
        # instanceof, casts, explicit defpackage.X mentions.
        for target in NEW_RE.findall(text):
            add_ref(target, 0.7, "new_instance")
        for target, _method in STATIC_CALL_RE.findall(text):
            add_ref(target, 0.7, "static_call")
        for target in CLASS_LIT_RE.findall(text):
            add_ref(target, 0.7, "class_literal")
        for target in INSTANCEOF_RE.findall(text):
            add_ref(target, 1.5, "instanceof")
        for target in CAST_RE.findall(text):
            add_ref(target, 1.0, "cast")
        for target in DEF_PACKAGE_REF_RE.findall(text):
            add_ref(target, 1.0, "qualified_ref")
        record["refs"] = ref_weights
        record["ref_kinds"] = dict(ref_kinds)
        record["anchors"] = dict(anchors)
        record["anchor_labels"] = sorted(set(anchor_labels))[:12]

        # Fingerprint scores (defpackage only, as in round 2).
        if is_defpackage:
            scores, hit_labels = {}, {}
            for subsystem, markers in SUBSYSTEM_MARKERS.items():
                total, labels = 0, []
                for label, pattern, weight in markers:
                    if pattern in lower:
                        total += weight
                        labels.append(label)
                if total:
                    scores[subsystem] = total
                    hit_labels[subsystem] = labels
            record["scores"] = scores
            record["marker_labels"] = hit_labels

        record["flags"] = [flag for flag, pats in FLAGS.items()
                           if any(p in lower for p in pats)]
        for section, markers in EVIDENCE_MARKERS.items():
            for label, pattern in markers.items():
                if pattern in lower:
                    scan.evidence_hit(section, label, record)
                    record["evidence_labels"].append(f"{section}:{label}")

        # String literals: categories + safe labels + host/scheme shape.
        strings = STRING_RE.findall(text)[:MAX_STRINGS_PER_FILE]
        record["string_total"] = len(strings)
        cats = collections.Counter()
        safe_ui = collections.Counter()
        sdk_hosts = collections.Counter()
        unknown_hosts = collections.Counter()
        schemes = collections.Counter()
        header_names = collections.Counter()
        for s in strings:
            cats[categorize_string(s)] += 1
            if is_safe_ui_string(s):
                safe_ui[s] += 1
            if s.lower() in KNOWN_HEADERS:
                header_names[s] += 1
            m = SCHEME_RE.match(s)
            if m:
                schemes[m.group(1)] += 1
                try:
                    host = urlsplit(s).hostname
                except ValueError:
                    host = None
                if host:
                    if is_sdk_host(host):
                        sdk_hosts[host.lower()] += 1
                    else:
                        unknown_hosts[host_shape(host)] += 1
        record["string_categories"] = dict(cats)
        record["safe_ui_strings"] = capped(safe_ui, 40)
        if sdk_hosts:
            extracts["sdk_hosts"] = dict(sdk_hosts)
        if unknown_hosts:
            extracts["unknown_host_shapes"] = dict(unknown_hosts)
        if schemes:
            extracts["url_schemes"] = dict(schemes)

        r_refs = collections.defaultdict(collections.Counter)
        for kind, rname in R_REF_RE.findall(text):
            r_refs[kind][rname] += 1
        record["r_refs"] = {k: capped(v, 60) for k, v in r_refs.items()}
        record["json_fields"] = capped(collections.Counter(
            JSON_FIELD_RE.findall(text)), 80)
        serialized = sorted(set(SERIALIZED_NAME_RE.findall(text)))
        if serialized:
            extracts["serialized_field_names"] = serialized[:80]

        # Trigger-gated shape extracts (names/patterns/counts only).
        if "getinstance" in lower:
            algos = collections.Counter()
            for kind, algo in GET_INSTANCE_RE.findall(text):
                if algo and ALGO_TOKEN_RE.search(algo):
                    algos[f"{kind}:{algo}"] += 1
            if algos:
                extracts["algorithms"] = dict(algos)
        if "sharedpreferences" in lower or "getsharedpreferences" in lower:
            safe_keys, patterns, opaque = collections.Counter(), collections.Counter(), 0
            for key in PREF_KEY_RE.findall(text):
                patterns[key_pattern(key)] += 1
                if is_safe_key_name(key):
                    safe_keys[key] += 1
                else:
                    opaque += 1
            extracts["shared_prefs"] = {
                "file_names_shape": sorted({shape_name(n)
                                            for n in PREF_FILE_RE.findall(text)})[:20],
                "safe_key_names": capped(safe_keys, 60),
                "key_patterns": dict(patterns), "opaque_key_count": opaque,
            }
        if "datastore" in lower:
            names = sorted({shape_name(n) for n in DATASTORE_NAME_RE.findall(text)})
            if names:
                extracts["datastore_names_shape"] = names[:20]
        if "@entity" in lower or "@query" in lower or "sqlite" in lower:
            queries = []
            for q in ROOM_QUERY_RE.findall(text)[:40]:
                verb = q.strip().split(" ", 1)[0].upper() if q.strip() else ""
                table = re.search(r"(?i)\bFROM\s+(\w+)", q)
                queries.append({"verb": verb,
                                "table_shape": shape_name(table.group(1))
                                if table else None})
            extracts["room_sqlite"] = {
                "table_names_shape": sorted({shape_name(t)
                                             for t in ROOM_TABLE_RE.findall(text)})[:30],
                "dao_queries": queries,
                "db_names_shape": sorted({shape_name(n)
                                          for n in SQLITE_DB_RE.findall(text)})[:20],
            }
        if "getfilesdir" in lower or "getcachedir" in lower or "new file(" in lower:
            paths = [path_shape(p) for p in NEW_FILE_RE.findall(text) if p]
            dirs = [d for d in ("getFilesDir", "getCacheDir",
                                "getExternalFilesDir", "getExternalCacheDir")
                    if d.lower() in lower]
            if paths or dirs:
                extracts["file_storage"] = {
                    "dir_apis": dirs,
                    "relative_path_shapes": sorted(set(paths))[:30],
                }
        if "addheader" in lower or ".header(" in lower or "setrequestproperty" in lower:
            for h in HEADER_CALL_RE.findall(text):
                header_names[h] += 1
        if header_names:
            extracts["header_names"] = capped(header_names, 30)
        if "extra" in lower:
            safe, patterns, opaque = collections.Counter(), collections.Counter(), 0
            for key in EXTRA_KEY_RE.findall(text):
                patterns[key_pattern(key)] += 1
                if is_safe_key_name(key):
                    safe[key] += 1
                else:
                    opaque += 1
            if safe or opaque:
                extracts["intent_extras"] = {
                    "safe_key_names": capped(safe, 60),
                    "key_patterns": dict(patterns), "opaque_key_count": opaque,
                }
        if "retrofit" in lower or "@get" in lower or "@post" in lower:
            endpoints = [{"method": m, "path_shape": path_shape(p)}
                         for m, p in RETROFIT_ENDPOINT_RE.findall(text)[:60]]
            header_block_names = []
            for block in RETROFIT_HEADERS_RE.findall(text):
                for lit in STRING_RE.findall(block):
                    hname = lit.split(":", 1)[0].strip()
                    if re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{1,40}", hname):
                        header_block_names.append(hname)
            if endpoints or header_block_names:
                extracts["retrofit"] = {
                    "endpoints": endpoints,
                    "static_header_names": sorted(set(header_block_names))[:30],
                }
        if "addjavascriptinterface" in lower or "@javascriptinterface" in lower:
            extracts["js_bridge"] = {
                "interface_names": sorted({shape_name(n)
                                           for n in JS_BRIDGE_RE.findall(text)})[:20],
                "bridge_method_names": sorted(set(JS_METHOD_RE.findall(text)))[:60],
            }
        if "webview" in lower:
            settings = collections.Counter(
                f"{k}={v}" for k, v in WEBVIEW_SETTING_RE.findall(text))
            if settings:
                extracts["webview_settings"] = dict(settings)
        if "setcancelable" in lower or "setcanceledontouchoutside" in lower:
            extracts["dialog_cancelable"] = dict(collections.Counter(
                f"{k}={v}" for k, v in CANCELABLE_RE.findall(text)))
        if "retry" in lower or "backoff" in lower or "failover" in lower:
            consts = [{"name": n, "value": int(v)}
                      for n, v in RETRY_CONST_RE.findall(text)[:40]]
            if consts:
                extracts["retry_constants"] = consts
        if "postdelayed" in lower:
            delays = [int(d) for d in POST_DELAYED_RE.findall(text)[:40]]
            if delays:
                extracts["post_delayed_ms"] = sorted(set(delays))
        if "maxvideo" in lower or "video_setting" in lower or "maxheight" in lower:
            heights = [int(h) for h in MAX_HEIGHT_RE.findall(text)[:20]]
            if heights:
                extracts["quality_cap_ints"] = sorted(set(heights))
        if "logevent" in lower or "firebaseanalytics" in lower:
            events = collections.Counter()
            for lit, enum_name in FIREBASE_EVENT_RE.findall(text):
                if enum_name:
                    events[enum_name] += 1
                elif is_safe_key_name(lit):
                    events[lit] += 1
                elif lit:
                    events["{opaque-event-name}"] += 1
            if events:
                extracts["firebase_events"] = capped(events, 60)
        if "setuserproperty" in lower:
            extracts["firebase_user_properties"] = sorted(
                {shape_name(n) for n in USER_PROPERTY_RE.findall(text)})[:40]
        if "firebaseremoteconfig" in lower:
            keys = collections.Counter(REMOTE_CONFIG_KEY_RE.findall(text))
            if keys:
                extracts["remote_config_key_names"] = capped(keys, 60)
        if "setcustomkey" in lower:
            extracts["crashlytics_custom_keys"] = sorted(
                {shape_name(n) for n in CRASH_KEY_RE.findall(text)})[:40]
        if "settitle" in lower or "setmessage" in lower:
            extracts["dialog_titles"] = {
                "string_refs": sorted(set(DIALOG_TITLE_REF_RE.findall(text)))[:40],
                "safe_literals": sorted({s for s in DIALOG_TITLE_LIT_RE.findall(text)
                                         if is_safe_ui_string(s)})[:40],
            }
        if "version" in lower:
            compares = collections.Counter(
                f"{op}" for _lhs, op, _rhs in VERSION_COMPARE_RE.findall(text))
            if compares:
                extracts["version_compare_operators"] = dict(compares)

        scan.records.append(record)
        if is_defpackage:
            scan.defpackage[name] = record
    return scan, None


def records_with_flag(scan, flag):
    return [r for r in scan.records if flag in r["flags"]]


def aggregate_counter(scan, getter, records=None, cap=40):
    total = collections.Counter()
    for r in (records if records is not None else scan.records):
        for key, n in (getter(r) or {}).items():
            total[key] += n
    return capped(total, cap)


# --------------------------------------------------------------------------
# 1. clustering_v2: fingerprint + anchor seeds, label propagation
# --------------------------------------------------------------------------

def clustering_v2(scan):
    """Returns (section_dict, assignments_by_simple_name)."""
    defpackage = scan.defpackage
    assignments = {}   # name -> {subsystem, tier, reason, strength, ...}
    fingerprint = {}   # name -> (subsystem, confidence, best_score)
    for name, rec in defpackage.items():
        sub, conf = classify_fingerprint(rec["scores"])
        best = max(rec["scores"].values()) if rec["scores"] else 0
        fingerprint[name] = (sub, conf, best)

    def top_anchor(rec):
        if not rec["anchors"]:
            return None, 0, 0
        ranked = sorted(rec["anchors"].items(),
                        key=lambda kv: (-kv[1], SUBSYSTEM_PRIORITY.index(kv[0])
                                        if kv[0] in SUBSYSTEM_PRIORITY else 99))
        second = ranked[1][1] if len(ranked) > 1 else 0
        return ranked[0][0], ranked[0][1], ranked[0][1] - second

    seed_reasons = collections.Counter()
    for name in sorted(defpackage):
        rec = defpackage[name]
        sub, conf, best = fingerprint[name]
        anchor_sub, anchor_w, anchor_margin = top_anchor(rec)
        # Broad anchors (ui / lifecycle) need more mass: almost every
        # screen imports them, whatever its real subsystem is.
        anchor_bar = 6 if anchor_sub in ("ui", "kotlin_lifecycle") else 4
        if conf == "high":
            assignments[name] = {"subsystem": sub, "tier": "high",
                                 "reason": "fingerprint-high", "strength": 1.0,
                                 "score": best}
            seed_reasons["fingerprint-high"] += 1
        elif conf == "medium" and anchor_sub == sub and anchor_w >= 2:
            assignments[name] = {"subsystem": sub, "tier": "high",
                                 "reason": "fingerprint-medium+anchor",
                                 "strength": 1.0, "score": best}
            seed_reasons["fingerprint-medium+anchor"] += 1
        elif conf == "medium":
            # Locked: fingerprint stands, propagation may not overwrite.
            assignments[name] = {"subsystem": sub, "tier": "medium",
                                 "reason": "fingerprint-medium",
                                 "strength": 0.9, "score": best}
            seed_reasons["fingerprint-medium(locked)"] += 1
        elif (anchor_sub and anchor_w >= anchor_bar and anchor_margin >= 2
              and (conf in ("none", "below-threshold") or sub == anchor_sub)):
            assignments[name] = {"subsystem": anchor_sub, "tier": "medium",
                                 "reason": "named-package-anchor",
                                 "strength": 0.95, "score": anchor_w}
            seed_reasons["named-package-anchor"] += 1

    # Undirected weighted graph over defpackage classes. Edge weight is
    # the strongest reference kind seen either way: extends/implements
    # 3.0, field/param/return type + instanceof 1.5, cast/qualified
    # 1.0, new/static-call/class-literal 0.7.
    adjacency = {name: {} for name in defpackage}
    edge_kinds = collections.Counter()
    for name, rec in defpackage.items():
        for kind, n in rec["ref_kinds"].items():
            edge_kinds[kind] += n
        for target, weight in rec["refs"].items():
            if target not in adjacency:
                continue
            if weight > adjacency[name].get(target, 0):
                adjacency[name][target] = weight
            if weight > adjacency[target].get(name, 0):
                adjacency[target][name] = weight
    degrees = [len(adjacency[n]) for n in adjacency]
    undirected_edges = sum(degrees) // 2

    propagated_per_iteration = []
    conflicts = 0
    for iteration in range(1, 16):
        new_assignments = {}
        for name in sorted(defpackage):
            if name in assignments:
                continue
            rec = defpackage[name]
            votes = collections.Counter()
            labelled_neighbours = 0
            for neighbour, weight in adjacency[name].items():
                label = assignments.get(neighbour)
                if label:
                    votes[label["subsystem"]] += weight * label["strength"]
                    labelled_neighbours += 1
            if not votes:
                continue
            # Weak priors: named-package anchors and a low fingerprint
            # vote, both capped so graph evidence dominates.
            for sub, w in rec["anchors"].items():
                votes[sub] += min(w, 6) * 0.4
            fp_sub, fp_conf, fp_best = fingerprint[name]
            if fp_conf == "low":
                votes[fp_sub] += fp_best * 0.2
            ranked = sorted(votes.items(),
                            key=lambda kv: (-kv[1],
                                            SUBSYSTEM_PRIORITY.index(kv[0])
                                            if kv[0] in SUBSYSTEM_PRIORITY else 99))
            top_sub, top_vote = ranked[0]
            total_vote = sum(votes.values())
            share = top_vote / total_vote if total_vote else 0
            margin = top_vote - (ranked[1][1] if len(ranked) > 1 else 0)
            if (top_vote >= 2.0 and share >= 0.6
                    and (margin >= 0.5 or share >= 0.8)
                    and (labelled_neighbours >= 2 or top_vote >= 3.0)):
                new_assignments[name] = {
                    "subsystem": top_sub, "tier": "propagated",
                    "reason": f"label-propagation(iteration {iteration})",
                    "strength": 0.75, "score": round(top_vote, 2),
                    "vote_share": round(share, 3),
                    "labelled_neighbours": labelled_neighbours,
                    "iteration": iteration,
                }
                if fp_conf == "low" and fp_sub != top_sub:
                    conflicts += 1
        if not new_assignments:
            break
        assignments.update(new_assignments)  # synchronous round
        propagated_per_iteration.append(len(new_assignments))

    # Remaining fingerprint assignments (low tier) stand as-is.
    for name in sorted(defpackage):
        if name in assignments:
            continue
        sub, conf, best = fingerprint[name]
        if conf in ("low", "medium", "high"):
            assignments[name] = {"subsystem": sub, "tier": conf,
                                 "reason": f"fingerprint-{conf}",
                                 "strength": 0.6, "score": best}
    for name in defpackage:
        if name not in assignments:
            assignments[name] = {"subsystem": "other", "tier": "unassigned",
                                 "reason": "no fingerprint, anchor or graph "
                                           "evidence passed threshold",
                                 "strength": 0.0, "score": 0}

    by_subsystem = collections.Counter(a["subsystem"] for a in assignments.values())
    by_tier = collections.Counter(a["tier"] for a in assignments.values())
    subsystem_x_tier = {}
    for sub in sorted(by_subsystem):
        tiers = collections.Counter(a["tier"] for a in assignments.values()
                                    if a["subsystem"] == sub)
        subsystem_x_tier[sub] = dict(tiers.most_common())
    total = len(defpackage)
    assigned = total - by_subsystem.get("other", 0)

    tier_rank = {"high": 0, "medium": 1, "propagated": 2, "low": 3,
                 "unassigned": 4}
    representatives = {}
    for sub in sorted(by_subsystem):
        if sub == "other":
            continue
        members = [n for n, a in assignments.items() if a["subsystem"] == sub]
        members.sort(key=lambda n: (tier_rank[assignments[n]["tier"]],
                                    -assignments[n]["score"],
                                    -defpackage[n]["size_bytes"], n))
        representatives[sub] = [{
            "class": defpackage[n]["fqcn"],
            "tier": assignments[n]["tier"],
            "reason": assignments[n]["reason"],
            "score": assignments[n]["score"],
            "markers": defpackage[n]["marker_labels"].get(sub, [])[:8],
            "anchors": defpackage[n]["anchor_labels"][:4],
            "size_bytes": defpackage[n]["size_bytes"],
        } for n in members[:12]]

    # String-xref categories + resource refs, aggregated per subsystem.
    string_cats_by_subsystem = {}
    r_refs_by_subsystem = {}
    for sub in sorted(by_subsystem):
        members = [defpackage[n] for n, a in assignments.items()
                   if a["subsystem"] == sub]
        string_cats_by_subsystem[sub] = aggregate_counter(
            scan, lambda r: r["string_categories"], members, cap=12)
        r_refs_by_subsystem[sub] = {
            kind: aggregate_counter(
                scan, lambda r, k=kind: r["r_refs"].get(k, {}), members, cap=15)
            for kind in ("layout", "string", "id")
        }
    global_string_cats = aggregate_counter(
        scan, lambda r: r["string_categories"], list(defpackage.values()), cap=20)
    safe_ui = aggregate_counter(
        scan, lambda r: r["safe_ui_strings"], list(defpackage.values()), cap=80)

    app_wiring = {}
    for rec in sorted(scan.records, key=lambda r: r["fqcn"]):
        if not rec["package"].startswith("app.cricfy"):
            continue
        counts = collections.Counter()
        for target in rec["refs"]:
            counts[assignments.get(target, {}).get("subsystem", "unresolved")] += 1
        if counts:
            app_wiring[rec["fqcn"]] = {
                "defpackage_refs": len(rec["refs"]),
                "by_subsystem": dict(counts.most_common()),
            }

    section = {
        "decompiled_defpackage_classes": total,
        "assigned_total": assigned,
        "unassigned_other": by_subsystem.get("other", 0),
        "round2_baseline": {"total": ROUND2_TOTAL,
                            "assigned": ROUND2_ASSIGNED,
                            "other": ROUND2_OTHER},
        "delta_vs_round2_assigned": assigned - ROUND2_ASSIGNED,
        "delta_note": "vocabulary expanded and graph propagation added, "
                      "so the delta is coverage gained, not a like-for-like "
                      "re-measurement of round 2",
        "by_subsystem": dict(by_subsystem.most_common()),
        "by_tier": dict(by_tier.most_common()),
        "subsystem_x_tier": subsystem_x_tier,
        "seeds": dict(seed_reasons.most_common()),
        "propagated_per_iteration": propagated_per_iteration,
        "propagated_total": by_tier.get("propagated", 0),
        "propagation_overrode_low_fingerprint": conflicts,
        "graph": {
            "nodes": total, "undirected_edges": undirected_edges,
            "reference_kinds_directed": dict(edge_kinds.most_common()),
            "isolated_nodes": sum(1 for d in degrees if d == 0),
            "mean_degree": round(sum(degrees) / len(degrees), 2) if degrees else 0,
            "max_degree": max(degrees) if degrees else 0,
        },
        "representatives": representatives,
        "string_xref_categories_global": global_string_cats,
        "string_xref_categories_by_subsystem": string_cats_by_subsystem,
        "safe_ui_string_labels_top": safe_ui,
        "resource_refs_by_subsystem": r_refs_by_subsystem,
        "app_shell_wiring": app_wiring,
        "honest_remainder": (
            f"{by_subsystem.get('other', 0)} of {total} defpackage classes "
            "remain unassigned: no fingerprint, named-package anchor or "
            "graph neighbourhood passed threshold. Propagated labels are "
            "neighbourhood inference, not recovered architecture; low-tier "
            "labels are single weak fingerprints. Read subsystem sizes as "
            "recognisable library/SDK mass plus graph-adjacent glue, not "
            "as feature-logic boundaries."),
        "method": "expanded weighted substring fingerprints (Media3, "
                  "OkHttp/Retrofit, Glide/Coil, Gson/Moshi/kotlinx, "
                  "Room/SQLite, WorkManager, Firebase, Mintegral, "
                  "AdMaven, WebView, crypto, track/PiP, Xtream/M3U, "
                  "update/installer) + named-package import/supertype "
                  "anchors as seeds (high fingerprint; medium+anchor; "
                  "strong unique anchor); synchronous label propagation "
                  "over extends/implements (3.0), field/param/return type "
                  "(1.5) and new/static-call/class-literal (0.7) edges, "
                  "assigning at vote>=2.0, share>=0.6, capped 15 rounds; "
                  "remaining low fingerprints keep their tier. Bare-name "
                  "reference matching can add weak edges when a variable "
                  "shares an obfuscated class name; context patterns and "
                  "the vote threshold bound that noise.",
    }
    return section, assignments


def subsystem_of(assignments, record):
    if record["package"].startswith("defpackage"):
        return assignments.get(record["name"], {}).get("subsystem", "other")
    return record["package"]


# --------------------------------------------------------------------------
# 2. config_path
# --------------------------------------------------------------------------

def config_path(scan, assignments):
    def has(rec, flag):
        return flag in rec["flags"]

    combos = collections.Counter()
    for rec in scan.records:
        key = "+".join(f for f in ("crypto", "json", "network") if has(rec, f))
        combos[key or "none"] += 1
    candidates = []
    for rec in scan.records:
        score = (2 * has(rec, "crypto") + 2 * has(rec, "json")
                 + 2 * has(rec, "network") + has(rec, "config_word")
                 + has(rec, "catalogue_word") + has(rec, "cert_binding"))
        if score >= 5:
            candidates.append((score, rec))
    candidates.sort(key=lambda t: (-t[0], t[1]["fqcn"]))

    def candidate_row(score, rec):
        return {
            "class": rec["fqcn"], "score": score,
            "subsystem": subsystem_of(assignments, rec),
            "flags": [f for f in ("crypto", "json", "network", "config_word",
                                  "catalogue_word", "cert_binding",
                                  "signature_verify") if has(rec, f)],
            "algorithms": list(rec["extracts"].get("algorithms", {})),
            "json_field_names": list(rec["json_fields"])[:25],
            "header_names": list(rec["extracts"].get("header_names", {}))[:10],
            "sdk_hosts": list(rec["extracts"].get("sdk_hosts", {})),
            "unknown_host_shapes": list(
                rec["extracts"].get("unknown_host_shapes", {})),
        }

    envelope_classes = [r for r in scan.records
                        if "signature" in r["json_fields"]
                        and "data" in r["json_fields"]]
    verify_classes = records_with_flag(scan, "signature_verify")
    cert_classes = records_with_flag(scan, "cert_binding")

    model_like = []
    for rec in scan.records:
        serialized = rec["extracts"].get("serialized_field_names", [])
        if len(rec["fields"]) >= 4 or len(serialized) >= 2 \
                or len(rec["json_fields"]) >= 4:
            model_like.append(rec)
    model_like.sort(key=lambda r: (-(len(r["fields"])
                                     + len(r["extracts"].get(
                                         "serialized_field_names", []))
                                     + len(r["json_fields"])), r["fqcn"]))
    model_schema = [{
        "class": rec["fqcn"],
        "subsystem": subsystem_of(assignments, rec),
        "fields": [{"name": f["name"], "type_shape": f["type"]}
                   for f in rec["fields"][:40]],
        "field_count": len(rec["fields"]),
        "serialized_field_names":
            rec["extracts"].get("serialized_field_names", [])[:40],
        "json_field_names": list(rec["json_fields"])[:40],
    } for rec in model_like[:40]]

    pref_records = [r for r in scan.records if "shared_prefs" in r["extracts"]]
    room_records = [r for r in scan.records if "room_sqlite" in r["extracts"]]
    dao_verbs = collections.Counter()
    dao_tables = collections.Counter()
    for rec in room_records:
        for q in rec["extracts"]["room_sqlite"]["dao_queries"]:
            dao_verbs[q["verb"]] += 1
            if q["table_shape"]:
                dao_tables[q["table_shape"]] += 1
    storage = {
        "shared_prefs_classes": len(pref_records),
        "shared_prefs_file_names_shape": sorted({
            n for r in pref_records
            for n in r["extracts"]["shared_prefs"]["file_names_shape"]})[:30],
        "shared_prefs_safe_key_names_top": aggregate_counter(
            scan, lambda r: r["extracts"].get("shared_prefs", {})
            .get("safe_key_names", {}), pref_records, cap=60),
        "shared_prefs_key_patterns": aggregate_counter(
            scan, lambda r: r["extracts"].get("shared_prefs", {})
            .get("key_patterns", {}), pref_records, cap=10),
        "shared_prefs_opaque_key_count": sum(
            r["extracts"]["shared_prefs"]["opaque_key_count"]
            for r in pref_records),
        "datastore_names_shape": sorted({
            n for r in scan.records
            for n in r["extracts"].get("datastore_names_shape", [])})[:30],
        "room_sqlite_classes": len(room_records),
        "room_table_names_shape": sorted({
            n for r in room_records
            for n in r["extracts"]["room_sqlite"]["table_names_shape"]})[:40],
        "dao_query_verbs": dict(dao_verbs.most_common()),
        "dao_table_shapes": capped(dao_tables, 40),
        "sqlite_db_names_shape": sorted({
            n for r in room_records
            for n in r["extracts"]["room_sqlite"]["db_names_shape"]})[:30],
        "file_dir_apis": aggregate_counter(
            scan, lambda r: {d: 1 for d in r["extracts"]
                             .get("file_storage", {}).get("dir_apis", [])},
            cap=10),
        "file_relative_path_shapes": sorted({
            p for r in scan.records
            for p in r["extracts"].get("file_storage", {})
            .get("relative_path_shapes", [])})[:60],
        "note": "key/file/table NAMES only where safe-shaped; long or "
                "opaque names are counted by pattern, values never read",
    }

    update_records = records_with_flag(scan, "update")
    update_dialog = [r for r in update_records if "dialog" in r["flags"]]
    cancelable_all = aggregate_counter(
        scan, lambda r: r["extracts"].get("dialog_cancelable", {}), cap=10)
    cancelable_update = aggregate_counter(
        scan, lambda r: r["extracts"].get("dialog_cancelable", {}),
        update_records, cap=10)
    forced_evidence = []
    if cancelable_update.get("setCancelable=false"):
        forced_evidence.append(
            "setCancelable(false) occurs in update-touching classes")
    if cancelable_update.get("setCanceledOnTouchOutside=false"):
        forced_evidence.append(
            "setCanceledOnTouchOutside(false) occurs in update-touching classes")
    if cancelable_update.get("setCancelable=true"):
        forced_evidence.append(
            "setCancelable(true) also occurs in update-touching classes "
            "(optional path or unrelated dialog)")
    if not forced_evidence:
        forced_evidence.append(
            "no cancelable-flag literals in update-touching classes; "
            "forced-vs-optional is not decidable from this shape alone")

    return {
        "cooccurrence_crypto_json_network": dict(combos.most_common()),
        "config_catalogue_candidates_top": [candidate_row(s, r)
                                            for s, r in candidates[:30]],
        "config_catalogue_candidate_count": len(candidates),
        "envelope_shape": {
            "classes_with_signature_and_data_json_fields":
                examples(envelope_classes, 20),
            "count": len(envelope_classes),
            "signature_verify_classes": examples(verify_classes, 20),
            "signature_verify_count": len(verify_classes),
            "algorithms_top": aggregate_counter(
                scan, lambda r: r["extracts"].get("algorithms", {}), cap=30),
            "json_field_names_top": aggregate_counter(
                scan, lambda r: r["json_fields"], cap=80),
            "json_field_names_distinct": len({
                f for r in scan.records for f in r["json_fields"]}),
        },
        "model_schema_by_class_top": model_schema,
        "model_like_class_count": len(model_like),
        "model_schema_note": "field names + declared type shapes only; "
                             "4-space-indent member shape, so inner-class "
                             "fields are under-counted",
        "cache_storage_shape": storage,
        "cert_binding_flow": {
            "cert_binding_classes": examples(cert_classes, 30),
            "count": len(cert_classes),
            "labels": {
                "signing_info_or_signatures": len(cert_classes),
                "signature_verify": len(verify_classes),
                "digest_algorithms": aggregate_counter(
                    scan, lambda r: r["extracts"].get("algorithms", {}),
                    cert_classes, cap=15),
            },
            "note": "flow labels only; expected digests/seeds withheld",
        },
        "update_check_flow": {
            "update_touching_classes": len(update_records),
            "update_dialog_classes": examples(update_dialog, 20),
            "evidence": scan.evidence["update"],
            "version_compare_operators_in_update_classes":
                aggregate_counter(
                    scan, lambda r: r["extracts"]
                    .get("version_compare_operators", {}),
                    update_records, cap=10),
            "dialog_cancelable_all_classes": cancelable_all,
            "dialog_cancelable_update_classes": cancelable_update,
            "forced_vs_optional_evidence": forced_evidence,
            "update_dialog_title_labels": sorted({
                t for r in update_records
                for t in r["extracts"].get("dialog_titles", {})
                .get("safe_literals", [])})[:30],
        },
    }


# --------------------------------------------------------------------------
# 3. player_depth
# --------------------------------------------------------------------------

def _method_names_matching(records, needles, cap=40):
    found = collections.Counter()
    for rec in records:
        for method in rec["methods"]:
            low = method.lower()
            if any(n in low for n in needles):
                found[method] += 1
    return capped(found, cap)


def player_depth(scan, assignments, manifest):
    player_records = records_with_flag(scan, "player")
    failover_records = [r for r in player_records
                        if "player_callback" in r["flags"]
                        or "link_word" in r["flags"]
                        or "retry_word" in r["flags"]]
    failover_records.sort(key=lambda r: (-len(r["flags"]), -r["size_bytes"],
                                         r["fqcn"]))
    retry_constants = []
    for rec in scan.records:
        for const in rec["extracts"].get("retry_constants", []):
            retry_constants.append({"class": rec["fqcn"], **const})
    retry_constants.sort(key=lambda c: (c["class"], c["name"]))
    media3_packages = {pkg: n for pkg, n in scan.package_counts.most_common()
                       if pkg.startswith("androidx.media3")
                       or pkg.startswith("com.google.android.exoplayer")}
    media3_imports = collections.Counter()
    for rec in scan.records:
        for imp in rec["imports"]:
            if imp.startswith("androidx.media3"):
                media3_imports[".".join(imp.split(".")[:4])] += 1
    drm_labels = {k: v for k, v in scan.evidence["drm_subtitle_track"].items()
                  if k in ("drm_session_manager", "media_drm", "widevine_name",
                           "playready_name", "clearkey_name", "drm_callback",
                           "licence_word", "key_request_property")}
    track_labels = {k: v for k, v in scan.evidence["drm_subtitle_track"].items()
                    if k not in drm_labels}
    external = [c for c in manifest.get("components", {}).get("activity", [])
                if "externalplayback" in (c.get("name") or "").lower()]
    external_records = records_with_flag(scan, "external_playback")
    return {
        "link_selection_failover_retry": {
            "player_touching_classes": len(player_records),
            "failover_or_link_classes": [{
                "class": r["fqcn"],
                "subsystem": subsystem_of(assignments, r),
                "flags": [f for f in ("player_callback", "link_word",
                                      "retry_word") if f in r["flags"]],
                "methods_of_interest": sorted({
                    m for m in r["methods"]
                    if any(n in m.lower() for n in
                           ("link", "source", "retry", "failover", "next",
                            "error", "switch"))})[:20],
                "header_names": list(
                    r["extracts"].get("header_names", {}))[:10],
            } for r in failover_records[:30]],
            "failover_or_link_class_count": len(failover_records),
            "selection_method_names": _method_names_matching(
                player_records, ("link", "source", "retry", "failover",
                                 "switchsource", "nextsource")),
            "retry_backoff_literal_constants": retry_constants[:60],
            "post_delayed_ms_in_player_classes": sorted({
                d for r in player_records
                for d in r["extracts"].get("post_delayed_ms", [])})[:40],
            "header_field_names_in_player_classes": aggregate_counter(
                scan, lambda r: r["extracts"].get("header_names", {}),
                player_records, cap=20),
            "url_schemes_in_player_classes": aggregate_counter(
                scan, lambda r: r["extracts"].get("url_schemes", {}),
                player_records, cap=15),
            "note": "logic shape only: callback/selection method names, "
                    "literal retry/backoff/delay constants, header field "
                    "NAMES; no stream URLs or header values",
        },
        "media3_module_census": {
            "packages_present": media3_packages,
            "import_prefix_census": capped(media3_imports, 40),
            "defpackage_player_cluster": sum(
                1 for a in assignments.values()
                if a["subsystem"] == "player_media3"),
            "module_evidence": scan.evidence["player"],
            "playlist_protocol_evidence": scan.evidence["playlist"],
        },
        "drm_widevine_presence_shape": {
            "evidence": drm_labels,
            "header_names_in_drm_classes": aggregate_counter(
                scan, lambda r: r["extracts"].get("header_names", {}),
                [r for r in scan.records
                 if any(l.startswith("drm_subtitle_track:")
                        for l in r["evidence_labels"])], cap=15),
            "note": "presence shape only; licence URLs, key ids and UUID "
                    "values are never emitted (redaction strips them)",
        },
        "subtitle_track_handling": {
            "evidence": track_labels,
            "track_method_names": _method_names_matching(
                player_records, ("track", "subtitle", "audio", "quality",
                                 "caption")),
            "quality_cap_literal_ints": sorted({
                h for r in scan.records
                for h in r["extracts"].get("quality_cap_ints", [])})[:30],
        },
        "pip_overlay_wiring": {
            "evidence": scan.evidence["pip_overlay"],
            "manifest_pip_activities": [
                c.get("name") for c in manifest.get("components", {})
                .get("activity", []) if c.get("supports_picture_in_picture")],
            "overlay_permissions": [p for p in manifest.get("permissions", [])
                                    if "SYSTEM_ALERT_WINDOW" in p],
        },
        "external_playback_intent_contract": {
            "manifest_activities": external,
            "class_extras": [{
                "class": r["fqcn"],
                "extras": r["extracts"].get("intent_extras", {}),
                "url_schemes": r["extracts"].get("url_schemes", {}),
            } for r in external_records[:10]],
            "all_classes_extras_key_names_top": aggregate_counter(
                scan, lambda r: r["extracts"].get("intent_extras", {})
                .get("safe_key_names", {}), cap=60),
            "note": "extras key NAMES, intent actions and data scheme/"
                    "mime shapes only",
        },
    }


# --------------------------------------------------------------------------
# Manifest / resources / APK inventory (shape only)
# --------------------------------------------------------------------------

def _attr(el, name):
    return el.get(ANDROID_NS + name) or el.get(name)


def manifest_section(jadx_dir):
    candidates = [jadx_dir / "resources" / "AndroidManifest.xml",
                  jadx_dir / "AndroidManifest.xml"]
    path = next((p for p in candidates if p.is_file()), None)
    out = {"found": path is not None, "components": {}, "permissions": [],
           "meta_data_names": [], "application_flags": {}, "features": []}
    if path is None:
        out["error"] = "decoded manifest missing"
        return out
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        out["error"] = f"manifest parse failed: {exc!r}"[:300]
        return out
    out["package"] = root.get("package")
    app = root.find("application")
    if app is not None:
        out["application_flags"] = {
            k: _attr(app, k) for k in
            ("name", "debuggable", "allowBackup", "usesCleartextTraffic",
             "networkSecurityConfig", "extractNativeLibs", "largeHeap",
             "supportsRtl", "theme")
            if _attr(app, k) is not None
        }
        out["meta_data_names"] = sorted({
            _attr(el, "name") for el in app.iter("meta-data")
            if _attr(el, "name")})
    out["permissions"] = sorted({
        _attr(el, "name") for el in root.iter("uses-permission")
        if _attr(el, "name")})
    out["features"] = sorted({
        _attr(el, "name") for el in root.iter("uses-feature")
        if _attr(el, "name")})
    components, exported, launchers = {}, [], []
    for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
        rows = []
        for el in root.iter(tag):
            filters = []
            for intent in el.findall("intent-filter"):
                data_rows = []
                for d in intent.findall("data"):
                    row = {}
                    if _attr(d, "scheme"):
                        row["scheme"] = _attr(d, "scheme")
                    if _attr(d, "host"):
                        host = _attr(d, "host")
                        row["host"] = host if is_sdk_host(host) else host_shape(host)
                    if _attr(d, "mimeType"):
                        row["mime_type"] = _attr(d, "mimeType")
                    if row:
                        data_rows.append(row)
                filters.append({
                    "actions": [_attr(a, "name") for a in intent.findall("action")],
                    "categories": [_attr(c, "name")
                                   for c in intent.findall("category")],
                    "data": data_rows,
                })
            row = {
                "name": _attr(el, "name"), "exported": _attr(el, "exported"),
                "permission": _attr(el, "permission"),
                "authorities": _attr(el, "authorities"),
                "supports_picture_in_picture":
                    _attr(el, "supportsPictureInPicture") == "true",
                "resizeable_activity": _attr(el, "resizeableActivity"),
                "intent_filters": filters,
            }
            rows.append(row)
            if row["exported"] == "true" or (row["exported"] is None and filters):
                exported.append({"type": tag, **row})
            for f in filters:
                if any(a and a.endswith(".MAIN") for a in f["actions"]):
                    launchers.append({"name": row["name"],
                                      "categories": f["categories"]})
        components[tag] = rows
    out["components"] = components
    out["component_counts"] = {k: len(v) for k, v in components.items()}
    out["exported_components"] = exported
    out["launcher_activities"] = launchers
    return out


def safe_resource_label(name, value):
    if not value or SENSITIVE_WORD_RE.search(name or ""):
        return None
    if re.search(r"(?i)app_?id|api_?key|ad_?unit|placement", name or ""):
        return None
    if is_safe_ui_string(value):
        return value
    if (len(value) <= 120 and "://" not in value and "@" not in value
            and not re.search(r"\d{5,}", value)
            and re.search(r"[A-Za-z]{3,}", value)):
        return value
    return None


def _parse_xml(path):
    try:
        return ET.parse(path).getroot()
    except (ET.ParseError, OSError):
        return None


def resources_section(jadx_dir):
    base = jadx_dir / "resources"
    res = base / "res"
    if not res.is_dir() and (base / "layout").is_dir():
        res = base
    out = {"found": res.is_dir(), "layout_names": [], "menu_files": [],
           "menus": [], "strings": {}, "string_names_total": 0,
           "array_names": [], "preference_files": [],
           "network_security_config": {"present": False},
           "xml_names": [], "drawable_dir_counts": {},
           "values_locale_dirs": 0, "raw_names": [],
           "firebase_identity_shape": {}}
    if not res.is_dir():
        out["error"] = "jadx resources/res dir missing"
        return out

    def names_in(subdir, suffix=".xml"):
        folder = res / subdir
        if not folder.is_dir():
            return []
        return sorted(p.stem for p in folder.glob(f"*{suffix}") if p.is_file())

    out["layout_names"] = names_in("layout")
    out["menu_files"] = names_in("menu")
    out["xml_names"] = names_in("xml")
    out["raw_names"] = sorted(p.name for p in (res / "raw").glob("*")
                              if p.is_file()) if (res / "raw").is_dir() else []
    drawable_counts = collections.Counter()
    values_locales = 0
    for child in sorted(res.iterdir()):
        if child.is_dir() and child.name.startswith("drawable"):
            drawable_counts[child.name] = sum(
                1 for p in child.iterdir() if p.is_file())
        if child.is_dir() and child.name.startswith("values-"):
            values_locales += 1
    out["drawable_dir_counts"] = dict(drawable_counts)
    out["values_locale_dirs"] = values_locales

    strings, arrays = {}, []
    values_dir = res / "values"
    if values_dir.is_dir():
        for xml_path in sorted(values_dir.glob("*.xml")):
            root = _parse_xml(xml_path)
            if root is None:
                continue
            for el in root.iter("string"):
                name = el.get("name")
                if name:
                    strings[name] = safe_resource_label(name, el.text or "")
            for tag in ("string-array", "integer-array", "array"):
                for el in root.iter(tag):
                    if el.get("name"):
                        arrays.append(el.get("name"))
    out["strings"] = strings
    out["string_names_total"] = len(strings)
    out["array_names"] = sorted(set(arrays))[:100]
    firebase_names = sorted(n for n in strings
                            if "firebase" in n or "google_" in n
                            or "gcm_" in n or "fcm" in n)
    out["firebase_identity_shape"] = {
        "google_services_json_present":
            (base / "google-services.json").is_file()
            or (jadx_dir / "google-services.json").is_file(),
        "firebase_related_string_names_present": firebase_names[:30],
        "note": "presence + names only; id values never read into output",
    }

    menus = []
    menu_dir = res / "menu"
    if menu_dir.is_dir():
        for xml_path in sorted(menu_dir.glob("*.xml")):
            root = _parse_xml(xml_path)
            items = []
            if root is not None:
                for el in root.iter("item"):
                    title = _attr(el, "title") or ""
                    if title.startswith("@string/"):
                        label = strings.get(title.split("/", 1)[1])
                    else:
                        label = safe_resource_label("menu_title", title)
                    items.append({"id_name": (_attr(el, "id") or "")
                                  .rsplit("/", 1)[-1] or None,
                                  "title_label": label})
            menus.append({"file": xml_path.stem, "items": items[:60]})
    out["menus"] = menus

    prefs, nsc = [], {"present": False}
    xml_dir = res / "xml"
    if xml_dir.is_dir():
        for xml_path in sorted(xml_dir.glob("*.xml")):
            root = _parse_xml(xml_path)
            if root is None:
                continue
            if root.tag == "network-security-config" or \
                    "network" in xml_path.stem and "security" in xml_path.stem:
                domains, cleartext_values, pin_sets, anchors = [], [], 0, []
                for el in root.iter():
                    if el.tag in ("base-config", "domain-config"):
                        val = el.get("cleartextTrafficPermitted")
                        if val is not None:
                            cleartext_values.append(
                                {"scope": el.tag, "cleartext_permitted": val})
                    elif el.tag == "domain" and el.text:
                        host = el.text.strip()
                        domains.append(host if is_sdk_host(host)
                                       else host_shape(host))
                    elif el.tag == "pin-set":
                        pin_sets += 1
                    elif el.tag == "certificates":
                        anchors.append(el.get("src"))
                nsc = {"present": True, "file": xml_path.stem,
                       "cleartext_values": cleartext_values,
                       "domains_shape": sorted(set(domains))[:40],
                       "pin_set_count": pin_sets,
                       "trust_anchor_sources": sorted({a for a in anchors if a})}
            pref_keys = []
            for el in root.iter():
                if "Preference" in el.tag:
                    key = _attr(el, "key")
                    title = _attr(el, "title") or ""
                    label = strings.get(title.split("/", 1)[1]) \
                        if title.startswith("@string/") \
                        else safe_resource_label("pref_title", title)
                    if key:
                        pref_keys.append({"key_shape": shape_name(key),
                                          "title_label": label})
            if pref_keys:
                prefs.append({"file": xml_path.stem, "keys": pref_keys[:80]})
    out["preference_files"] = prefs
    out["network_security_config"] = nsc
    return out


def apk_inventory(apk_path):
    if not apk_path.is_file():
        return {"error": f"APK not found: {apk_path.name}"}
    with zipfile.ZipFile(apk_path) as zf:
        infos = zf.infolist()
    top = collections.Counter(i.filename.split("/", 1)[0] for i in infos)
    return {
        "entries_total": len(infos),
        "top_level_counts": dict(top.most_common()),
        "dex_files": [{"name": i.filename, "size": i.file_size}
                      for i in infos
                      if re.fullmatch(r"classes\d*\.dex", i.filename)],
        "native_libraries": [{"name": i.filename, "size": i.file_size}
                             for i in infos
                             if i.filename.startswith("lib/")
                             and i.filename.endswith(".so")][:40],
        "assets": [{"name": i.filename, "size": i.file_size}
                   for i in sorted(
                       (i for i in infos if i.filename.startswith("assets/")
                        and not i.filename.endswith("/")),
                       key=lambda i: -i.file_size)][:40],
        "res_entries": sum(1 for i in infos if i.filename.startswith("res/")),
    }


# --------------------------------------------------------------------------
# 4. ads_webview_network
# --------------------------------------------------------------------------

def ads_webview_network(scan, assignments, manifest, resources):
    def package_classes(prefix):
        return sum(n for p, n in scan.package_counts.items()
                   if p == prefix or p.startswith(prefix + "."))

    meta_names = manifest.get("meta_data_names", [])
    js_records = [r for r in scan.records if "js_bridge" in r["extracts"]]
    interceptor_records = [
        r for r in scan.records
        if any(s.rsplit(".", 1)[-1] == "Interceptor" for s in r["supertypes"])
        or "network_tls:add_interceptor" in r["evidence_labels"]
        or "network_tls:add_network_interceptor" in r["evidence_labels"]]
    custom_tls = [r for r in scan.records
                  if any(s.rsplit(".", 1)[-1] in
                         ("X509TrustManager", "HostnameVerifier",
                          "TrustManager") for s in r["supertypes"])]
    endpoints = collections.Counter()
    for rec in scan.records:
        for ep in rec["extracts"].get("retrofit", {}).get("endpoints", []):
            endpoints[f"{ep['method']} {ep['path_shape']}"] += 1
    pinning_files = scan.evidence["network_tls"]["certificate_pinner"]["files"]
    pin_literal_files = scan.evidence["network_tls"]["pin_literal_shape"]["files"]
    nsc = resources.get("network_security_config", {"present": False})
    if pinning_files or pin_literal_files or nsc.get("pin_set_count"):
        pinning_verdict = ("PRESENT evidence: CertificatePinner / pin "
                           "literal shape / NSC pin-set (values withheld)")
    else:
        pinning_verdict = ("ABSENT evidence: no CertificatePinner refs, "
                           "no pin-literal shape, no NSC pin-set found; "
                           "pinning, if any, is native or server-driven")
    webview_overrides = _method_names_matching(
        records_with_flag(scan, "webview"),
        ("shouldoverride", "shouldintercept", "onpagestarted",
         "onpagefinished", "onreceivederror", "onreceivedsslerror",
         "onshowfilechooser", "onjsalert", "onjsconfirm"))
    return {
        "mintegral_admaven_wiring": {
            "mintegral_package_classes": package_classes("com.mbridge")
                + package_classes("com.mintegral"),
            "admaven_touching_classes": len(records_with_flag(scan, "admaven")),
            "mintegral_touching_classes": len(records_with_flag(scan, "mintegral")),
            "defpackage_clusters": {
                sub: sum(1 for a in assignments.values()
                         if a["subsystem"] == sub)
                for sub in ("ads_mintegral", "ads_admaven", "ads_admob",
                            "ads_other_mediation")},
            "evidence": scan.evidence["ads"],
            "meta_data_names_ad_related": [n for n in meta_names
                                           if any(k in n.lower() for k in
                                                  ("ad", "mbridge",
                                                   "mintegral", "admaven"))],
            "sdk_hosts_named": aggregate_counter(
                scan, lambda r: r["extracts"].get("sdk_hosts", {}), cap=30),
            "unknown_host_shapes": aggregate_counter(
                scan, lambda r: r["extracts"].get("unknown_host_shapes", {}),
                cap=20),
            "note": "SDK hosts named; unknown/app hosts are shape only; "
                    "placement/app ids counted by shape, never emitted",
        },
        "mediation_consent_shape": {
            "evidence": scan.evidence["consent_mediation"],
            "consent_classes": examples(
                [r for r in scan.records
                 if any(l.startswith("consent_mediation:")
                        for l in r["evidence_labels"])], 20),
        },
        "js_bridge_interfaces": {
            "classes_with_bridge": len(js_records),
            "interface_names": sorted({
                n for r in js_records
                for n in r["extracts"]["js_bridge"]["interface_names"]})[:40],
            "bridge_methods_by_class": [{
                "class": r["fqcn"],
                "interface_names": r["extracts"]["js_bridge"]["interface_names"],
                "method_names":
                    r["extracts"]["js_bridge"]["bridge_method_names"],
            } for r in js_records[:30]],
            "webview_settings_literals": aggregate_counter(
                scan, lambda r: r["extracts"].get("webview_settings", {}),
                cap=30),
            "webview_client_override_methods": webview_overrides,
            "evidence": scan.evidence["webview"],
        },
        "okhttp_interceptor_census": {
            "interceptor_touching_classes": len(interceptor_records),
            "interceptor_classes": [{
                "class": r["fqcn"],
                "subsystem": subsystem_of(assignments, r),
                "supertypes": r["supertypes"][:6],
                "header_names": list(
                    r["extracts"].get("header_names", {}))[:10],
            } for r in interceptor_records[:30]],
            "retrofit_endpoint_shapes": capped(endpoints, 60),
            "retrofit_static_header_names": sorted({
                h for r in scan.records
                for h in r["extracts"].get("retrofit", {})
                .get("static_header_names", [])})[:30],
            "header_field_names_all_classes": aggregate_counter(
                scan, lambda r: r["extracts"].get("header_names", {}),
                cap=30),
        },
        "tls_pinning_and_cleartext": {
            "evidence": scan.evidence["network_tls"],
            "pinning_verdict": pinning_verdict,
            "custom_trust_manager_or_verifier_classes":
                examples(custom_tls, 20),
            "network_security_config": nsc,
            "manifest_cleartext_flag":
                manifest.get("application_flags", {})
                .get("usesCleartextTraffic"),
            "manifest_network_security_config_attr":
                manifest.get("application_flags", {})
                .get("networkSecurityConfig"),
            "cleartext_scope": (
                "app-wide manifest flag"
                if manifest.get("application_flags", {})
                .get("usesCleartextTraffic") == "true"
                else "see network_security_config / manifest flag above"),
        },
        "firebase_analytics": {
            "evidence": scan.evidence["firebase"],
            "firebase_package_classes": package_classes("com.google.firebase"),
            "event_names": aggregate_counter(
                scan, lambda r: r["extracts"].get("firebase_events", {}),
                cap=80),
            "user_property_names": sorted({
                n for r in scan.records
                for n in r["extracts"].get("firebase_user_properties", [])})[:40],
            "remote_config_key_names": aggregate_counter(
                scan, lambda r: r["extracts"]
                .get("remote_config_key_names", {}), cap=60),
            "crashlytics_custom_key_names": sorted({
                n for r in scan.records
                for n in r["extracts"].get("crashlytics_custom_keys", [])})[:40],
            "project_identity_shape": resources.get(
                "firebase_identity_shape", {}),
            "messaging_service_components": [
                c.get("name") for tag in ("service", "receiver")
                for c in manifest.get("components", {}).get(tag, [])
                if any(k in (c.get("name") or "").lower()
                       for k in ("firebase", "messaging", "fcm"))],
            "note": "event/property/key NAMES only; project ids are "
                    "presence-only",
        },
    }


# --------------------------------------------------------------------------
# 5. screens_inventory
# --------------------------------------------------------------------------

def screens_inventory(scan, assignments, manifest, resources, apk_inv):
    layouts = resources.get("layout_names", [])
    layout_prefixes = collections.Counter(
        name.split("_", 1)[0] for name in layouts)
    strings = resources.get("strings", {})
    safe_strings = {k: v for k, v in sorted(strings.items()) if v}
    activity_fragment = []
    for rec in scan.records:
        supers = {s.rsplit(".", 1)[-1] for s in rec["supertypes"]}
        kind = None
        if supers & {"AppCompatActivity", "Activity", "ComponentActivity",
                     "FragmentActivity"} or rec["name"].endswith("Activity"):
            kind = "activity"
        elif supers & {"Fragment", "DialogFragment",
                       "BottomSheetDialogFragment", "ListFragment"} \
                or rec["name"].endswith("Fragment"):
            kind = "fragment"
        if kind:
            activity_fragment.append({
                "class": rec["fqcn"], "kind": kind,
                "subsystem": subsystem_of(assignments, rec),
                "layout_refs": list(rec["r_refs"].get("layout", {}))[:10],
            })
    activity_fragment.sort(key=lambda r: (r["kind"], r["class"]))
    dialog_records = records_with_flag(scan, "dialog")
    title_refs = collections.Counter()
    title_literals = collections.Counter()
    for rec in scan.records:
        titles = rec["extracts"].get("dialog_titles", {})
        for ref in titles.get("string_refs", []):
            if strings.get(ref):
                title_refs[strings[ref]] += 1
        for lit in titles.get("safe_literals", []):
            title_literals[lit] += 1
    drawer_ids = aggregate_counter(
        scan, lambda r: {k: v for k, v in r["r_refs"].get("id", {}).items()
                         if any(w in k for w in
                                ("drawer", "navigation", "nav_", "menu"))},
        cap=40)
    settings_strings = {k: v for k, v in safe_strings.items()
                        if "setting" in k or "preference" in k}

    def ev(section, label):
        return scan.evidence.get(section, {}).get(label, {}).get("files", 0)

    def layout_has(word):
        return sum(1 for n in layouts if word in n)

    def string_label_has(word):
        return sum(1 for v in safe_strings.values() if word in v.lower())

    def class_has(word):
        return sum(1 for r in scan.records if word in r["name"].lower())

    # Feature-delta hints. CricDesk status for the first block is the
    # given baseline (Home/Live/Fixtures/Channels/Favourites/Search/
    # Settings, HLS Link-N, M3U/Xtream); the second block flags legal
    # features evidenced here that baseline lacks; the third is
    # deliberately not cloned.
    rows = []

    def row(feature, evidence_count, cricdesk, legal, note):
        rows.append({
            "feature": feature,
            "evidence": "present" if evidence_count else "absent_or_unknown",
            "evidence_count": evidence_count,
            "cricdesk_status": cricdesk,
            "legal_to_clone": legal,
            "flag_legal_feature_cricdesk_lacks":
                bool(legal and evidence_count and cricdesk == "lacks"),
            "note": note,
        })

    row("Home/Live events", layout_has("home") + layout_has("live")
        + class_has("home"), "present", True, "baseline screen")
    row("Fixtures", layout_has("fixture") + string_label_has("fixture"),
        "present", True, "baseline screen")
    row("Channels/categories list", layout_has("channel")
        + layout_has("categor"), "present", True, "baseline screen")
    row("Favourites", layout_has("favourite") + layout_has("favorite")
        + string_label_has("favourite"), "present", True, "baseline screen")
    row("Search", layout_has("search") + class_has("search"),
        "present", True, "baseline screen")
    row("Settings", layout_has("setting") + len(settings_strings),
        "present", True, "baseline screen")
    row("HLS Link-N multi-source + failover",
        ev("player", "hls") + len(records_with_flag(scan, "link_word")),
        "present", True, "baseline player feature")
    row("M3U playlist import", ev("playlist", "extm3u")
        + ev("playlist", "extinf"), "present", True, "user playlists only")
    row("Xtream login (user-supplied)", ev("playlist", "xtream_player_api_shape")
        + ev("playlist", "xtream_live_action"), "present", True,
        "own-provider credentials only, never bundled accounts")
    row("PiP / always-on-top mini-player", ev("pip_overlay", "pip_enter"),
        "lacks", True, "desktop always-on-top window equivalent")
    row("Floating overlay / multi-window player",
        ev("pip_overlay", "overlay_window_type")
        + class_has("floating"), "lacks", True,
        "multiple always-on-top windows; cap configurable")
    row("External playback / open stream URL",
        len(records_with_flag(scan, "external_playback")),
        "lacks", True, "file/URL association + open-URL entry")
    row("DASH playback", ev("player", "dash"), "lacks", True,
        "protocol breadth beyond HLS")
    row("RTSP playback", ev("player", "rtsp"), "lacks", True,
        "protocol breadth beyond HLS")
    row("SmoothStreaming playback", ev("player", "smoothstreaming"),
        "lacks", True, "protocol breadth beyond HLS")
    row("Subtitle/track selection UI",
        ev("drm_subtitle_track", "subtitle_view")
        + ev("drm_subtitle_track", "track_selector"), "lacks", True,
        "quality/audio/subtitle track picker")
    row("Playback speed control", ev("player", "playback_speed"),
        "lacks", True, "standard player control")
    row("Resize fit/stretch/zoom modes", ev("player", "resize_mode"),
        "lacks", True, "standard player control")
    row("Force-low-quality / rendition cap",
        sum(1 for r in scan.records if r["extracts"].get("quality_cap_ints")),
        "lacks", True, "settings toggle capping rendition height")
    row("Related channels/events under player", layout_has("related")
        + string_label_has("related"), "lacks", True,
        "same-catalogue side/below list")
    row("Sports tab / grouping by sport", layout_has("sport")
        + string_label_has("sport"), "lacks", True, "Channels grouped by sport")
    row("Manual stream header fields (UA/Referer/Origin)",
        sum(1 for r in scan.records if r["extracts"].get("header_names")),
        "lacks", True, "legitimate for user-supplied streams; names only here")
    row("Notifications inbox (local reminders)",
        layout_has("notification") + class_has("notification"),
        "lacks", True, "local followed-event reminders only, "
                       "no remote announcement channel")
    row("TV / keyboard-remote navigation shell",
        sum(1 for f in manifest.get("features", []) if "leanback" in f)
        + len(manifest.get("launcher_activities", [])), "lacks", True,
        "keyboard/remote navigation mode")
    row("Offline splash with retry/settings shortcuts",
        layout_has("splash") + string_label_has("offline")
        + string_label_has("no internet"), "lacks", True,
        "startup connectivity check with clear offline state")
    row("Player lock/mute controls", string_label_has("lock")
        + layout_has("lock"), "lacks", True,
        "keyboard shortcuts on desktop")
    row("Ad SDKs / ad gating (Mintegral/AdMaven)",
        ev("ads", "mintegral_package") + ev("ads", "admaven_name"),
        "lacks", False, "not cloned: aggregator monetisation")
    row("Signed/encrypted config channel",
        len(records_with_flag(scan, "crypto")), "lacks", False,
        "not cloned: hides stream sources; providers stay open")
    row("Cleartext-everything transport",
        1 if manifest.get("application_flags", {})
        .get("usesCleartextTraffic") == "true" else 0,
        "lacks", False, "not cloned: HTTPS by default")
    row("Firebase analytics tracking", ev("firebase", "firebase_analytics"),
        "lacks", False, "not cloned: no tracking in the clone")

    return {
        "resources_found": resources.get("found", False),
        "layout_census": {
            "total": len(layouts),
            "by_prefix": dict(layout_prefixes.most_common()),
            "names": layouts[:400],
        },
        "menu_files": resources.get("menu_files", []),
        "xml_files": resources.get("xml_names", []),
        "drawable_dir_counts": resources.get("drawable_dir_counts", {}),
        "values_locale_dirs": resources.get("values_locale_dirs", 0),
        "raw_names": resources.get("raw_names", []),
        "apk_inventory": apk_inv,
        "strings_census": {
            "total_names": resources.get("string_names_total", 0),
            "safe_ui_labels": dict(list(safe_strings.items())[:300]),
            "safe_ui_label_count": len(safe_strings),
            "array_names": resources.get("array_names", []),
            "note": "UI labels only where short/non-URL and the resource "
                    "name is not key/id-shaped; other values withheld",
        },
        "manifest_summary": {
            "package": manifest.get("package"),
            "component_counts": manifest.get("component_counts", {}),
            "launcher_activities": manifest.get("launcher_activities", []),
            "features": manifest.get("features", []),
            "permissions": manifest.get("permissions", []),
            "exported_component_names": [
                c.get("name") for c in manifest.get("exported_components", [])],
            "activity_names": [c.get("name") for c in
                               manifest.get("components", {})
                               .get("activity", [])],
            "service_names": [c.get("name") for c in
                              manifest.get("components", {})
                              .get("service", [])],
        },
        "activity_fragment_classes": activity_fragment[:200],
        "activity_fragment_class_count": len(activity_fragment),
        "drawer_menu": {
            "menus": resources.get("menus", []),
            "drawer_nav_menu_id_refs_top": drawer_ids,
        },
        "settings_keys_shape": {
            "preference_xml": resources.get("preference_files", []),
            "settings_string_labels": dict(
                list(settings_strings.items())[:80]),
            "shared_prefs_safe_key_names_top": aggregate_counter(
                scan, lambda r: r["extracts"].get("shared_prefs", {})
                .get("safe_key_names", {}), cap=60),
            "settings_touching_classes": examples(
                records_with_flag(scan, "settings_word"), 20),
        },
        "dialog_labels": {
            "dialog_layout_names": [n for n in layouts
                                    if n.startswith("dialog")][:60],
            "dialog_touching_classes": len(dialog_records),
            "title_labels_from_string_refs": capped(title_refs, 60),
            "title_safe_literals": capped(title_literals, 60),
        },
        "feature_delta_vs_cricdesk": {
            "rows": rows,
            "flagged_legal_features_cricdesk_lacks": [
                r["feature"] for r in rows
                if r["flag_legal_feature_cricdesk_lacks"]],
            "note": "evidence counts are shape signals (layouts, labels, "
                    "API refs), not proof of a finished feature; absent "
                    "means no shape signal found, not proven absence",
        },
    }


# --------------------------------------------------------------------------
# Markdown + main
# --------------------------------------------------------------------------

def render_md(deep):
    lines = ["# Cricfy TV APK deep RE round 3 (sources)", "",
             "Structure/shape only: no stream URLs, keys, tokens, "
             "decrypted config, or bypass detail. SDK hosts may be "
             "named; app-backend hosts are shape only. Full data in "
             "`deep3-sources.json`.", ""]
    sec = deep["sections"]

    def section(name):
        return sec.get(name) or {}

    cl = section("clustering_v2")
    lines += ["## 1. defpackage clustering v2", ""]
    if "error" in cl:
        lines.append(f"- ERROR: {cl['error']}")
    else:
        lines += [
            f"- assigned **{cl.get('assigned_total')} / "
            f"{cl.get('decompiled_defpackage_classes')}** "
            f"(round 2: {ROUND2_ASSIGNED} / {ROUND2_TOTAL}, "
            f"delta {cl.get('delta_vs_round2_assigned')}); "
            f"unassigned other: {cl.get('unassigned_other')}",
            f"- tiers: {cl.get('by_tier')}",
            f"- seeds: {cl.get('seeds')}; propagated per iteration: "
            f"{cl.get('propagated_per_iteration')}",
            f"- graph: {cl.get('graph')}",
            "", "| subsystem | classes | tiers |", "|---|---|---|",
        ]
        for sub, n in cl.get("by_subsystem", {}).items():
            lines.append(f"| {sub} | {n} | "
                         f"{cl.get('subsystem_x_tier', {}).get(sub, {})} |")
        lines += ["", f"- honest remainder: {cl.get('honest_remainder')}"]
        for sub, reps in sorted(cl.get("representatives", {}).items()):
            names = ", ".join(r["class"] for r in reps[:5])
            lines.append(f"- {sub} representatives: {names}")

    cfg = section("config_path")
    lines += ["", "## 2. Config path", ""]
    if "error" in cfg:
        lines.append(f"- ERROR: {cfg['error']}")
    else:
        env = cfg.get("envelope_shape", {})
        storage = cfg.get("cache_storage_shape", {})
        upd = cfg.get("update_check_flow", {})
        lines += [
            f"- crypto/json/network co-occurrence: "
            f"{cfg.get('cooccurrence_crypto_json_network')}",
            f"- config/catalogue candidates: "
            f"{cfg.get('config_catalogue_candidate_count')}, top: "
            f"{[c['class'] for c in cfg.get('config_catalogue_candidates_top', [])[:8]]}",
            f"- envelope signature+data classes: {env.get('count')}, "
            f"verify classes: {env.get('signature_verify_count')}, "
            f"algorithms: {list(env.get('algorithms_top', {}))}",
            f"- distinct JSON field names: "
            f"{env.get('json_field_names_distinct')}; model-like classes: "
            f"{cfg.get('model_like_class_count')}",
            f"- storage: prefs classes {storage.get('shared_prefs_classes')}, "
            f"prefs files {storage.get('shared_prefs_file_names_shape')}, "
            f"room/sqlite classes {storage.get('room_sqlite_classes')}, "
            f"tables {storage.get('room_table_names_shape')}, "
            f"datastore {storage.get('datastore_names_shape')}",
            f"- cert-binding classes: "
            f"{cfg.get('cert_binding_flow', {}).get('count')}",
            f"- update: touching classes {upd.get('update_touching_classes')}, "
            f"cancelable in update classes "
            f"{upd.get('dialog_cancelable_update_classes')}, "
            f"forced-vs-optional: {upd.get('forced_vs_optional_evidence')}",
        ]

    player = section("player_depth")
    lines += ["", "## 3. Player depth", ""]
    if "error" in player:
        lines.append(f"- ERROR: {player['error']}")
    else:
        link = player.get("link_selection_failover_retry", {})
        media3 = player.get("media3_module_census", {})
        lines += [
            f"- player-touching classes: {link.get('player_touching_classes')}, "
            f"failover/link classes: {link.get('failover_or_link_class_count')}",
            f"- retry/backoff literal constants: "
            f"{link.get('retry_backoff_literal_constants', [])[:12]}",
            f"- postDelayed ms in player classes: "
            f"{link.get('post_delayed_ms_in_player_classes')}",
            f"- header field names in player classes: "
            f"{link.get('header_field_names_in_player_classes')}",
            f"- Media3 packages: {media3.get('packages_present')}; "
            f"import prefixes: {media3.get('import_prefix_census')}; "
            f"defpackage player cluster: "
            f"{media3.get('defpackage_player_cluster')}",
            f"- DRM shape: "
            f"{ {k: v['files'] for k, v in player.get('drm_widevine_presence_shape', {}).get('evidence', {}).items() if v['files']} }",
            f"- PiP activities: "
            f"{player.get('pip_overlay_wiring', {}).get('manifest_pip_activities')}; "
            f"overlay permissions: "
            f"{player.get('pip_overlay_wiring', {}).get('overlay_permissions')}",
            f"- ExternalPlayback manifest: "
            f"{player.get('external_playback_intent_contract', {}).get('manifest_activities')}",
        ]

    ads = section("ads_webview_network")
    lines += ["", "## 4. Ads / WebView / network", ""]
    if "error" in ads:
        lines.append(f"- ERROR: {ads['error']}")
    else:
        wiring = ads.get("mintegral_admaven_wiring", {})
        bridge = ads.get("js_bridge_interfaces", {})
        tls = ads.get("tls_pinning_and_cleartext", {})
        fb = ads.get("firebase_analytics", {})
        lines += [
            f"- Mintegral package classes: "
            f"{wiring.get('mintegral_package_classes')}, AdMaven-touching: "
            f"{wiring.get('admaven_touching_classes')}, clusters: "
            f"{wiring.get('defpackage_clusters')}",
            f"- SDK hosts named: {wiring.get('sdk_hosts_named')}; "
            f"unknown host shapes: {wiring.get('unknown_host_shapes')}",
            f"- JS bridge interfaces: {bridge.get('interface_names')}; "
            f"classes with bridge: {bridge.get('classes_with_bridge')}",
            f"- WebView settings literals: "
            f"{bridge.get('webview_settings_literals')}",
            f"- OkHttp interceptor-touching classes: "
            f"{ads.get('okhttp_interceptor_census', {}).get('interceptor_touching_classes')}; "
            f"endpoint shapes: "
            f"{list(ads.get('okhttp_interceptor_census', {}).get('retrofit_endpoint_shapes', {}))[:15]}",
            f"- TLS pinning: {tls.get('pinning_verdict')}; cleartext flag: "
            f"{tls.get('manifest_cleartext_flag')}; NSC: "
            f"{tls.get('network_security_config')}",
            f"- Firebase events: {list(fb.get('event_names', {}))[:25]}; "
            f"remote-config keys: "
            f"{list(fb.get('remote_config_key_names', {}))[:25]}; "
            f"identity shape: {fb.get('project_identity_shape')}",
        ]

    screens = section("screens_inventory")
    lines += ["", "## 5. Screens inventory + feature delta", ""]
    if "error" in screens:
        lines.append(f"- ERROR: {screens['error']}")
    else:
        layout = screens.get("layout_census", {})
        delta = screens.get("feature_delta_vs_cricdesk", {})
        lines += [
            f"- layouts: {layout.get('total')} by prefix "
            f"{layout.get('by_prefix')}",
            f"- strings: {screens.get('strings_census', {}).get('total_names')} "
            f"names, safe UI labels "
            f"{screens.get('strings_census', {}).get('safe_ui_label_count')}",
            f"- activity/fragment classes: "
            f"{screens.get('activity_fragment_class_count')}; manifest: "
            f"{screens.get('manifest_summary', {}).get('component_counts')}, "
            f"launchers {screens.get('manifest_summary', {}).get('launcher_activities')}",
            f"- menus: {screens.get('drawer_menu', {}).get('menus')}",
            f"- settings preference XML: "
            f"{screens.get('settings_keys_shape', {}).get('preference_xml')}",
            f"- dialog layouts: "
            f"{screens.get('dialog_labels', {}).get('dialog_layout_names')}; "
            f"dialog title labels: "
            f"{screens.get('dialog_labels', {}).get('title_labels_from_string_refs')}",
            "", "| feature | evidence | CricDesk | legal | flag |",
            "|---|---|---|---|---|",
        ]
        for r in delta.get("rows", []):
            lines.append(
                f"| {r['feature']} | {r['evidence']} ({r['evidence_count']}) "
                f"| {r['cricdesk_status']} | {r['legal_to_clone']} "
                f"| {'FLAG' if r['flag_legal_feature_cricdesk_lacks'] else ''} |")
        lines += ["", "- **legal features CricDesk lacks (flagged):** "
                  + ", ".join(delta.get(
                      "flagged_legal_features_cricdesk_lacks", []))]
    lines.append("")
    return redact_text("\n".join(lines)) + "\n"


def run_section(name, fn, sections):
    try:
        sections[name] = fn()
    except Exception:
        sections[name] = {"error": traceback.format_exc(limit=3)[-1500:]}
        print(f"deep3: section {name} failed (recorded, not fatal)",
              file=sys.stderr, flush=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--apk", required=True)
    ap.add_argument("--jadx-dir", default="out/jadx")
    ap.add_argument("--out-dir", default="out")
    args = ap.parse_args(argv)

    apk_path = Path(args.apk)
    jadx_dir, out_dir = Path(args.jadx_dir), Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    sections = {}

    scan = SourceScan()
    scan_error = None
    try:
        scan, scan_error = scan_sources(jadx_dir)
    except Exception:
        scan_error = traceback.format_exc(limit=3)[-1500:]
    if scan_error:
        sections["source_scan"] = {"error": scan_error}

    manifest, resources, apk_inv = {}, {}, {}
    try:
        manifest = manifest_section(jadx_dir)
    except Exception:
        manifest = {"error": traceback.format_exc(limit=3)[-800:],
                    "components": {}, "permissions": []}
    try:
        resources = resources_section(jadx_dir)
    except Exception:
        resources = {"error": traceback.format_exc(limit=3)[-800:],
                     "layout_names": [], "strings": {}}
    try:
        apk_inv = apk_inventory(apk_path)
    except Exception:
        apk_inv = {"error": traceback.format_exc(limit=3)[-800:]}

    assignments = {}

    def do_clustering():
        section, found = clustering_v2(scan)
        assignments.update(found)
        return section

    run_section("clustering_v2", do_clustering, sections)
    run_section("config_path", lambda: config_path(scan, assignments),
                sections)
    run_section("player_depth",
                lambda: player_depth(scan, assignments, manifest), sections)
    run_section("ads_webview_network",
                lambda: ads_webview_network(scan, assignments, manifest,
                                            resources),
                sections)
    run_section("screens_inventory",
                lambda: screens_inventory(scan, assignments, manifest,
                                          resources, apk_inv),
                sections)

    deep = {
        "apk": apk_path.name,
        "jadx_dir": str(jadx_dir),
        "total_java_files": scan.total_files,
        "truncated_large_files": scan.truncated_files,
        "read_errors": scan.read_errors,
        "package_counts_top": capped(scan.package_counts, 40),
        "boundary": "structure/shape only; no stream URLs, keys, tokens, "
                    "decrypted values; SDK hosts named, app hosts shape",
        "sections": sections,
        "section_errors": sorted(
            name for name, sec in sections.items()
            if isinstance(sec, dict) and "error" in sec),
    }
    deep = redact_obj(deep)
    json_path = out_dir / "deep3-sources.json"
    md_path = out_dir / "deep3-sources.md"
    json_path.write_text(
        json.dumps(deep, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8")
    md_path.write_text(render_md(deep), encoding="utf-8")

    cl = sections.get("clustering_v2") or {}
    print(f"deep3: wrote {json_path} + {md_path} "
          f"(java_files={scan.total_files}, "
          f"defpackage_assigned={cl.get('assigned_total')}/"
          f"{cl.get('decompiled_defpackage_classes')} "
          f"delta_vs_round2={cl.get('delta_vs_round2_assigned')}, "
          f"section_errors={deep['section_errors']})", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
