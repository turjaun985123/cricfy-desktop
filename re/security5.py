#!/usr/bin/env python3
"""RE round 5 slice D, leg 2: security surface deep census. CI only.

Static + manifest deep census from the hash-gated v7.5 APK, plus an
optional synthetic exported-intent fuzz mode for the emulator job.

Static legs (each isolated; a failing leg records its error):
  1. exported_surface   every component with explicit/implicit exported
                        state (targetSdk-aware inference), intent-filter
                        actions/categories/data shape, permission guard,
                        provider authorities/grant flags, alias targets.
  2. deeplinks          scheme census; http/https hosts redacted
                        unless SDK-allowlisted (redact4); path shape.
  3. webview            code-fingerprint census over jadx sources
                        (dex string-table fallback): JS enable, file /
                        content access, universal access from file
                        URLs, mixed content, safe browsing, JS bridges
                        (addJavascriptInterface), WebViewClient
                        SSL-error handling shape, cleartext loads.
  4. permission_usage   manifest permission -> code-usage fingerprint
                        mapping shape (API vocabulary per permission),
                        dangerous/signature/normal classification,
                        declared-but-no-fingerprint and
                        fingerprint-but-undeclared deltas.
  5. cleartext          manifest usesCleartextTraffic + NSC presence
                        (res/xml inventory shape), code shapes
                        (http:// string count by host shape, cleartext
                        API fingerprints). Hosts redacted unless SDK.
  6. backup_extraction  allowBackup, dataExtractionRules,
                        fullBackupContent presence (manifest + res/xml
                        shape), debuggable, extractNativeLibs.
  7. intent_safety      intent-redirection fingerprints (forwarding
                        caller-supplied Intent/Parcelable extras into
                        startActivity/startService/sendBroadcast),
                        PendingIntent mutability flags census,
                        mutable/immutable ratio shape.
  8. overlay_tapjacking SYSTEM_ALERT_WINDOW declaration + usage shape,
                        filterTouchesWhenObscured / obscured-window
                        fingerprints, hideOverlayWindows.
  9. findings           shape/severity rationale list derived from the
                        above. No exploit payloads, no bypass steps.

--emulator mode (coordinator wires into the emulator job): synthetic
exported-intent fuzz PLAN execution -- harmless empty intents only
(no extras, no data URIs, no catalogue playback) fired via adb at
exported activities/services/receivers discovered from the manifest;
crash/accept census from exit codes, foreground package and logcat
FATAL shape. Providers are census-only (never queried). An optional
legal test HLS may be sent ONLY when the coordinator supplies both
--test-hls-url (a public legal test stream) and --test-hls-extra-key
(the documented extra name); this script never guesses extra keys.
Without --emulator, the same plan is emitted as data (fuzz_plan).

Exit 0 with evidence; nonzero ONLY on baseline hash-gate failure
(or, in --emulator mode, adb entirely unavailable is recorded, not
fatal -- the plan + static census still write).

HARD BOUNDARY: shape only. No stream/config values, keys, tokens,
backend hosts (SDK hosts may stay named per redact4), no operator
identification, no exploit payloads or bypass instructions. String
literal values from sources are never emitted; only fingerprint
counts and example class names. Final redact4 sweep + residual scan
over every output byte (APK SHA-256 restored as identity evidence,
allowlisted in the scan exactly as in diff5.py).

Reuse by import: deep4_static (AXML string pool/values, jadx manifest
fallback pieces, signer), census (SDK fingerprints), redact4.
Stdlib only. No local runs: CI is the judge.
"""

import argparse
import collections
import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
import time
import traceback
import urllib.parse
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import census as census_mod   # noqa: E402
import deep4_static as d4     # noqa: E402
import redact4                # noqa: E402

BASELINE = {
    "package": "app.cricfy.tv",
    "version_name": "7.5",
    "version_code": 54,
    "size_bytes": 20168036,
    "sha256": "43293f09dcd1a7090b9469305f90b46944fffaf440329c1b9e7876698b31b8ba",
}
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_SOURCE_BYTES = 2 * 1024 * 1024


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def capped(counter, n=30):
    return dict(counter.most_common(n))


# ---------------------------------------------------------------------------
# Full manifest model: jadx XML preferred, own AXML tree parser fallback
# (deep4's manifest_from_axml is flat and drops exported/filters, so the
# fallback here keeps the element tree: start/end chunks + stack).
# ---------------------------------------------------------------------------

def axml_tree(data):
    if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != 0x0003:
        return None
    strings = []
    root = {"tag": "(root)", "attrs": {}, "children": []}
    stack = [root]
    off = struct.unpack_from("<H", data, 2)[0]
    while off + 8 <= len(data):
        chunk_type, _header_size, chunk_size = struct.unpack_from(
            "<HHI", data, off)
        if chunk_size < 8:
            break
        if chunk_type == 0x0001:
            strings = d4._axml_string_pool(data, off)
        elif chunk_type == 0x0102:      # start element
            try:
                _ns, name_idx = struct.unpack_from("<II", data, off + 16)
                attr_start, attr_size, attr_count = struct.unpack_from(
                    "<HHH", data, off + 24)
                tag = strings[name_idx] if name_idx < len(strings) else "?"
                attrs = {}
                base = off + 16 + attr_start
                for i in range(attr_count):
                    a = base + i * attr_size
                    _ans, aname, araw = struct.unpack_from("<III", data, a)
                    _vsize, _zero, vtype, vdata = struct.unpack_from(
                        "<HBBI", data, a + 12)
                    local = strings[aname] if aname < len(strings) else "?"
                    attrs[local] = d4._axml_value(strings, araw, vtype,
                                                  vdata)
                node = {"tag": tag, "attrs": attrs, "children": []}
                stack[-1]["children"].append(node)
                stack.append(node)
            except (IndexError, struct.error):
                pass
        elif chunk_type == 0x0103:      # end element
            if len(stack) > 1:
                stack.pop()
        off += chunk_size
    for child in root["children"]:
        if child["tag"] == "manifest":
            return child
    return root["children"][0] if root["children"] else None


def xml_tree(path):
    def convert(el):
        attrs = {}
        for k, v in el.attrib.items():
            attrs[k.replace(ANDROID_NS, "")] = v
        return {"tag": el.tag, "attrs": attrs,
                "children": [convert(c) for c in el]}
    return convert(ET.parse(path).getroot())


def load_manifest_tree(apk_path, jadx_dir):
    for cand in (Path(jadx_dir) / "resources" / "AndroidManifest.xml",
                 Path(jadx_dir) / "AndroidManifest.xml"):
        if cand.is_file():
            try:
                return xml_tree(cand), "jadx-xml"
            except ET.ParseError:
                break
    try:
        with zipfile.ZipFile(apk_path) as zf:
            data = zf.read("AndroidManifest.xml")
    except (KeyError, zipfile.BadZipFile, OSError) as exc:
        return None, f"manifest unreadable: {type(exc).__name__}"
    tree = axml_tree(data)
    return tree, "axml-tree" if tree else "axml-tree-failed"


def truthy(v):
    return str(v).lower() == "true" if v is not None else None


def manifest_model(tree):
    """Normalised manifest facts used by every leg."""
    m = {"package": None, "version_name": None, "version_code": None,
         "min_sdk": None, "target_sdk": None, "permissions": [],
         "permission_details": [], "features": [], "application": {},
         "meta_data_names": [], "components": []}
    if not tree:
        m["error"] = "no manifest tree"
        return m
    a = tree["attrs"]
    m["package"] = a.get("package")
    m["version_name"] = a.get("versionName")
    m["version_code"] = a.get("versionCode")
    app = None
    for child in tree["children"]:
        tag, ca = child["tag"], child["attrs"]
        if tag == "uses-sdk":
            m["min_sdk"] = ca.get("minSdkVersion")
            m["target_sdk"] = ca.get("targetSdkVersion")
            m["max_sdk"] = ca.get("maxSdkVersion")
        elif tag in ("uses-permission", "uses-permission-sdk-23"):
            if ca.get("name"):
                m["permissions"].append(ca["name"])
                m["permission_details"].append({
                    "name": ca["name"],
                    "max_sdk_version": ca.get("maxSdkVersion"),
                    "uses_permission_flags": ca.get("usesPermissionFlags"),
                })
        elif tag == "uses-feature" and ca.get("name"):
            m["features"].append(ca["name"])
        elif tag == "application":
            app = child
    m["permissions"] = sorted(set(m["permissions"]))
    m["features"] = sorted(set(m["features"]))
    try:
        target_sdk = int(m["target_sdk"])
    except (TypeError, ValueError):
        target_sdk = None
    m["target_sdk_int"] = target_sdk
    if app is not None:
        aa = app["attrs"]
        m["application"] = {k: aa[k] for k in (
            "name", "debuggable", "allowBackup", "usesCleartextTraffic",
            "networkSecurityConfig", "dataExtractionRules",
            "fullBackupContent", "extractNativeLibs", "largeHeap",
            "requestLegacyExternalStorage", "preserveLegacyExternalStorage",
            "allowNativeHeapPointerTagging", "enableOnBackInvokedCallback",
            "localeConfig", "appCategory") if aa.get(k) is not None}
        for child in app["children"]:
            tag, ca = child["tag"], child["attrs"]
            if tag == "meta-data" and ca.get("name"):
                m["meta_data_names"].append(ca["name"])  # names only
            elif tag in ("activity", "activity-alias", "service",
                         "receiver", "provider"):
                filters = []
                for f in child["children"]:
                    if f["tag"] != "intent-filter":
                        continue
                    actions, categories, data_rows = [], [], []
                    for part in f["children"]:
                        pa = part["attrs"]
                        if part["tag"] == "action" and pa.get("name"):
                            actions.append(pa["name"])
                        elif part["tag"] == "category" and pa.get("name"):
                            categories.append(pa["name"])
                        elif part["tag"] == "data":
                            row = {k: pa[k] for k in (
                                "scheme", "host", "port", "mimeType",
                                "path", "pathPrefix", "pathPattern",
                                "pathSuffix", "pathAdvancedPattern")
                                if pa.get(k)}
                            if row:
                                data_rows.append(row)
                    filters.append({
                        "actions": actions, "categories": categories,
                        "data": data_rows,
                        "auto_verify": truthy(f["attrs"].get("autoVerify")),
                        "priority": f["attrs"].get("priority"),
                    })
                explicit = truthy(ca.get("exported"))
                # Implicit-export inference (pre-Android-12 semantics;
                # targetSdk>=31 requires explicit exported when a
                # filter exists, so explicit should dominate there).
                if explicit is not None:
                    exported, basis = explicit, "explicit"
                elif tag == "provider":
                    # Providers: exported by default only when
                    # targetSdk <= 16.
                    exported = bool(target_sdk is not None
                                    and target_sdk <= 16)
                    basis = "provider-default-by-target-sdk"
                elif filters:
                    exported, basis = True, "implicit-intent-filter"
                else:
                    exported, basis = False, "implicit-no-filter"
                m["components"].append({
                    "type": tag,
                    "name": ca.get("name"),
                    "exported": exported,
                    "exported_basis": basis,
                    "permission": ca.get("permission"),
                    "read_permission": ca.get("readPermission"),
                    "write_permission": ca.get("writePermission"),
                    "authorities": ca.get("authorities"),
                    "grant_uri_permissions": truthy(
                        ca.get("grantUriPermissions")),
                    "target_activity": ca.get("targetActivity"),
                    "enabled": truthy(ca.get("enabled")),
                    "direct_boot_aware": truthy(ca.get("directBootAware")),
                    "process": ca.get("process"),
                    "intent_filters": filters,
                })
    m["meta_data_names"] = sorted(set(m["meta_data_names"]))
    m["component_counts"] = dict(collections.Counter(
        c["type"] for c in m["components"]))
    return m


def host_or_shape(host):
    """SDK hosts named; everything else shape (labels + TLD)."""
    if not host:
        return None
    host = host.lower().rstrip(".")
    if redact4.is_sdk_host(host):
        return host
    labels = host.split(".")
    return f"[{len(labels)}-label-host .{labels[-1]}]" if len(labels) > 1 \
        else "[single-label-host]"


def exported_surface(m):
    rows = []
    for c in m["components"]:
        if not c["exported"]:
            continue
        actions = sorted({a for f in c["intent_filters"]
                          for a in f["actions"]})
        categories = sorted({x for f in c["intent_filters"]
                             for x in f["categories"]})
        schemes = sorted({d["scheme"] for f in c["intent_filters"]
                          for d in f["data"] if d.get("scheme")})
        rows.append({
            "type": c["type"], "name": c["name"],
            "exported_basis": c["exported_basis"],
            "permission_guard": c["permission"]
            or c["read_permission"] or c["write_permission"],
            "guarded": bool(c["permission"] or c["read_permission"]
                            or c["write_permission"]),
            "authorities_present": bool(c["authorities"]),
            "grant_uri_permissions": c["grant_uri_permissions"],
            "target_activity": c["target_activity"],
            "filter_count": len(c["intent_filters"]),
            "actions": actions, "categories": categories,
            "data_schemes": schemes,
            "auto_verify": any(f["auto_verify"]
                               for f in c["intent_filters"]),
        })
    by_type = collections.Counter(r["type"] for r in rows)
    return {
        "exported_count": len(rows),
        "exported_by_type": dict(by_type),
        "total_components": len(m["components"]),
        "component_counts": m["component_counts"],
        "unguarded_exported_count": sum(1 for r in rows
                                        if not r["guarded"]),
        "implicitly_exported_count": sum(
            1 for r in rows if r["exported_basis"].startswith("implicit")),
        "exported": rows,
        "note": "guarded = android:permission/read/writePermission on "
                "the component; runtime checks inside the component "
                "are not visible statically",
    }


def deeplinks(m):
    schemes = collections.Counter()
    hosts = collections.Counter()
    rows = []
    for c in m["components"]:
        for f in c["intent_filters"]:
            for d in f["data"]:
                scheme = d.get("scheme")
                if scheme:
                    schemes[scheme] += 1
                if scheme in ("http", "https") and d.get("host"):
                    hosts[host_or_shape(d["host"])] += 1
                    rows.append({
                        "component": c["name"], "scheme": scheme,
                        "host": host_or_shape(d["host"]),
                        "host_is_sdk": redact4.is_sdk_host(d["host"]),
                        "path_shape": ("/" + d["pathPrefix"].strip("/")
                                       .split("/")[0]
                                       if d.get("pathPrefix") else None),
                        "auto_verify": f["auto_verify"],
                        "browsable": "android.intent.category.BROWSABLE"
                        in f["categories"],
                    })
    return {"scheme_counts": dict(schemes),
            "http_https_host_shapes": capped(hosts),
            "http_https_links": rows[:60]}


# ---------------------------------------------------------------------------
# Code fingerprint census (jadx sources; dex strings fallback)
# ---------------------------------------------------------------------------

FINGERPRINTS = {
    # WebView
    "webview_type": r"\bWebView\b",
    "webview_set_java_script_enabled": r"setJavaScriptEnabled\s*\(",
    "webview_js_enabled_true": r"setJavaScriptEnabled\s*\(\s*true",
    "webview_js_enabled_false": r"setJavaScriptEnabled\s*\(\s*false",
    "webview_add_js_interface": r"addJavascriptInterface\s*\(",
    "webview_remove_js_interface": r"removeJavascriptInterface\s*\(",
    "webview_set_allow_file_access": r"setAllowFileAccess\s*\(",
    "webview_allow_file_access_true": r"setAllowFileAccess\s*\(\s*true",
    "webview_set_allow_content_access": r"setAllowContentAccess\s*\(",
    "webview_allow_content_access_true":
        r"setAllowContentAccess\s*\(\s*true",
    "webview_universal_access_file_urls":
        r"setAllowUniversalAccessFromFileURLs\s*\(",
    "webview_universal_access_true":
        r"setAllowUniversalAccessFromFileURLs\s*\(\s*true",
    "webview_file_access_from_file_urls":
        r"setAllowFileAccessFromFileURLs\s*\(",
    "webview_mixed_content_mode": r"setMixedContentMode\s*\(",
    "webview_mixed_always_allow": r"MIXED_CONTENT_ALWAYS_ALLOW",
    "webview_mixed_compatibility": r"MIXED_CONTENT_COMPATIBILITY_MODE",
    "webview_mixed_never_allow": r"MIXED_CONTENT_NEVER_ALLOW",
    "webview_safe_browsing": r"setSafeBrowsingEnabled\s*\(",
    "webview_safe_browsing_false": r"setSafeBrowsingEnabled\s*\(\s*false",
    "webview_dom_storage": r"setDomStorageEnabled\s*\(",
    "webview_database_enabled": r"setDatabaseEnabled\s*\(",
    "webview_geolocation": r"setGeolocationEnabled\s*\(",
    "webview_load_url": r"\.loadUrl\s*\(",
    "webview_load_data": r"\.loadData(?:WithBaseURL)?\s*\(",
    "webview_evaluate_javascript": r"evaluateJavascript\s*\(",
    "webview_client_ssl_error": r"onReceivedSslError",
    "webview_ssl_handler_proceed": r"\.proceed\s*\(\s*\)",
    "webview_should_override_url": r"shouldOverrideUrlLoading",
    "webview_set_web_contents_debugging":
        r"setWebContentsDebuggingEnabled\s*\(",
    # Intent safety
    "intent_get_parcelable_extra": r"getParcelableExtra\s*\(",
    "intent_get_intent_extra_shape":
        r"getParcelableExtra\s*\([^)]*Intent",
    "intent_forward_start_activity": r"startActivity\s*\(",
    "intent_forward_start_service": r"startService\s*\(|startForegroundService\s*\(",
    "intent_forward_send_broadcast": r"sendBroadcast\s*\(",
    "pending_intent_create":
        r"PendingIntent\.(?:getActivity|getService|getBroadcast|"
        r"getForegroundService)\s*\(",
    "pending_intent_flag_immutable": r"FLAG_IMMUTABLE",
    "pending_intent_flag_mutable": r"FLAG_MUTABLE",
    "pending_intent_flag_update_current": r"FLAG_UPDATE_CURRENT",
    "pending_intent_flag_cancel_current": r"FLAG_CANCEL_CURRENT",
    # Overlay / tapjacking
    "overlay_type_application_overlay": r"TYPE_APPLICATION_OVERLAY",
    "overlay_type_phone": r"TYPE_PHONE\b",
    "overlay_can_draw_overlays": r"canDrawOverlays\s*\(",
    "overlay_action_manage": r"ACTION_MANAGE_OVERLAY_PERMISSION",
    "tapjacking_filter_touches_obscured":
        r"filterTouchesWhenObscured|setFilterTouchesWhenObscured",
    "tapjacking_window_obscured_flag": r"FLAG_WINDOW_IS_OBSCURED",
    "tapjacking_hide_overlay_windows": r"hideOverlayWindows",
    # Cleartext / TLS shape
    "tls_certificate_pinner": r"CertificatePinner",
    "tls_hostname_verifier": r"HostnameVerifier",
    "tls_trust_manager": r"X509TrustManager|TrustManagerFactory",
    "tls_ssl_context": r"SSLContext",
    "cleartext_network_security_policy":
        r"NetworkSecurityPolicy|isCleartextTrafficPermitted",
}
COMPILED = {k: re.compile(v) for k, v in FINGERPRINTS.items()}

# Permission -> API vocabulary fingerprints (shape mapping only).
PERMISSION_APIS = {
    "android.permission.INTERNET": [r"OkHttpClient", r"HttpURLConnection",
                                    r"\bSocket\s*\("],
    "android.permission.ACCESS_NETWORK_STATE":
        [r"ConnectivityManager", r"getActiveNetwork"],
    "android.permission.ACCESS_WIFI_STATE": [r"WifiManager"],
    "android.permission.CHANGE_WIFI_STATE": [r"WifiManager"],
    "android.permission.POST_NOTIFICATIONS":
        [r"NotificationManager", r"NotificationCompat"],
    "android.permission.FOREGROUND_SERVICE":
        [r"startForeground\s*\(", r"ServiceCompat"],
    "android.permission.WAKE_LOCK": [r"PowerManager", r"WakeLock"],
    "android.permission.SYSTEM_ALERT_WINDOW":
        [r"TYPE_APPLICATION_OVERLAY", r"canDrawOverlays"],
    "android.permission.REQUEST_INSTALL_PACKAGES":
        [r"PackageInstaller", r"ACTION_INSTALL_PACKAGE",
         r"canRequestPackageInstalls"],
    "android.permission.QUERY_ALL_PACKAGES":
        [r"getInstalledPackages", r"queryIntentActivities"],
    "android.permission.READ_EXTERNAL_STORAGE":
        [r"getExternalStorage", r"MediaStore"],
    "android.permission.WRITE_EXTERNAL_STORAGE":
        [r"getExternalStorage", r"MediaStore"],
    "android.permission.READ_MEDIA_IMAGES": [r"MediaStore\.Images"],
    "android.permission.READ_MEDIA_VIDEO": [r"MediaStore\.Video"],
    "android.permission.CAMERA": [r"CameraManager", r"\bCamera\b"],
    "android.permission.RECORD_AUDIO": [r"AudioRecord", r"MediaRecorder"],
    "android.permission.ACCESS_FINE_LOCATION":
        [r"LocationManager", r"FusedLocationProviderClient"],
    "android.permission.ACCESS_COARSE_LOCATION":
        [r"LocationManager", r"FusedLocationProviderClient"],
    "android.permission.BLUETOOTH": [r"BluetoothAdapter"],
    "android.permission.BLUETOOTH_CONNECT": [r"BluetoothAdapter",
                                             r"BluetoothDevice"],
    "android.permission.NFC": [r"NfcAdapter"],
    "android.permission.VIBRATE": [r"Vibrator"],
    "android.permission.RECEIVE_BOOT_COMPLETED": [r"BOOT_COMPLETED"],
    "android.permission.SCHEDULE_EXACT_ALARM":
        [r"setExact", r"canScheduleExactAlarms"],
    "android.permission.USE_EXACT_ALARM": [r"setExact"],
    "android.permission.MANAGE_EXTERNAL_STORAGE":
        [r"isExternalStorageManager", r"MANAGE_EXTERNAL_STORAGE"],
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE":
        [r"NotificationListenerService"],
    "android.permission.BIND_ACCESSIBILITY_SERVICE":
        [r"AccessibilityService"],
    "android.permission.READ_PHONE_STATE": [r"TelephonyManager"],
    "android.permission.GET_ACCOUNTS": [r"AccountManager"],
    "android.permission.AUTHENTICATE_ACCOUNTS": [r"AccountManager"],
}
DANGEROUS = {
    "android.permission.CAMERA", "android.permission.RECORD_AUDIO",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_CONTACTS", "android.permission.READ_SMS",
    "android.permission.SEND_SMS", "android.permission.CALL_PHONE",
    "android.permission.GET_ACCOUNTS", "android.permission.BODY_SENSORS",
    "android.permission.ACTIVITY_RECOGNITION",
    "android.permission.BLUETOOTH_CONNECT",
    "android.permission.BLUETOOTH_SCAN",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.NEARBY_WIFI_DEVICES",
}
SPECIAL = {
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.SCHEDULE_EXACT_ALARM",
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
    "android.permission.BIND_VPN_SERVICE",
    "android.permission.BIND_DEVICE_ADMIN",
}


def scan_code(jadx_dir, apk_path):
    """One pass over jadx Java sources; dex string fallback markers.
    Returns fingerprint counts + example classes (names only), http
    host shapes, and the set of class names for permission mapping."""
    sources = Path(jadx_dir) / "sources"
    out = {"sources_found": sources.is_dir(), "java_files": 0,
           "fingerprints": {}, "http_host_shapes": {},
           "https_host_shapes": {}, "permission_api_hits": {}}
    counts = collections.Counter()
    examples = collections.defaultdict(list)
    http_hosts, https_hosts = collections.Counter(), collections.Counter()
    perm_counts = collections.Counter()
    perm_examples = collections.defaultdict(list)
    perm_res = {p: [re.compile(x) for x in pats]
                for p, pats in PERMISSION_APIS.items()}
    url_re = re.compile(r"(https?)://([A-Za-z0-9.\-]+)")
    if sources.is_dir():
        for path in sorted(sources.rglob("*.java")):
            try:
                if path.stat().st_size > MAX_SOURCE_BYTES:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            out["java_files"] += 1
            rel = path.relative_to(sources)
            fqcn = ".".join(rel.parts)[:-len(".java")]
            for name, rx in COMPILED.items():
                n = len(rx.findall(text))
                if n:
                    counts[name] += n
                    if len(examples[name]) < 8:
                        examples[name].append(fqcn)
            for scheme, host in url_re.findall(text):
                shape = host_or_shape(host)
                (http_hosts if scheme == "http"
                 else https_hosts)[shape] += 1
            for perm, rxs in perm_res.items():
                if any(rx.search(text) for rx in rxs):
                    perm_counts[perm] += 1
                    if len(perm_examples[perm]) < 5:
                        perm_examples[perm].append(fqcn)
    else:
        # Dex string-table fallback: marker presence only (counts are
        # string-table hits, labelled as such -- weaker evidence).
        out["fallback"] = "dex-string-table"
        try:
            with zipfile.ZipFile(apk_path) as zf:
                for name in zf.namelist():
                    if not d4.DEX_RE.fullmatch(name):
                        continue
                    row = d4.dex_census(zf.read(name))
                    for s in row.get("_strings_lower") or []:
                        for fname in FINGERPRINTS:
                            needle = fname.split("_")[-1]
                            if needle in s:
                                counts[fname] += 1
        except (zipfile.BadZipFile, OSError) as exc:
            out["fallback_error"] = type(exc).__name__
    out["fingerprints"] = {
        name: {"count": counts.get(name, 0),
               "example_classes": examples.get(name, [])}
        for name in FINGERPRINTS}
    out["http_host_shapes"] = capped(http_hosts)
    out["http_url_string_total"] = sum(http_hosts.values())
    out["https_host_shapes"] = capped(https_hosts)
    out["permission_api_hits"] = {
        p: {"files": perm_counts.get(p, 0),
            "example_classes": perm_examples.get(p, [])}
        for p in PERMISSION_APIS}
    return out


def permission_usage(m, code):
    declared = m["permissions"]
    rows = []
    for perm in declared:
        hits = code["permission_api_hits"].get(perm)
        rows.append({
            "permission": perm,
            "protection_shape": ("special-app-op" if perm in SPECIAL
                                 else "dangerous" if perm in DANGEROUS
                                 else "normal-or-signature"),
            "api_fingerprint_files": hits["files"] if hits else None,
            "api_example_classes": hits["example_classes"] if hits else [],
            "mapping": ("fingerprinted" if hits and hits["files"]
                        else "declared-no-fingerprint"
                        if hits else "no-vocabulary-for-permission"),
        })
    undeclared = [p for p, h in code["permission_api_hits"].items()
                  if h["files"] and p not in declared]
    return {"declared_count": len(declared), "rows": rows,
            "dangerous_declared": [p for p in declared if p in DANGEROUS],
            "special_declared": [p for p in declared if p in SPECIAL],
            "api_fingerprint_but_undeclared": undeclared,
            "note": "fingerprint absence != unused (reflection/native/"
                    "SDK-internal use is invisible); presence != "
                    "reachable at runtime"}


def res_xml_inventory(apk_path, jadx_dir):
    """res/xml shape from jadx resources (names) + APK entry names."""
    names = set()
    res = Path(jadx_dir) / "resources" / "res"
    if res.is_dir():
        for p in res.rglob("*.xml"):
            if p.parent.name.startswith("xml"):
                names.add(p.name)
    try:
        with zipfile.ZipFile(apk_path) as zf:
            for n in zf.namelist():
                if re.match(r"res/xml[^/]*/", n):
                    names.add(Path(n).name)
    except (zipfile.BadZipFile, OSError):
        pass
    return sorted(names)


def backup_cleartext(m, apk_path, jadx_dir, code):
    app = m["application"]
    xml_names = res_xml_inventory(apk_path, jadx_dir)
    nsc_ref = app.get("networkSecurityConfig")
    return {
        "application_flags": app,
        "allow_backup": truthy(app.get("allowBackup")),
        "debuggable": truthy(app.get("debuggable")),
        "uses_cleartext_traffic": truthy(app.get("usesCleartextTraffic")),
        "network_security_config_ref_present": bool(nsc_ref),
        "network_security_config_ref_shape":
            "@xml/<name>" if nsc_ref and "xml" in str(nsc_ref)
            else ("resource-ref" if nsc_ref else None),
        "data_extraction_rules_present": bool(
            app.get("dataExtractionRules")),
        "full_backup_content_present": bool(app.get("fullBackupContent")),
        "res_xml_names": xml_names[:80],
        "res_xml_count": len(xml_names),
        "nsc_like_res_xml": [n for n in xml_names
                             if re.search(r"(?i)network|security|nsc",
                                          n)],
        "backup_rules_like_res_xml": [n for n in xml_names
                                      if re.search(
                                          r"(?i)backup|extract|data_",
                                          n)],
        "http_url_strings_in_sources": code["http_url_string_total"],
        "http_host_shapes": code["http_host_shapes"],
        "https_host_shapes": code["https_host_shapes"],
        "cleartext_code_fingerprints": {
            k: code["fingerprints"][k]["count"] for k in (
                "cleartext_network_security_policy",
                "webview_mixed_always_allow",
                "webview_mixed_compatibility",
                "webview_mixed_never_allow")},
        "tls_fingerprints": {
            k: code["fingerprints"][k] for k in (
                "tls_certificate_pinner", "tls_hostname_verifier",
                "tls_trust_manager", "tls_ssl_context",
                "webview_client_ssl_error",
                "webview_ssl_handler_proceed")},
        "note": "NSC content itself is not emitted; presence + res/xml "
                "name shape only. http:// string presence does not "
                "prove a cleartext request is made (comments, "
                "namespaces, dead code)",
    }


def findings(m, surface, links, code, perms, backup):
    fp = {k: v["count"] for k, v in code["fingerprints"].items()}
    out = []

    def add(fid, severity, title, evidence, rationale):
        out.append({"id": fid, "severity_shape": severity,
                    "title": title, "evidence": evidence,
                    "rationale": rationale})

    if surface["unguarded_exported_count"]:
        add("exported-unguarded", "medium",
            "Exported components without a permission guard",
            f"{surface['unguarded_exported_count']}/"
            f"{surface['exported_count']} exported unguarded",
            "any app can send intents to them; impact depends on "
            "extra/data handling inside each component (fuzz census "
            "measures crash/accept shape only)")
    if surface["implicitly_exported_count"]:
        add("exported-implicit", "low",
            "Implicitly exported components (intent-filter, no "
            "explicit exported flag)",
            f"{surface['implicitly_exported_count']} implicit",
            "easy to overlook in review; on targetSdk>=31 the build "
            "would have required explicit flags, so presence also "
            "dates the manifest style")
    if fp.get("webview_js_enabled_true"):
        add("webview-js", "medium",
            "WebView JavaScript explicitly enabled",
            f"setJavaScriptEnabled(true) x"
            f"{fp['webview_js_enabled_true']}",
            "JS in WebView widens the surface to whatever origins "
            "are loaded; severity rises sharply if a JS bridge or "
            "file access coexists")
    if fp.get("webview_add_js_interface"):
        add("webview-js-bridge", "high",
            "JavaScript bridge exposed to WebView content",
            f"addJavascriptInterface x{fp['webview_add_js_interface']}",
            "bridge methods are callable by loaded page JS; safe "
            "only with strict origin control (not visible statically)")
    else:
        add("webview-no-js-bridge", "info",
            "No JavaScript bridge fingerprint",
            "addJavascriptInterface x0",
            "matches round-4 'zero JS bridges'; JS-enabled WebView "
            "without a bridge is a materially smaller surface")
    if fp.get("webview_allow_file_access_true") or \
            fp.get("webview_universal_access_true"):
        add("webview-file-access", "high",
            "WebView file/universal access enabled",
            f"allowFileAccess(true) x"
            f"{fp.get('webview_allow_file_access_true', 0)}, "
            f"universalAccess(true) x"
            f"{fp.get('webview_universal_access_true', 0)}",
            "file-origin content reaching other origins/files is a "
            "classic WebView data-exposure shape")
    if fp.get("webview_mixed_always_allow"):
        add("webview-mixed-content", "medium",
            "Mixed content always allowed in WebView",
            f"MIXED_CONTENT_ALWAYS_ALLOW x"
            f"{fp['webview_mixed_always_allow']}",
            "https pages may load http subresources, weakening "
            "transport guarantees for WebView content")
    if fp.get("webview_safe_browsing_false"):
        add("webview-safe-browsing-off", "low",
            "WebView safe browsing explicitly disabled",
            f"setSafeBrowsingEnabled(false) x"
            f"{fp['webview_safe_browsing_false']}",
            "removes a platform phishing/malware check for loaded "
            "origins")
    if fp.get("webview_ssl_handler_proceed"):
        add("webview-ssl-proceed", "high",
            "SSL error handler proceed() fingerprint",
            f"proceed() x{fp['webview_ssl_handler_proceed']} "
            f"(onReceivedSslError x{fp.get('webview_client_ssl_error', 0)})",
            "if reachable from onReceivedSslError, certificate "
            "errors are ignored in WebView; co-occurrence in the "
            "same class (example_classes) is the tell -- verify "
            "manually, fingerprint alone is not proof")
    if backup["uses_cleartext_traffic"]:
        add("cleartext-allowed", "medium",
            "usesCleartextTraffic=true at application level",
            "manifest flag true; NSC present="
            f"{backup['network_security_config_ref_present']}",
            "cleartext HTTP permitted app-wide unless an NSC scopes "
            "it; combined with http:// string shapes this is the "
            "transport-exposure headline")
    if not backup["network_security_config_ref_present"]:
        add("no-nsc", "low", "No network security config",
            "networkSecurityConfig absent",
            "no declarative domain scoping/pinning; any pinning is "
            "code-level (SDK fingerprints) and unscoped by manifest")
    if backup["allow_backup"]:
        add("backup-allowed", "medium", "allowBackup=true",
            "manifest flag true",
            "app data extractable via backup transports where the "
            "platform still honours them")
    else:
        add("backup-disabled", "info", "allowBackup not true",
            f"allowBackup={backup['allow_backup']}, "
            f"dataExtractionRules="
            f"{backup['data_extraction_rules_present']}, "
            f"fullBackupContent="
            f"{backup['full_backup_content_present']}",
            "matches round-4 allowBackup=false; absence of "
            "extraction rules means platform defaults apply to "
            "device-transfer paths")
    if backup["debuggable"]:
        add("debuggable", "high", "debuggable=true in release manifest",
            "manifest flag true",
            "run-as / JDWP access to the app process on any device")
    if perms["special_declared"]:
        add("special-permissions", "medium",
            "Special/app-op permissions declared",
            ", ".join(perms["special_declared"]),
            "each is a user-granted capability with abuse shape "
            "(overlay, install, all-files, exact alarm, package "
            "visibility); usage fingerprints in permission_usage")
    if perms["dangerous_declared"]:
        add("dangerous-permissions", "low",
            "Dangerous (runtime) permissions declared",
            ", ".join(perms["dangerous_declared"]),
            "runtime-grant surface; check declared-vs-fingerprinted "
            "mapping for over-declaration")
    mut = fp.get("pending_intent_flag_mutable", 0)
    imm = fp.get("pending_intent_flag_immutable", 0)
    if mut:
        add("pending-intent-mutable", "medium",
            "Mutable PendingIntent fingerprints",
            f"FLAG_MUTABLE x{mut}, FLAG_IMMUTABLE x{imm}",
            "mutable PendingIntents handed to other apps can be "
            "filled in by the holder; risk depends on base intent "
            "explicitness (not resolved statically)")
    if fp.get("intent_get_intent_extra_shape"):
        add("intent-redirection-shape", "medium",
            "Caller-supplied Intent extra read fingerprint",
            f"getParcelableExtra(...Intent) x"
            f"{fp['intent_get_intent_extra_shape']}",
            "classic intent-redirection shape IF the extracted "
            "intent is then started; co-location with "
            "startActivity/startService in example classes is the "
            "tell, not proof")
    if "android.permission.SYSTEM_ALERT_WINDOW" in m["permissions"]:
        add("overlay-permission", "medium",
            "SYSTEM_ALERT_WINDOW declared",
            f"overlay fingerprints: TYPE_APPLICATION_OVERLAY x"
            f"{fp.get('overlay_type_application_overlay', 0)}, "
            f"canDrawOverlays x{fp.get('overlay_can_draw_overlays', 0)}, "
            f"filterTouchesWhenObscured x"
            f"{fp.get('tapjacking_filter_touches_obscured', 0)}",
            "overlay capability + tapjacking mitigations census; "
            "absence of obscured-touch filtering on sensitive UI "
            "is the residual shape")
    browsable = [r for r in links["http_https_links"] if r["browsable"]]
    if browsable:
        add("deeplink-browsable", "low",
            "Browsable http/https deep links",
            f"{len(browsable)} link shapes, autoVerify="
            f"{any(r['auto_verify'] for r in browsable)}",
            "web-triggerable entry points; unverified links can be "
            "claimed by other apps, verified links bind to the "
            "host's assetlinks (not checked here)")
    return out


# ---------------------------------------------------------------------------
# Exported-intent fuzz plan + emulator execution (harmless intents only)
# ---------------------------------------------------------------------------

def fuzz_plan(m):
    steps = []
    for c in m["components"]:
        if not c["exported"] or not c["name"]:
            continue
        name = c["name"]
        fqcn = name if "." in name else f"{m['package']}.{name}"
        if fqcn.startswith("."):
            fqcn = m["package"] + fqcn
        comp = f"{m['package']}/{fqcn}"
        if c["type"] in ("activity", "activity-alias"):
            steps.append({"component": comp, "type": c["type"],
                          "action_shape": "am start -n <component> "
                                          "(no extras, no data)"})
        elif c["type"] == "service":
            steps.append({"component": comp, "type": c["type"],
                          "action_shape": "am startservice -n "
                                          "<component> (no extras); "
                                          "foreground-service "
                                          "restrictions recorded, "
                                          "not bypassed"})
        elif c["type"] == "receiver":
            steps.append({"component": comp, "type": c["type"],
                          "action_shape": "am broadcast -n <component> "
                                          "(no action/extras beyond "
                                          "explicit component)"})
        elif c["type"] == "provider":
            steps.append({"component": comp, "type": c["type"],
                          "action_shape": "census-only: provider never "
                                          "queried (data-access "
                                          "surface recorded, not "
                                          "exercised)"})
    return {
        "plan": steps,
        "rules": [
            "empty intents only: no extras, no data URIs, no "
            "catalogue playback, no payloads",
            "providers census-only, never queried",
            "crash census = process death / FATAL EXCEPTION shape in "
            "logcat + am exit/stderr shape; accept census = component "
            "reached foreground / broadcast result shape",
            "legal test HLS only if coordinator supplies both "
            "--test-hls-url and --test-hls-extra-key; extra keys are "
            "never guessed",
            "app force-stopped between activity steps; logcat cleared "
            "per step; per-step timeout bounded",
        ],
    }


def adb_run(adb, argv, timeout):
    started = time.monotonic()
    try:
        proc = subprocess.run([adb] + argv, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=timeout)
        out = proc.stdout.decode("utf-8", "replace")
        return {"exit_code": proc.returncode,
                "output_shape": redact4.redact_text(out.strip())[:400],
                "duration_sec": round(time.monotonic() - started, 2),
                "_raw": out}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"error_kind": type(exc).__name__,
                "duration_sec": round(time.monotonic() - started, 2),
                "_raw": ""}


def run_emulator_fuzz(m, args):
    adb = shutil.which("adb") or args.adb
    result = {"mode": "emulator", "adb_found": bool(adb and
              Path(adb).exists()) if adb else False, "steps": []}
    if not result["adb_found"]:
        result["error"] = "adb not found; plan emitted, nothing fired"
        return result
    pkg = args.package or m["package"]
    if args.install:
        r = adb_run(adb, ["install", "-r", "-t", str(args.apk)],
                    args.step_timeout * 4)
        r.pop("_raw", None)
        result["install"] = r
    plan = fuzz_plan(m)["plan"][:args.max_fuzz_steps]
    for step in plan:
        if step["type"] == "provider":
            result["steps"].append({**step, "outcome": "census-only"})
            continue
        adb_run(adb, ["shell", "logcat", "-c"], 15)
        if step["type"] in ("activity", "activity-alias"):
            adb_run(adb, ["shell", "am", "force-stop", pkg], 15)
            argv = ["shell", "am", "start", "-n", step["component"]]
            if args.test_hls_url and args.test_hls_extra_key and \
                    "ExternalPlayback" in step["component"]:
                argv += ["--es", args.test_hls_extra_key,
                         args.test_hls_url]
                step = {**step, "legal_test_hls_sent": True}
        elif step["type"] == "service":
            argv = ["shell", "am", "startservice", "-n",
                    step["component"]]
        else:
            argv = ["shell", "am", "broadcast", "-n", step["component"]]
        r = adb_run(adb, argv, args.step_timeout)
        raw = r.pop("_raw", "")
        time.sleep(min(2.0, args.step_timeout / 5))
        log = adb_run(adb, ["shell", "logcat", "-d", "-t", "300"], 20)
        log_raw = log.pop("_raw", "")
        fatal = [ln for ln in log_raw.splitlines()
                 if "FATAL EXCEPTION" in ln or
                 (pkg in ln and "Process" in ln and "died" in ln)]
        pid = adb_run(adb, ["shell", "pidof", pkg], 10)
        pid.pop("_raw", None)
        outcome = ("crash-shape" if fatal else
                   "rejected-shape" if re.search(
                       r"(?i)error|exception|not exported|permission",
                       raw) else "accepted-shape")
        result["steps"].append({
            **step, "outcome": outcome, "am": r,
            "fatal_lines_shape": [redact4.redact_text(x.strip())[:200]
                                  for x in fatal[:5]],
            "process_alive_after": pid.get("exit_code") == 0,
        })
    result["outcome_counts"] = dict(collections.Counter(
        s["outcome"] for s in result["steps"]))
    result["note"] = ("harmless empty intents only; accepted-shape "
                      "means no immediate rejection/crash, not that "
                      "the component is safe with crafted extras "
                      "(never sent)")
    return result


def restore_digests(raw, redacted):
    restored = set()
    if isinstance(raw, dict) and isinstance(redacted, dict):
        for k, v in raw.items():
            if k not in redacted:
                continue
            if isinstance(v, str) and HEX64_RE.match(v) \
                    and "sha256" in k.lower():
                redacted[k] = v
                restored.add(v)
            else:
                restored |= restore_digests(v, redacted[k])
    elif isinstance(raw, list) and isinstance(redacted, list):
        for a, b in zip(raw, redacted):
            restored |= restore_digests(a, b)
    return restored


def render_md(doc):
    s = doc["sections"]
    lines = ["# Cricfy RE round 5 -- slice D leg 2: security surface",
             "",
             f"- Baseline v7.5 hash gate: "
             f"{doc['baseline']['hash_gate']}, sha256 "
             f"`{doc['baseline']['sha256']}`",
             f"- Manifest: {doc['manifest_method']}, package "
             f"{doc['manifest']['package']} "
             f"{doc['manifest']['version_name']} "
             f"({doc['manifest']['version_code']}), targetSdk "
             f"{doc['manifest']['target_sdk']}",
             "", "## Findings (shape/severity rationale)", "",
             "| id | severity | title | evidence |",
             "|---|---|---|---|"]
    for f in s.get("findings", []):
        lines.append(f"| {f['id']} | {f['severity_shape']} | "
                     f"{f['title']} | {f['evidence']} |")
    surf = s.get("exported_surface") or {}
    lines += ["", "## Exported surface", "",
              f"- Exported {surf.get('exported_count')}/"
              f"{surf.get('total_components')} "
              f"({surf.get('exported_by_type')}), unguarded "
              f"{surf.get('unguarded_exported_count')}, implicit "
              f"{surf.get('implicitly_exported_count')}"]
    for r in surf.get("exported", []):
        lines.append(f"  - {r['type']} `{r['name']}` "
                     f"({r['exported_basis']}, guarded={r['guarded']}, "
                     f"actions={r['actions']}, schemes="
                     f"{r['data_schemes']})")
    fp = (s.get("code_census") or {}).get("fingerprints") or {}
    lines += ["", "## WebView / intent / overlay fingerprints", ""]
    for k in sorted(fp):
        if fp[k]["count"]:
            lines.append(f"- {k}: {fp[k]['count']} "
                         f"e.g. {fp[k]['example_classes'][:3]}")
    b = s.get("backup_cleartext") or {}
    lines += ["", "## Backup / cleartext / NSC", "",
              f"- allowBackup={b.get('allow_backup')} debuggable="
              f"{b.get('debuggable')} cleartext="
              f"{b.get('uses_cleartext_traffic')} NSC="
              f"{b.get('network_security_config_ref_present')} "
              f"dataExtractionRules="
              f"{b.get('data_extraction_rules_present')} "
              f"fullBackupContent={b.get('full_backup_content_present')}",
              f"- http:// strings {b.get('http_url_strings_in_sources')}"
              f" host shapes {b.get('http_host_shapes')}"]
    fuzz = s.get("fuzz") or {}
    lines += ["", "## Exported-intent fuzz", "",
              f"- mode={fuzz.get('mode')} outcomes="
              f"{fuzz.get('outcome_counts')} "
              f"plan_steps={len((fuzz.get('plan') or {}).get('plan', []))}"]
    lines += ["", f"Residual scan: {doc.get('residual_scan')}", ""]
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--apk", required=True, help="hash-gated v7.5 APK")
    ap.add_argument("--jadx-dir", default="out/jadx")
    ap.add_argument("--out-dir", default="out")
    ap.add_argument("--emulator", action="store_true",
                    help="fire harmless empty intents via adb")
    ap.add_argument("--install", action="store_true",
                    help="with --emulator: adb install -r -t first")
    ap.add_argument("--adb", default="adb")
    ap.add_argument("--package", default=None)
    ap.add_argument("--step-timeout", type=int, default=30)
    ap.add_argument("--max-fuzz-steps", type=int, default=40)
    ap.add_argument("--test-hls-url", default=None,
                    help="legal public test HLS (coordinator-supplied)")
    ap.add_argument("--test-hls-extra-key", default=None,
                    help="documented extra key for the test HLS; "
                         "never guessed")
    args = ap.parse_args(argv)

    apk_path = Path(args.apk)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    if not apk_path.is_file():
        print(f"::error::security5: baseline APK missing: {apk_path}",
              file=sys.stderr)
        return 1
    gate = {"actual_size_bytes": apk_path.stat().st_size,
            "actual_sha256": sha256_file(apk_path)}
    gate["hash_gate"] = ("pass" if gate["actual_size_bytes"]
                         == BASELINE["size_bytes"]
                         and gate["actual_sha256"] == BASELINE["sha256"]
                         else "FAIL")
    if gate["hash_gate"] != "pass" or not zipfile.is_zipfile(apk_path):
        print(f"::error::security5: baseline hash gate failed: {gate}",
              file=sys.stderr)
        return 1

    tree, method = load_manifest_tree(apk_path, args.jadx_dir)
    m = manifest_model(tree)
    sections = {}

    def section(name, fn):
        try:
            sections[name] = fn()
        except Exception:
            sections[name] = {"error": traceback.format_exc(limit=3)[-1200:]}

    code_holder = {}

    def code():
        if "code" not in code_holder:
            code_holder["code"] = scan_code(args.jadx_dir, apk_path)
        return code_holder["code"]

    section("exported_surface", lambda: exported_surface(m))
    section("deeplinks", lambda: deeplinks(m))
    section("code_census", code)
    section("permission_usage", lambda: permission_usage(m, code()))
    section("backup_cleartext",
            lambda: backup_cleartext(m, apk_path, args.jadx_dir, code()))
    section("webview", lambda: {
        k: code()["fingerprints"][k] for k in FINGERPRINTS
        if k.startswith("webview_")})
    section("intent_safety", lambda: {
        "fingerprints": {k: code()["fingerprints"][k]
                         for k in FINGERPRINTS
                         if k.startswith(("intent_", "pending_"))},
        "pending_intent_mutable_vs_immutable": [
            code()["fingerprints"]["pending_intent_flag_mutable"]["count"],
            code()["fingerprints"]["pending_intent_flag_immutable"]["count"]],
    })
    section("overlay_tapjacking", lambda: {
        "system_alert_window_declared":
            "android.permission.SYSTEM_ALERT_WINDOW" in m["permissions"],
        "fingerprints": {k: code()["fingerprints"][k]
                         for k in FINGERPRINTS
                         if k.startswith(("overlay_", "tapjacking_"))},
    })
    section("sdk_vocabulary_size", lambda: {
        "sdk_fingerprints_known": len(census_mod.SDK_FINGERPRINTS),
        "note": "SDK presence census is diff5/deep4 territory; "
                "security-relevant SDKs are covered via fingerprints "
                "above"})
    if all(k in sections and "error" not in sections[k] for k in
           ("exported_surface", "deeplinks", "code_census",
            "permission_usage", "backup_cleartext")):
        section("findings", lambda: findings(
            m, sections["exported_surface"], sections["deeplinks"],
            code(), sections["permission_usage"],
            sections["backup_cleartext"]))
    else:
        sections["findings"] = {"error": "prerequisite section failed; "
                                         "findings not derived"}

    plan = fuzz_plan(m)
    if args.emulator:
        section("fuzz", lambda: {**run_emulator_fuzz(m, args),
                                 "plan": plan})
    else:
        sections["fuzz"] = {"mode": "plan-only", "plan": plan,
                            "note": "run with --emulator in the "
                                    "emulator job to execute"}

    # Components in the doc: exported detail lives in the surface leg;
    # keep the full component census counts, not a second copy.
    doc = {
        "baseline": {**BASELINE, **gate},
        "manifest_method": method,
        "manifest": {k: m[k] for k in (
            "package", "version_name", "version_code", "min_sdk",
            "target_sdk", "permissions", "permission_details",
            "features", "application", "meta_data_names",
            "component_counts") if k in m},
        "sections": sections,
        "section_errors": sorted(
            k for k, v in sections.items()
            if isinstance(v, dict) and "error" in v),
        "boundary": "shape only; hosts redacted unless SDK; no "
                    "payloads, bypass steps, stream/config values, "
                    "keys or backend hosts",
    }
    redacted = redact4.redact_obj(doc)
    restored = restore_digests(doc, redacted)
    json_text = json.dumps(redacted, indent=2, ensure_ascii=False) + "\n"
    md_text = render_md(redacted)
    scan = redact4.residual_scan(json_text + md_text)
    digest_hits = sum((json_text + md_text).count(d) for d in restored)
    scan["allowlisted_digest_occurrences"] = digest_hits
    scan["long_hex"] = max(0, scan["long_hex"] - digest_hits)
    # SHA-256 hex also matches the long_base64 pattern; same allowlist.
    scan["long_base64"] = max(0, scan["long_base64"] - digest_hits)
    scan["total"] = sum(scan[k] for k in (
        "url", "ip", "long_hex", "jwt", "email", "token_assignment",
        "bare_host", "long_base64"))
    scan["clean"] = scan["total"] == 0
    redacted["residual_scan"] = scan
    json_text = json.dumps(redacted, indent=2, ensure_ascii=False) + "\n"
    md_text = render_md(redacted)
    (out_dir / "security5.json").write_text(json_text, encoding="utf-8")
    (out_dir / "security5.md").write_text(md_text, encoding="utf-8")
    print(f"security5: wrote {out_dir / 'security5.json'} + "
          f"{out_dir / 'security5.md'} (exported="
          f"{(sections.get('exported_surface') or {}).get('exported_count')},"
          f" findings={len(sections.get('findings') or [])}, "
          f"fuzz_mode={sections['fuzz'].get('mode')}, "
          f"residual_clean={scan['clean']}, "
          f"section_errors={doc['section_errors']})", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
