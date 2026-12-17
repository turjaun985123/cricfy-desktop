#!/usr/bin/env python3
"""Static census of the Cricfy TV APK from the APK zip + JADX output.

Produces out/census.json + out/census.md, a redacted AndroidManifest copy,
and a redacted copy of the app.cricfy.* decompiled subset (the only
decompiled sources allowed into the CI artifact -- never the wholesale
third-party tree).

HARD BOUNDARY: no stream URLs, keys, or tokens in any output. Hosts are
reported as scheme://host/<first-segment-pattern> only; query strings are
always dropped; manifest meta-data values are never emitted (names only);
the app-source subset is line-redacted before copying.

Sections: zip inventory, native libs + ELF exports, manifest, package
census, hosts census, SDK fingerprints, update/remote-config
fingerprints, obfuscation stats, signing info.

Defensive by design: a missing JADX tree or unreadable manifest degrades
that section to an explicit error entry; the census still writes. The
script exits nonzero only when the APK itself is missing/unreadable or
the outputs cannot be written -- the workflow fails the job then.

Stdlib only.
"""

import argparse
import collections
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
APP_PACKAGE = "app.cricfy"
MAX_TEXT_FILE = 2 * 1024 * 1024
MAX_APP_CLASSES_LISTED = 3000
MAX_EXPORTS_PER_SO = 200

# --------------------------------------------------------------------------
# Redaction (keep in sync with rea_mcp.py; both are standalone by design)
# --------------------------------------------------------------------------

URL_RE = re.compile(r"https?://[^\s\"'<>\)\]\}]+")
TOKENISH_RE = re.compile(
    r"(?i)\b(token|key|secret|password|passwd|auth|signature|sig|session|"
    r"cookie|bearer)\b\s*[:=]\s*[^\s\"',;]+"
)
LONG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{40,}\b")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b")
# Quoted long opaque strings assigned to api-key-ish identifiers in source.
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


def redact_text(text):
    if not isinstance(text, str):
        text = str(text)
    text = URL_RE.sub(lambda m: redact_url(m.group(0)), text)
    text = JWT_RE.sub("{redacted-jwt}", text)
    text = KEY_ASSIGN_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}\"{{redacted}}\"", text)
    text = TOKENISH_RE.sub(lambda m: f"{m.group(1)}={{redacted}}", text)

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
        # Long byte-range arrays are key/seed material shape; resource-id
        # arrays (large ints) are not.
        if vals and all(-128 <= v <= 255 for v in vals):
            return "{redacted-byte-array}"
        return m.group(0)

    return BYTE_ARRAY_RE.sub(_bytes, text)


def host_shape(url):
    """(host, redacted shape) or (None, None)."""
    try:
        parts = urlsplit(url.rstrip(".,;:!?\"'"))
    except ValueError:
        return None, None
    if not parts.hostname or "." not in parts.hostname:
        return None, None
    return parts.hostname.lower(), redact_url(url)


SCHEMA_HOSTS = {
    "schemas.android.com", "www.w3.org", "w3.org", "xmlpull.org",
    "schemas.microsoft.com", "ns.adobe.com", "purl.org",
    "www.apache.org", "apache.org", "www.gnu.org", "opensource.org",
    "developer.android.com", "source.android.com",
}

# --------------------------------------------------------------------------
# Zip inventory + ELF exports
# --------------------------------------------------------------------------


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 256), b""):
            h.update(chunk)
    return h.hexdigest()


def elf_exports(data):
    """Dynamic symbol names from an ELF32/64 image, stdlib struct parsing.
    Returns (exports_list, error_or_None)."""
    try:
        if len(data) < 64 or data[:4] != b"\x7fELF":
            return [], "not ELF"
        ei_class, ei_data = data[4], data[5]
        endian = "<" if ei_data == 1 else ">"
        if ei_class == 2:  # 64-bit
            (e_shoff,) = struct.unpack_from(endian + "Q", data, 0x20)
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
                endian + "HHH", data, 0x3A
            )
            sh_fmt, sh_size = endian + "IIQQQIIQQ", 64
        elif ei_class == 1:  # 32-bit
            (e_shoff,) = struct.unpack_from(endian + "I", data, 0x20)
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
                endian + "HHH", data, 0x2E
            )
            sh_fmt, sh_size = endian + "IIIIIIIIII", 40
        else:
            return [], f"unknown ELF class {ei_class}"
        if e_shoff == 0 or e_shnum == 0:
            return [], "no section headers (stripped?)"

        sections = []
        for i in range(e_shnum):
            off = e_shoff + i * (e_shentsize or sh_size)
            vals = struct.unpack_from(sh_fmt, data, off)
            # (name, type, flags, addr, offset, size, link, info, align, entsize)
            sections.append(vals)

        exports = []
        for sec in sections:
            sh_type, sh_offset, sh_size_v, sh_link, sh_entsize = (
                sec[1], sec[4], sec[5], sec[6], sec[9],
            )
            if sh_type != 11 or sh_entsize == 0:  # SHT_DYNSYM
                continue
            if sh_link >= len(sections):
                continue
            str_off, str_size = sections[sh_link][4], sections[sh_link][5]
            strtab = data[str_off : str_off + str_size]

            def cstr(idx):
                if idx >= len(strtab):
                    return ""
                end = strtab.find(b"\x00", idx)
                return strtab[idx:end].decode("utf-8", errors="replace")

            for j in range(sh_size_v // sh_entsize):
                off = sh_offset + j * sh_entsize
                if ei_class == 2:
                    st_name, st_info, _other, st_shndx = struct.unpack_from(
                        endian + "IBBH", data, off
                    )
                else:
                    st_name = struct.unpack_from(endian + "I", data, off)[0]
                    st_info = data[off + 12]
                    st_shndx = struct.unpack_from(endian + "H", data, off + 14)[0]
                bind, sym_type = st_info >> 4, st_info & 0xF
                name = cstr(st_name)
                # Defined (shndx != SHN_UNDEF), global/weak, function/object.
                if name and st_shndx != 0 and bind in (1, 2) and sym_type in (1, 2):
                    exports.append(name)
        return sorted(set(exports)), None
    except (struct.error, IndexError, OverflowError) as exc:
        return [], f"ELF parse failed: {exc!r}"


def readelf_exports(data):
    """Prefer readelf when available (task spec); None if unavailable."""
    readelf = shutil.which("readelf")
    if not readelf:
        return None
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".so", delete=False) as fh:
            fh.write(data)
            tmp = fh.name
        proc = subprocess.run(
            [readelf, "--dyn-syms", "--wide", tmp],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60,
        )
        names = []
        for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
            parts = line.split()
            # Num: Value Size Type Bind Vis Ndx Name
            if len(parts) >= 8 and parts[0].endswith(":"):
                bind, ndx, name = parts[4], parts[6], parts[7].split("@")[0]
                if bind in ("GLOBAL", "WEAK") and ndx != "UND" and name:
                    names.append(name)
        return sorted(set(names))
    except (OSError, subprocess.TimeoutExpired):
        return None
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def zip_inventory(zf):
    infos = zf.infolist()
    dex, native, assets, meta_inf = [], {}, [], []
    res_by_type = collections.Counter()
    top_level = collections.Counter()
    total_uncompressed = total_compressed = 0
    for info in infos:
        name = info.filename
        total_uncompressed += info.file_size
        total_compressed += info.compress_size
        top = name.split("/", 1)[0] if "/" in name else "(root)"
        top_level[top] += 1
        if re.fullmatch(r"classes\d*\.dex", name):
            dex.append({"name": name, "size": info.file_size,
                        "compressed": info.compress_size})
        elif name.startswith("lib/") and name.endswith(".so"):
            parts = name.split("/")
            abi = parts[1] if len(parts) > 2 else "(unknown)"
            native.setdefault(abi, []).append(
                {"name": name, "size": info.file_size})
        elif name.startswith("assets/") and not name.endswith("/"):
            assets.append({"name": name, "size": info.file_size})
        elif name.startswith("res/") and not name.endswith("/"):
            res_by_type[name.split("/")[1].split("-")[0]] += 1
        elif name.startswith("META-INF/"):
            meta_inf.append({"name": name, "size": info.file_size})

    native_detail = {}
    for abi, libs in sorted(native.items()):
        entries = []
        for lib in sorted(libs, key=lambda x: x["name"]):
            try:
                data = zf.read(lib["name"])
            except (KeyError, zipfile.BadZipFile, RuntimeError) as exc:
                entries.append({**lib, "exports_error": repr(exc)})
                continue
            exports = readelf_exports(data)
            method = "readelf"
            if exports is None:
                exports, err = elf_exports(data)
                method = "python-elf" + (f" ({err})" if err else "")
            entries.append({
                **lib,
                "export_method": method,
                "export_count": len(exports),
                "jni_exports": [e for e in exports
                                if e.startswith("Java_") or e == "JNI_OnLoad"][:MAX_EXPORTS_PER_SO],
                "exports_sample": exports[:MAX_EXPORTS_PER_SO],
            })
        native_detail[abi] = entries

    largest = sorted(infos, key=lambda i: i.file_size, reverse=True)[:30]
    return {
        "entry_count": len(infos),
        "total_uncompressed": total_uncompressed,
        "total_compressed": total_compressed,
        "top_level_counts": dict(top_level.most_common()),
        "dex": sorted(dex, key=lambda d: d["name"]),
        "dex_total_size": sum(d["size"] for d in dex),
        "native_by_abi": native_detail,
        "assets_count": len(assets),
        "assets_total_size": sum(a["size"] for a in assets),
        "assets": sorted(assets, key=lambda a: -a["size"])[:200],
        "res_count": sum(res_by_type.values()),
        "res_by_type": dict(res_by_type.most_common()),
        "meta_inf": sorted(meta_inf, key=lambda m: m["name"]),
        "largest_entries": [{"name": i.filename, "size": i.file_size}
                            for i in largest],
    }


# --------------------------------------------------------------------------
# Manifest
# --------------------------------------------------------------------------


def _attr(el, name):
    return el.get(ANDROID_NS + name) or el.get(name)


def parse_manifest(manifest_path, redacted_out):
    result = {"path": str(manifest_path), "found": manifest_path.is_file()}
    if not result["found"]:
        result["error"] = "decoded AndroidManifest.xml not found (JADX resources missing?)"
        return result
    try:
        tree = ET.parse(manifest_path)
    except ET.ParseError as exc:
        result["error"] = f"manifest XML parse failed: {exc!r}"
        return result
    root = tree.getroot()
    result["package"] = root.get("package")
    result["version_code"] = _attr(root, "versionCode")
    result["version_name"] = _attr(root, "versionName")
    sdk = root.find("uses-sdk")
    if sdk is not None:
        result["min_sdk"] = _attr(sdk, "minSdkVersion")
        result["target_sdk"] = _attr(sdk, "targetSdkVersion")
    result["permissions"] = sorted({
        _attr(el, "name") for el in root.iter("uses-permission") if _attr(el, "name")
    })
    result["features"] = sorted({
        _attr(el, "name") for el in root.iter("uses-feature") if _attr(el, "name")
    })

    app = root.find("application")
    if app is not None:
        result["application"] = {
            k: _attr(app, k)
            for k in ("name", "label", "debuggable", "allowBackup",
                      "usesCleartextTraffic", "networkSecurityConfig",
                      "requestLegacyExternalStorage", "extractNativeLibs",
                      "largeHeap", "hardwareAccelerated", "supportsRtl")
            if _attr(app, k) is not None
        }
        # meta-data: NAMES only -- values are frequently API keys.
        result["meta_data_names"] = sorted({
            _attr(el, "name") for el in app.iter("meta-data") if _attr(el, "name")
        })

    components = {}
    deep_links = []
    for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
        rows = []
        for el in root.iter(tag):
            filters = []
            for intent in el.findall("intent-filter"):
                actions = [_attr(a, "name") for a in intent.findall("action")]
                categories = [_attr(c, "name") for c in intent.findall("category")]
                data_rows = []
                for d in intent.findall("data"):
                    row = {k: _attr(d, k) for k in ("scheme", "host", "mimeType")
                           if _attr(d, k)}
                    # Path patterns can embed ids; keep shape only.
                    for k in ("path", "pathPrefix", "pathPattern"):
                        if _attr(d, k):
                            row[k] = "/" + segment_pattern(
                                _attr(d, k).lstrip("/").split("/")[0])
                    if row:
                        data_rows.append(row)
                        if row.get("scheme") in ("http", "https") and row.get("host"):
                            deep_links.append({
                                "component": _attr(el, "name"),
                                "scheme": row["scheme"], "host": row["host"],
                            })
                filters.append({"actions": actions, "categories": categories,
                                "data": data_rows})
            rows.append({
                "name": _attr(el, "name"),
                "exported": _attr(el, "exported"),
                "permission": _attr(el, "permission"),
                "authorities": _attr(el, "authorities"),
                "intent_filters": filters,
            })
        components[tag] = rows
    result["components"] = components
    result["component_counts"] = {k: len(v) for k, v in components.items()}
    result["deep_links"] = deep_links

    # Redacted manifest copy for the artifact: strip meta-data values and
    # any URL query strings, keep structure.
    try:
        for el in root.iter("meta-data"):
            for key in list(el.attrib):
                if key.endswith("}value") or key == "value":
                    el.set(key, "{redacted}")
        ET.indent(tree, space="  ")
        text = ET.tostring(root, encoding="unicode", xml_declaration=True)
        redacted_out.parent.mkdir(parents=True, exist_ok=True)
        redacted_out.write_text(redact_text(text), encoding="utf-8")
        result["redacted_copy"] = str(redacted_out)
    except OSError as exc:
        result["redacted_copy_error"] = repr(exc)
    return result


# --------------------------------------------------------------------------
# Decompiled-source census (one pass: packages, hosts, SDK markers)
# --------------------------------------------------------------------------

SDK_FINGERPRINTS = {
    "media3_exoplayer": {"packages": ["androidx.media3", "com.google.android.exoplayer"],
                         "markers": ["ExoPlayer", "media3"]},
    "ads_admob": {"packages": ["com.google.android.gms.ads"], "markers": ["AdMob", "ca-app-pub"]},
    "ads_unity": {"packages": ["com.unity3d.ads", "com.unity3d.services"], "markers": ["UnityAds"]},
    "ads_applovin": {"packages": ["com.applovin"], "markers": ["AppLovin"]},
    "ads_ironsource": {"packages": ["com.ironsource"], "markers": ["IronSource"]},
    "ads_facebook_audience": {"packages": ["com.facebook.ads"], "markers": ["AudienceNetwork"]},
    "ads_vungle_liftoff": {"packages": ["com.vungle"], "markers": []},
    "ads_mintegral": {"packages": ["com.mbridge"], "markers": []},
    "firebase_core": {"packages": ["com.google.firebase"], "markers": ["FirebaseApp"]},
    "firebase_analytics": {"packages": ["com.google.firebase.analytics"], "markers": []},
    "firebase_crashlytics": {"packages": ["com.google.firebase.crashlytics"], "markers": []},
    "firebase_messaging": {"packages": ["com.google.firebase.messaging"], "markers": ["FirebaseMessagingService"]},
    "firebase_remote_config": {"packages": ["com.google.firebase.remoteconfig"], "markers": ["FirebaseRemoteConfig"]},
    "retrofit": {"packages": ["retrofit2"], "markers": ["Retrofit"]},
    "okhttp": {"packages": ["okhttp3"], "markers": ["OkHttpClient"]},
    "glide": {"packages": ["com.bumptech.glide"], "markers": []},
    "coil": {"packages": ["coil"], "markers": []},
    "picasso": {"packages": ["com.squareup.picasso"], "markers": []},
    "gson": {"packages": ["com.google.gson"], "markers": []},
    "moshi": {"packages": ["com.squareup.moshi"], "markers": []},
    "kotlin_coroutines": {"packages": ["kotlinx.coroutines"], "markers": []},
    "hilt_dagger": {"packages": ["dagger", "dagger.hilt"], "markers": ["@HiltAndroidApp"]},
    "room": {"packages": ["androidx.room"], "markers": []},
    "workmanager": {"packages": ["androidx.work"], "markers": []},
    "play_billing": {"packages": ["com.android.billingclient"], "markers": []},
    "cast": {"packages": ["com.google.android.gms.cast"], "markers": ["CastContext"]},
    "ijkplayer": {"packages": ["tv.danmaku.ijk"], "markers": ["IjkMediaPlayer"]},
    "libvlc": {"packages": ["org.videolan"], "markers": ["LibVLC"]},
    "flutter": {"packages": ["io.flutter"], "markers": []},
    "react_native": {"packages": ["com.facebook.react"], "markers": []},
    "unity_engine": {"packages": ["com.unity3d.player"], "markers": []},
    "webview": {"packages": [], "markers": ["android.webkit.WebView", "loadUrl"]},
    "hls": {"packages": [], "markers": [".m3u8", "application/x-mpegURL", "HlsMediaSource"]},
    "dash": {"packages": [], "markers": [".mpd", "application/dash+xml", "DashMediaSource"]},
}

UPDATE_MARKERS = [
    "forceUpdate", "force_update", "checkForUpdate", "appUpdate", "updateAvailable",
    "latestVersion", "versionCode", "remoteConfig", "RemoteConfig",
    "inAppUpdate", "AppUpdateManager", ".apk",
]


def scan_sources(jadx_dir):
    sources = jadx_dir / "sources"
    result = {"sources_found": sources.is_dir()}
    hosts = collections.Counter()
    host_shapes = collections.defaultdict(collections.Counter)
    host_sources = collections.defaultdict(set)
    marker_hits = collections.Counter()
    marker_classes = collections.defaultdict(set)
    update_hits = collections.Counter()
    package_counts = collections.Counter()
    app_classes = []
    total_classes = 0
    short_names = 0
    app_short = 0
    files_scanned = 0

    all_markers = {}
    for sdk, spec in SDK_FINGERPRINTS.items():
        for m in spec["markers"]:
            all_markers.setdefault(m, []).append(sdk)

    if sources.is_dir():
        for path in sorted(sources.rglob("*.java")):
            rel = path.relative_to(sources)
            package = ".".join(rel.parts[:-1])
            class_name = path.stem
            fqcn = f"{package}.{class_name}" if package else class_name
            total_classes += 1
            package_counts[package] += 1
            if len(class_name) <= 2:
                short_names += 1
            if package == APP_PACKAGE or package.startswith(APP_PACKAGE + "."):
                app_classes.append(fqcn)
                if len(class_name) <= 2:
                    app_short += 1
            try:
                if path.stat().st_size > MAX_TEXT_FILE:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            files_scanned += 1
            for url in URL_RE.findall(text):
                host, shape = host_shape(url)
                if host and host not in SCHEMA_HOSTS:
                    hosts[host] += 1
                    host_shapes[host][shape] += 1
                    if len(host_sources[host]) < 5:
                        host_sources[host].add(fqcn)
            for marker, sdks in all_markers.items():
                if marker in text:
                    for sdk in sdks:
                        marker_hits[sdk] += 1
                        if len(marker_classes[sdk]) < 10:
                            marker_classes[sdk].add(fqcn)
            for marker in UPDATE_MARKERS:
                if marker in text:
                    update_hits[marker] += 1

    # Resource text (strings.xml etc.) can carry hosts too.
    resources = jadx_dir / "resources"
    if resources.is_dir():
        for path in sorted(resources.rglob("*")):
            if path.suffix.lower() not in (".xml", ".json", ".txt", ".properties"):
                continue
            try:
                if not path.is_file() or path.stat().st_size > MAX_TEXT_FILE:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for url in URL_RE.findall(text):
                host, shape = host_shape(url)
                if host and host not in SCHEMA_HOSTS:
                    hosts[host] += 1
                    host_shapes[host][shape] += 1
                    if len(host_sources[host]) < 5:
                        host_sources[host].add(
                            "resources/" + str(path.relative_to(resources)))

    top2 = collections.Counter()
    top3 = collections.Counter()
    for pkg, count in package_counts.items():
        parts = pkg.split(".") if pkg else ["(root)"]
        top2[".".join(parts[:2])] += count
        top3[".".join(parts[:3])] += count

    sdk_report = {}
    for sdk, spec in SDK_FINGERPRINTS.items():
        pkg_hits = {}
        for prefix in spec["packages"]:
            n = sum(c for p, c in package_counts.items()
                    if p == prefix or p.startswith(prefix + "."))
            if n:
                pkg_hits[prefix] = n
        if pkg_hits or marker_hits.get(sdk):
            sdk_report[sdk] = {
                "package_classes": pkg_hits,
                "marker_files": marker_hits.get(sdk, 0),
                "marker_example_classes": sorted(marker_classes.get(sdk, [])),
            }

    result.update({
        "total_java_classes": total_classes,
        "files_text_scanned": files_scanned,
        "distinct_packages": len(package_counts),
        "top_packages_2seg": dict(top2.most_common(40)),
        "top_packages_3seg": dict(top3.most_common(40)),
        "app_package": APP_PACKAGE,
        "app_class_count": len(app_classes),
        "app_classes": sorted(app_classes)[:MAX_APP_CLASSES_LISTED],
        "app_classes_truncated": len(app_classes) > MAX_APP_CLASSES_LISTED,
        "obfuscation": {
            "short_class_names_le2": short_names,
            "short_ratio": round(short_names / total_classes, 4) if total_classes else None,
            "app_short_class_names_le2": app_short,
            "app_short_ratio": round(app_short / len(app_classes), 4) if app_classes else None,
        },
        "hosts": [
            {
                "host": host,
                "count": count,
                "shapes": dict(host_shapes[host].most_common(10)),
                "example_sources": sorted(host_sources[host]),
            }
            for host, count in hosts.most_common(200)
        ],
        "sdk_fingerprints": sdk_report,
        "update_marker_files": dict(update_hits.most_common()),
        "update_like_app_classes": sorted(
            c for c in app_classes
            if re.search(r"(?i)update|version|remote.?config|splash|config", c)
        )[:100],
    })
    return result


def scan_binary_strings(zf, census_hosts_note):
    """URL hosts from dex/assets/.so printable strings (shapes only)."""
    hosts = collections.Counter()
    shapes = collections.defaultdict(collections.Counter)
    scanned = []
    for info in zf.infolist():
        name = info.filename
        if not (re.fullmatch(r"classes\d*\.dex", name)
                or name.startswith("assets/")
                or name.endswith(".so")):
            continue
        if info.file_size > 64 * 1024 * 1024:
            continue
        try:
            data = zf.read(name)
        except (KeyError, zipfile.BadZipFile, RuntimeError):
            continue
        scanned.append(name)
        text = data.decode("latin-1", errors="ignore")
        for url in URL_RE.findall(text):
            host, shape = host_shape(url)
            if host and host not in SCHEMA_HOSTS:
                hosts[host] += 1
                shapes[host][shape] += 1
    return {
        "note": census_hosts_note,
        "members_scanned": scanned,
        "hosts": [
            {"host": h, "count": c, "shapes": dict(shapes[h].most_common(10))}
            for h, c in hosts.most_common(200)
        ],
    }


def copy_app_subset(jadx_dir, dest):
    """Redacted copy of app.cricfy.* sources only."""
    src_root = jadx_dir / "sources" / Path(*APP_PACKAGE.split("."))
    copied = 0
    if not src_root.is_dir():
        return {"found": False, "files_copied": 0, "dest": str(dest)}
    for path in sorted(src_root.rglob("*.java")):
        rel = path.relative_to(jadx_dir / "sources")
        out = dest / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        out.write_text(redact_text(text), encoding="utf-8")
        copied += 1
    return {"found": True, "files_copied": copied, "dest": str(dest)}


# --------------------------------------------------------------------------
# Signing
# --------------------------------------------------------------------------


def signing_info(apk_path, zf):
    info = {"meta_inf_entries": [i.filename for i in zf.infolist()
                                 if i.filename.startswith("META-INF/")]}
    # APK Signing Block magic sits just before the ZIP central directory.
    try:
        data = apk_path.read_bytes()
        info["apk_signing_block_present"] = b"APK Sig Block 42" in data
    except OSError as exc:
        info["apk_signing_block_error"] = repr(exc)

    apksigner = shutil.which("apksigner")
    if not apksigner:
        for root in (os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT")):
            if root:
                hits = sorted(Path(root).glob("build-tools/*/apksigner"))
                if hits:
                    apksigner = str(hits[-1])
                    break
    if apksigner:
        try:
            proc = subprocess.run(
                [apksigner, "verify", "--print-certs", str(apk_path)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120,
            )
            out = proc.stdout.decode("utf-8", errors="replace")
            info["method"] = "apksigner"
            info["apksigner_exit_code"] = proc.returncode
            # Certificate fingerprints/DNs are identity evidence, not secrets.
            info["signer_lines"] = [
                redact_text(line.strip()) for line in out.splitlines()
                if re.search(r"(?i)signer|certificate (dn|sha-256|sha-1|md5)|verified using", line)
            ][:40]
            return info
        except (OSError, subprocess.TimeoutExpired) as exc:
            info["apksigner_error"] = repr(exc)

    keytool = shutil.which("keytool")
    if keytool:
        try:
            proc = subprocess.run(
                [keytool, "-printcert", "-jarfile", str(apk_path)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120,
            )
            out = proc.stdout.decode("utf-8", errors="replace")
            info["method"] = "keytool -printcert -jarfile (v1/JAR signing only)"
            info["keytool_exit_code"] = proc.returncode
            info["signer_lines"] = [
                redact_text(line.strip()) for line in out.splitlines()
                if re.search(r"(?i)owner|issuer|sha256|sha-256|valid from", line)
            ][:40]
            return info
        except (OSError, subprocess.TimeoutExpired) as exc:
            info["keytool_error"] = repr(exc)

    info["method"] = "python-note"
    info["note"] = (
        "no apksigner/keytool on PATH; META-INF inventory + signing-block "
        "presence only. REA inspect_apk_signature evidence (out/rea/) is "
        "the authoritative signing record when it succeeded."
    )
    return info


# --------------------------------------------------------------------------
# Markdown rendering (from the already-redacted census dict)
# --------------------------------------------------------------------------


def render_md(c):
    lines = []
    apk = c["apk"]
    lines += [
        "# Cricfy TV APK census",
        "",
        f"- APK: `{apk['path']}` ({apk['size_bytes']} bytes)",
        f"- SHA-256: `{apk['sha256']}`",
        "- Hosts are shapes only (scheme://host/first-segment); no query "
        "strings, tokens, or stream URLs anywhere in this report.",
        "",
    ]
    inv = c["zip_inventory"]
    lines += [
        "## Zip inventory",
        "",
        f"- Entries: {inv['entry_count']} "
        f"(uncompressed {inv['total_uncompressed']}, compressed {inv['total_compressed']})",
        f"- DEX: {len(inv['dex'])} file(s), {inv['dex_total_size']} bytes total",
        f"- Assets: {inv['assets_count']} file(s), {inv['assets_total_size']} bytes",
        f"- Resources (res/): {inv['res_count']} file(s)",
        f"- Top-level: {inv['top_level_counts']}",
        "",
        "### Native libraries",
        "",
    ]
    if inv["native_by_abi"]:
        for abi, libs in inv["native_by_abi"].items():
            lines.append(f"- **{abi}**")
            for lib in libs:
                jni = ", ".join(lib.get("jni_exports", [])[:10]) or "none"
                lines.append(
                    f"  - `{lib['name']}` {lib['size']} B, "
                    f"{lib.get('export_count', '?')} exports "
                    f"({lib.get('export_method', '?')}); JNI: {jni}"
                )
    else:
        lines.append("- none")
    lines.append("")

    man = c["manifest"]
    lines += ["## Manifest", ""]
    if man.get("error"):
        lines.append(f"- ERROR: {man['error']}")
    else:
        lines += [
            f"- Package: `{man.get('package')}` version "
            f"{man.get('version_name')} ({man.get('version_code')}), "
            f"minSdk {man.get('min_sdk')}, targetSdk {man.get('target_sdk')}",
            f"- Application: {man.get('application')}",
            f"- Components: {man.get('component_counts')}",
            f"- Deep links (http/https): {man.get('deep_links')}",
            f"- meta-data names (values redacted): {man.get('meta_data_names')}",
            "",
            "### Permissions",
            "",
        ]
        lines += [f"- `{p}`" for p in man.get("permissions", [])] or ["- none"]
    lines.append("")

    src = c["sources"]
    lines += [
        "## Decompiled sources",
        "",
        f"- Java classes: {src['total_java_classes']} in "
        f"{src['distinct_packages']} packages",
        f"- `{src['app_package']}.*` classes: {src['app_class_count']}",
        f"- Obfuscation (class name <= 2 chars): overall "
        f"{src['obfuscation']['short_ratio']}, app package "
        f"{src['obfuscation']['app_short_ratio']}",
        "",
        "### Top packages (3 segments)",
        "",
        "| package | classes |",
        "|---|---|",
    ]
    lines += [f"| `{p}` | {n} |" for p, n in src["top_packages_3seg"].items()]
    lines += ["", f"### `{src['app_package']}.*` classes", ""]
    lines += [f"- `{cls}`" for cls in src["app_classes"]] or ["- none found"]
    if src["app_classes_truncated"]:
        lines.append("- (truncated in census.json too; see app-src-redacted/)")
    lines.append("")

    lines += ["## Hosts (shapes only)", "", "| host | count | shapes |", "|---|---|---|"]
    for h in src["hosts"]:
        shapes = ", ".join(f"`{s}` x{n}" for s, n in h["shapes"].items())
        lines.append(f"| `{h['host']}` | {h['count']} | {shapes} |")
    lines += ["", "### Hosts from binary strings (dex/assets/.so)", "",
              "| host | count | shapes |", "|---|---|---|"]
    for h in c["binary_strings"]["hosts"]:
        shapes = ", ".join(f"`{s}` x{n}" for s, n in h["shapes"].items())
        lines.append(f"| `{h['host']}` | {h['count']} | {shapes} |")
    lines.append("")

    lines += ["## SDK fingerprints", ""]
    if src["sdk_fingerprints"]:
        for sdk, detail in src["sdk_fingerprints"].items():
            lines.append(
                f"- **{sdk}**: packages {detail['package_classes']}, "
                f"marker files {detail['marker_files']}, e.g. "
                f"{detail['marker_example_classes'][:3]}"
            )
    else:
        lines.append("- none matched")
    lines += [
        "",
        "## Update / remote-config fingerprints",
        "",
        f"- Marker files: {src['update_marker_files']}",
        f"- Update-like app classes: {src['update_like_app_classes']}",
        "",
        "## Signing",
        "",
        f"- Method: {c['signing'].get('method')}",
        f"- APK signing block present: {c['signing'].get('apk_signing_block_present')}",
    ]
    lines += [f"- {line}" for line in c["signing"].get("signer_lines", [])]
    if c["signing"].get("note"):
        lines.append(f"- {c['signing']['note']}")
    lines.append("")
    return redact_text("\n".join(lines)) + "\n"


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--apk", required=True)
    ap.add_argument("--jadx-dir", default="out/jadx")
    ap.add_argument("--out-dir", default="out")
    args = ap.parse_args(argv)

    apk_path = Path(args.apk)
    jadx_dir = Path(args.jadx_dir)
    out_dir = Path(args.out_dir)
    if not apk_path.is_file():
        print(f"::error::census: APK not found: {apk_path}", file=sys.stderr)
        return 1
    out_dir.mkdir(parents=True, exist_ok=True)

    try:
        zf = zipfile.ZipFile(apk_path)
    except zipfile.BadZipFile as exc:
        print(f"::error::census: APK is not a readable zip: {exc!r}", file=sys.stderr)
        return 1

    with zf:
        census = {
            "apk": {
                "path": str(apk_path),
                "size_bytes": apk_path.stat().st_size,
                "sha256": sha256_file(apk_path),
            },
            "zip_inventory": zip_inventory(zf),
            "binary_strings": scan_binary_strings(
                zf, "printable-string URL scan of dex/assets/.so; shapes only"),
            "signing": signing_info(apk_path, zf),
        }
    census["manifest"] = parse_manifest(
        jadx_dir / "resources" / "AndroidManifest.xml",
        out_dir / "manifest-redacted.xml",
    )
    census["sources"] = scan_sources(jadx_dir)
    census["app_subset"] = copy_app_subset(jadx_dir, out_dir / "app-src-redacted")

    # Final redaction sweep over the whole structure before writing.
    census = json.loads(redact_text(json.dumps(census, ensure_ascii=False)))

    (out_dir / "census.json").write_text(
        json.dumps(census, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (out_dir / "census.md").write_text(render_md(census), encoding="utf-8")
    print(
        f"census: wrote {out_dir / 'census.json'} and {out_dir / 'census.md'} "
        f"(classes={census['sources']['total_java_classes']}, "
        f"app_classes={census['sources']['app_class_count']}, "
        f"hosts={len(census['sources']['hosts'])}, "
        f"manifest_error={census['manifest'].get('error')})",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
