#!/usr/bin/env python3
"""Deep RE round 4 (slice D, static) for the Cricfy TV APK. CI only.

Legs, each isolated -- a failing leg records its error and the rest
still write; exit 0 unless the main (v7.5) APK is missing/not a zip:

  1. version_diff    fetch the older-build source pages (several, in
                     order), extract APK/download candidates broadly
                     (href/src/data-* attributes, JSON-LD contentUrl,
                     .apk / /download / wp-content/uploads paths and
                     file-host links, shape only in output), download
                     at most 3 candidates total (bounded
                     size/timeout, into the work dir, deleted after
                     analysis, never committed), parse its manifest
                     (jadx resources if available, else a stdlib
                     binary-AXML parser), extract signer cert SHA-256 +
                     subject for BOTH builds the same way (APK signing
                     block parse, META-INF PKCS#7 / apksigner / keytool
                     fallbacks), and diff census shape: zip entries,
                     dex class_defs, native libs/ABIs, assets (dataf
                     present?), permissions/components, SDK
                     fingerprints, string-host shapes. Lineage verdict
                     is explicit about mirror trust: a third-party
                     mirror page is not the vendor, so same-package /
                     same-signer is evidence, not proof of provenance.
  2. sdk_sbom        exact dependency versions where provable from the
                     APK + jadx tree: *.version files (META-INF, assets,
                     jadx resources), maven pom.properties, BuildConfig
                     and named version constants inside the dependency's
                     own package, resource/asset strings naming the SDK
                     next to a version, MANIFEST.MF, kotlin_module /
                     @Metadata versions. Presence also counts manifest
                     meta-data names, manifest component class prefixes,
                     dex string markers, source imports and
                     META-INF/services. Unknown stays unknown.
  3. clustering_v3   for the defpackage classes round-3 clustering_v2
                     left unassigned (baseline 3,199/4,272 assigned,
                     1,073 unassigned): method-shape / API-vocabulary /
                     string-shape / inheritance / annotation features
                     from jadx Java sources (no smali tree assumed),
                     library-shape matching trained on the named
                     (non-defpackage) classes, tiered assignment, and
                     an honest floor analysis. Holdout accuracy is
                     reported twice: full features, and name-ablated
                     (simulating obfuscation domain shift).
  4. dataf_reader    exhaustive static xref search: AssetManager /
                     getAssets call sites, ZipInputStream / ZipFile
                     usages, 'dataf' literal/substring contexts
                     (redacted to shape), asset filename constants.
                     Verdict: read / candidate / never-read-static.

Outputs: <out-dir>/deep4-static.json + <out-dir>/deep4-static.md
(default --out-dir out, so out/deep4-static.*).

HARD BOUNDARY: shape only. No stream URLs, keys, tokens, config
values, or backend hosts. The older-build source-page host and the
final download host are named (provenance evidence); download paths
are redacted. SDK domains may be named; every other host is shape
(label count + TLD). Signer certificate fingerprints/subjects are
identity evidence and are reported. A final redaction sweep (copied
via deep3_sources) plus a residual scan run over every output byte.

Reuse by import (same directory): deep3_sources (redactors, source
scan, clustering_v2 for the baseline reproduction, anchor map, string
categorisation), deep3_failed_dataf (entry-name shape redaction),
census (SDK fingerprint vocabulary). Stdlib only; the optional
`cryptography` package is used for cert subjects when present, with a
stdlib DER subject parser as the always-available path.
"""

import argparse
import collections
import hashlib
import html.parser
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import census as census_mod          # noqa: E402  (SDK_FINGERPRINTS)
import deep3_failed_dataf as d3f     # noqa: E402  (entry_name_or_shape)
import deep3_sources as d3s          # noqa: E402  (redact/scan/clustering)

redact_text = d3s.redact_text
redact_obj = d3s.redact_obj
is_sdk_host = d3s.is_sdk_host
host_shape = d3s.host_shape
entry_name_or_shape = d3f.entry_name_or_shape

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
MAX_SOURCE_BYTES = 4 * 1024 * 1024
BASELINE_TOTAL = 4272
BASELINE_ASSIGNED = 3199
BASELINE_UNASSIGNED = 1073
KNOWN_V75_SIGNER_PREFIX = "42d56eca"
DEFAULT_OLDER_PAGES = [
    "https://www.cricfy.cricket/download/",
    "https://www.cricfy.football/",
    "https://cricfyapp.pk/https-cricfyapp-pk-cricfy-tv-v6-6-apk/",
    "https://cricfy.to/",
]
DEFAULT_OLDER_PAGE = DEFAULT_OLDER_PAGES[0]
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) cricfy-re-deep4-static/1.0"


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def capped(counter, n=30):
    return dict(counter.most_common(n))


def set_delta(a, b, cap=60):
    """{only_in_a, only_in_b, common} for two name collections."""
    sa, sb = set(a or []), set(b or [])
    return {
        "only_in_first": sorted(sa - sb)[:cap],
        "only_in_first_count": len(sa - sb),
        "only_in_second": sorted(sb - sa)[:cap],
        "only_in_second_count": len(sb - sa),
        "common_count": len(sa & sb),
    }


# --------------------------------------------------------------------------
# Manifest: jadx-decoded XML (preferred) + stdlib binary AXML (fallback,
# and the only route for the older APK when jadx is unavailable/fails)
# --------------------------------------------------------------------------

def _attr(el, name):
    return el.get(ANDROID_NS + name) or el.get(name)


def manifest_from_xml_root(root):
    out = {"package": root.get("package"),
           "version_code": _attr(root, "versionCode"),
           "version_name": _attr(root, "versionName"),
           "permissions": [], "features": [], "components": {},
           "component_counts": {}, "meta_data_names": []}
    sdk = root.find("uses-sdk")
    if sdk is not None:
        out["min_sdk"] = _attr(sdk, "minSdkVersion")
        out["target_sdk"] = _attr(sdk, "targetSdkVersion")
        out["max_sdk"] = _attr(sdk, "maxSdkVersion")
    out["permissions"] = sorted({_attr(el, "name")
                                  for el in root.iter("uses-permission")
                                  if _attr(el, "name")})
    out["features"] = sorted({_attr(el, "name")
                               for el in root.iter("uses-feature")
                               if _attr(el, "name")})
    app = root.find("application")
    if app is not None:
        out["application"] = {
            k: _attr(app, k) for k in
            ("name", "debuggable", "allowBackup", "usesCleartextTraffic",
             "networkSecurityConfig", "extractNativeLibs", "largeHeap")
            if _attr(app, k) is not None}
        # meta-data NAMES only -- values are frequently API keys.
        out["meta_data_names"] = sorted({_attr(el, "name")
                                         for el in app.iter("meta-data")
                                         if _attr(el, "name")})
    for tag in ("activity", "activity-alias", "service", "receiver",
                "provider"):
        names = sorted({_attr(el, "name") for el in root.iter(tag)
                        if _attr(el, "name")})
        out["components"][tag] = names
        out["component_counts"][tag] = len(names)
    return out


def manifest_from_jadx_dir(jadx_dir):
    for cand in (jadx_dir / "resources" / "AndroidManifest.xml",
                 jadx_dir / "AndroidManifest.xml"):
        if cand.is_file():
            try:
                root = ET.parse(cand).getroot()
            except ET.ParseError as exc:
                return {"error": f"manifest XML parse failed: {exc!r}"[:300],
                        "method": "jadx-xml"}
            out = manifest_from_xml_root(root)
            out["method"] = "jadx-xml"
            return out
    return {"error": "decoded AndroidManifest.xml not found",
            "method": "jadx-xml"}


# --- binary AXML -----------------------------------------------------------
# Minimal reader: string pool (UTF-8/UTF-16) + start-element chunks with
# typed attribute values. Enough for package/version/sdk/permissions/
# components/meta-data names. Resource-reference values (@0x...) are
# reported as shape, never resolved.

def _axml_string_pool(data, off):
    _type, header_size, _size = struct.unpack_from("<HHI", data, off)
    count, _styles, flags, strings_start, _styles_start = \
        struct.unpack_from("<IIIII", data, off + 8)
    utf8 = bool(flags & 0x100)
    offsets = [struct.unpack_from("<I", data, off + header_size + 4 * i)[0]
               for i in range(count)]
    base = off + strings_start
    strings = []
    for rel in offsets:
        p = base + rel
        try:
            if utf8:
                # u8 char count (maybe 2 bytes), u8 byte count, bytes, NUL
                n = data[p]
                p += 2 if n & 0x80 else 1
                nbytes = data[p]
                if nbytes & 0x80:
                    nbytes = ((nbytes & 0x7F) << 8) | data[p + 1]
                    p += 2
                else:
                    p += 1
                strings.append(data[p:p + nbytes].decode("utf-8",
                                                          "replace"))
            else:
                n = struct.unpack_from("<H", data, p)[0]
                p += 2
                if n & 0x8000:
                    n2 = struct.unpack_from("<H", data, p)[0]
                    p += 2
                    n = ((n & 0x7FFF) << 16) | n2
                strings.append(data[p:p + 2 * n].decode("utf-16-le",
                                                          "replace"))
        except (IndexError, struct.error):
            strings.append("")
    return strings


def _axml_value(strings, raw_idx, data_type, data_val):
    if raw_idx != 0xFFFFFFFF and raw_idx < len(strings):
        return strings[raw_idx]
    if data_type == 0x03:      # TYPE_STRING
        return strings[data_val] if data_val < len(strings) else None
    if data_type == 0x10:      # TYPE_INT_DEC
        return str(struct.unpack("<i", struct.pack("<I", data_val))[0])
    if data_type == 0x11:      # TYPE_INT_HEX
        return "0x%x" % data_val
    if data_type == 0x12:      # TYPE_INT_BOOLEAN
        return "true" if data_val else "false"
    if data_type == 0x01:      # TYPE_REFERENCE
        return "@0x%08x" % data_val
    return None


def manifest_from_axml(data):
    if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != 0x0003:
        return {"error": "not a binary AXML document", "method": "axml"}
    strings = []
    elements = []   # (tag, {attr_local_name: value})
    off = struct.unpack_from("<H", data, 2)[0]  # file header size
    while off + 8 <= len(data):
        chunk_type, header_size, chunk_size = struct.unpack_from(
            "<HHI", data, off)
        if chunk_size < 8:
            break
        if chunk_type == 0x0001:        # string pool
            strings = _axml_string_pool(data, off)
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
                    attrs[local] = _axml_value(strings, araw, vtype, vdata)
                elements.append((tag, attrs))
            except (IndexError, struct.error):
                pass
        off += chunk_size
    if not elements:
        return {"error": "AXML contained no elements", "method": "axml"}
    out = {"method": "axml", "permissions": [], "features": [],
           "components": {}, "component_counts": {}, "meta_data_names": []}
    comp = collections.defaultdict(set)
    for tag, attrs in elements:
        if tag == "manifest":
            out["package"] = attrs.get("package")
            out["version_code"] = attrs.get("versionCode")
            out["version_name"] = attrs.get("versionName")
        elif tag == "uses-sdk":
            out["min_sdk"] = attrs.get("minSdkVersion")
            out["target_sdk"] = attrs.get("targetSdkVersion")
            out["max_sdk"] = attrs.get("maxSdkVersion")
        elif tag in ("uses-permission", "uses-permission-sdk-23"):
            if attrs.get("name"):
                out["permissions"].append(attrs["name"])
        elif tag == "uses-feature":
            if attrs.get("name"):
                out["features"].append(attrs["name"])
        elif tag == "application":
            out["application"] = {
                k: attrs[k] for k in
                ("name", "debuggable", "allowBackup",
                 "usesCleartextTraffic", "networkSecurityConfig",
                 "extractNativeLibs", "largeHeap") if attrs.get(k)}
        elif tag == "meta-data":
            if attrs.get("name"):
                out["meta_data_names"].append(attrs["name"])
        elif tag in ("activity", "activity-alias", "service", "receiver",
                     "provider"):
            if attrs.get("name"):
                comp[tag].add(attrs["name"])
    out["permissions"] = sorted(set(out["permissions"]))
    out["features"] = sorted(set(out["features"]))
    out["meta_data_names"] = sorted(set(out["meta_data_names"]))
    for tag in ("activity", "activity-alias", "service", "receiver",
                "provider"):
        out["components"][tag] = sorted(comp.get(tag, []))
        out["component_counts"][tag] = len(out["components"][tag])
    return out


def manifest_from_apk(apk_path):
    try:
        with zipfile.ZipFile(apk_path) as zf:
            data = zf.read("AndroidManifest.xml")
    except (KeyError, zipfile.BadZipFile, OSError) as exc:
        return {"error": f"manifest entry unreadable: {type(exc).__name__}",
                "method": "axml"}
    return manifest_from_axml(data)


def manifest_diff(first, second):
    """first=v7.5, second=older. Name-set deltas only."""
    if not first or not second or "error" in first or "error" in second:
        return {"error": "manifest missing on one side; diff limited",
                "first_error": (first or {}).get("error"),
                "second_error": (second or {}).get("error")}
    out = {
        "package": {"v75": first.get("package"),
                    "older": second.get("package"),
                    "same": first.get("package") == second.get("package")},
        "version": {
            "v75": [first.get("version_name"), first.get("version_code")],
            "older": [second.get("version_name"),
                      second.get("version_code")]},
        "sdk": {
            "v75": [first.get("min_sdk"), first.get("target_sdk")],
            "older": [second.get("min_sdk"), second.get("target_sdk")]},
        "permissions": set_delta(first.get("permissions"),
                                 second.get("permissions")),
        "features": set_delta(first.get("features"),
                              second.get("features")),
        "meta_data_names": set_delta(first.get("meta_data_names"),
                                     second.get("meta_data_names")),
        "components": {},
    }
    for tag in ("activity", "activity-alias", "service", "receiver",
                "provider"):
        out["components"][tag] = set_delta(
            (first.get("components") or {}).get(tag),
            (second.get("components") or {}).get(tag))
    try:
        out["version_code_delta"] = (int(first["version_code"])
                                     - int(second["version_code"]))
    except (KeyError, TypeError, ValueError):
        out["version_code_delta"] = None
    return out


# --------------------------------------------------------------------------
# Signer identity: APK signing block (v2/v3/v3.1) parsed directly so both
# builds are measured the same way; META-INF PKCS#7, apksigner and
# keytool are fallbacks. Cert SHA-256 + subject are identity evidence.
# --------------------------------------------------------------------------

OID_NAMES = {
    "2.5.4.3": "CN", "2.5.4.4": "SN", "2.5.4.5": "serialNumber",
    "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.9": "street",
    "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.12": "title",
    "2.5.4.17": "postalCode", "2.5.4.41": "name", "2.5.4.42": "GN",
    "1.2.840.113549.1.9.1": "emailAddress",
    "0.9.2342.19200300.100.1.25": "DC",
    "0.9.2342.19200300.100.1.1": "UID",
}


def _der_read(data, off):
    """One DER TLV at off -> (tag, content_start, content_end, next_off)."""
    if off >= len(data):
        raise ValueError("der overrun")
    tag = data[off]
    off += 1
    if tag & 0x1F == 0x1F:      # multi-byte tag (rare here)
        while data[off] & 0x80:
            off += 1
        off += 1
    first = data[off]
    off += 1
    if first & 0x80:
        n = first & 0x7F
        if n == 0 or n > 4:
            raise ValueError("der indefinite/oversized length")
        length = int.from_bytes(data[off:off + n], "big")
        off += n
    else:
        length = first
    end = off + length
    if end > len(data):
        raise ValueError("der length overrun")
    return tag, off, end, end


def _der_children(data, start, end):
    out = []
    off = start
    while off < end:
        tag, cs, ce, nxt = _der_read(data, off)
        out.append((tag, cs, ce, off))
        off = nxt
    return out


def _oid_str(content):
    if not content:
        return ""
    parts = [content[0] // 40, content[0] % 40]
    val = 0
    for b in content[1:]:
        val = (val << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(val)
            val = 0
    return ".".join(str(p) for p in parts)


def _der_string(tag, content):
    try:
        if tag == 0x1E:
            return content.decode("utf-32-be", "replace")
        if tag == 0x14:
            return content.decode("latin-1", "replace")
        return content.decode("utf-8", "replace")
    except Exception:
        return ""


def cert_subject_der(der):
    """Subject DN from a DER X.509 cert, stdlib only. None on failure."""
    try:
        _t, cs, ce, _n = _der_read(der, 0)              # Certificate SEQ
        cert_parts = _der_children(der, cs, ce)
        _t, tbs_cs, tbs_ce, _n = cert_parts[0]          # tbsCertificate
        fields = _der_children(der, tbs_cs, tbs_ce)
        idx = 0
        if fields and fields[0][0] == 0xA0:             # [0] version
            idx = 1
        # serial, signature, issuer, validity, subject
        _t, subj_cs, subj_ce, _n = fields[idx + 4]
        rdns = []
        for _st, set_cs, set_ce, _so in _der_children(der, subj_cs, subj_ce):
            for _at, atv_cs, atv_ce, _ao in _der_children(der, set_cs,
                                                           set_ce):
                pair = _der_children(der, atv_cs, atv_ce)
                if len(pair) != 2:
                    continue
                oid = _oid_str(der[pair[0][1]:pair[0][2]])
                val = _der_string(pair[1][0], der[pair[1][1]:pair[1][2]])
                rdns.append(f"{OID_NAMES.get(oid, oid)}={val}")
        return ", ".join(rdns) if rdns else None
    except Exception:
        return None


def cert_subject_cryptography(der):
    try:
        from cryptography import x509
        cert = x509.load_der_x509_certificate(der)
        return cert.subject.rfc4514_string()
    except Exception:
        return None


def cert_record(der, source):
    return {
        "sha256": sha256_bytes(der),
        "subject": (cert_subject_cryptography(der)
                    or cert_subject_der(der)),
        "subject_method": ("cryptography"
                           if cert_subject_cryptography(der)
                           else "stdlib-der"),
        "der_size_bytes": len(der),
        "source": source,
    }


def _signing_block_certs(data):
    """Cert DERs from APK Signing Block v2 (0x7109871a), v3
    (0xf05368c0) and v3.1 (0x1b93ad61) signer blocks."""
    certs = []
    # EOCD: last 22+comment bytes; scan backwards for the signature.
    eocd = data.rfind(b"PK\x05\x06", max(0, len(data) - 66000))
    if eocd < 0 or eocd + 22 > len(data):
        return certs, "eocd-not-found"
    cd_offset = struct.unpack_from("<I", data, eocd + 16)[0]
    if cd_offset < 24 or data[cd_offset - 16:cd_offset] != b"APK Sig Block 42":
        return certs, "no-signing-block"
    block_size = struct.unpack_from("<Q", data, cd_offset - 24)[0]
    block_start = cd_offset - (block_size + 8)
    if block_start < 0:
        return certs, "signing-block-size-invalid"
    # Pairs between the leading size field and the footer (size+magic).
    off = block_start + 8
    end = cd_offset - 24
    scheme_names = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}
    while off + 12 <= end:
        pair_len = struct.unpack_from("<Q", data, off)[0]
        pair_id = struct.unpack_from("<I", data, off + 8)[0]
        value = data[off + 12:off + 8 + pair_len]
        if pair_id in scheme_names:
            # Sequence of length-prefixed signers; each signer:
            # signed-data (len-prefixed): digests seq, certs seq, attrs.
            pos = 0
            while pos + 4 <= len(value):
                signer_len = struct.unpack_from("<I", value, pos)[0]
                signer = value[pos + 4:pos + 4 + signer_len]
                pos += 4 + signer_len
                if len(signer) < 4:
                    continue
                sd_len = struct.unpack_from("<I", signer, 0)[0]
                signed = signer[4:4 + sd_len]
                p = 0
                for seq_index in range(2):   # digests, then certificates
                    if p + 4 > len(signed):
                        break
                    seq_len = struct.unpack_from("<I", signed, p)[0]
                    seq = signed[p + 4:p + 4 + seq_len]
                    p += 4 + seq_len
                    if seq_index == 1:
                        q = 0
                        while q + 4 <= len(seq):
                            cert_len = struct.unpack_from("<I", seq, q)[0]
                            der = seq[q + 4:q + 4 + cert_len]
                            q += 4 + cert_len
                            if der:
                                certs.append(cert_record(
                                    der, "signing-block-"
                                         + scheme_names[pair_id]))
        if pair_len < 4:
            break
        off += 8 + pair_len
    return certs, None


def _meta_inf_certs(zf):
    certs = []
    for name in zf.namelist():
        if not re.fullmatch(r"META-INF/[^/]+\.(RSA|DSA|EC)", name,
                            re.IGNORECASE):
            continue
        try:
            blob = zf.read(name)
        except Exception:
            continue
        try:
            from cryptography.hazmat.primitives.serialization import pkcs7
            loaded = pkcs7.load_der_pkcs7_data(blob)
            for cert in loaded.certificates():
                from cryptography.hazmat.primitives import serialization
                der = cert.public_bytes(serialization.Encoding.DER)
                certs.append(cert_record(der, f"meta-inf:{name}"))
        except Exception:
            certs.append({"source": f"meta-inf:{name}",
                          "error": "pkcs7 parse unavailable/failed "
                                   "(cryptography missing or bad blob)",
                          "blob_sha256": sha256_bytes(blob),
                          "blob_size_bytes": len(blob)})
    return certs


def _tool_signer_lines(apk_path, tools_dir):
    """apksigner / keytool fallback (census.py pattern)."""
    apksigner = shutil.which("apksigner")
    if not apksigner and tools_dir:
        hits = sorted(Path(tools_dir).rglob("apksigner"))
        hits = [h for h in hits if h.is_file()]
        if hits:
            apksigner = str(hits[-1])
    if not apksigner:
        for root in (os.environ.get("ANDROID_HOME"),
                     os.environ.get("ANDROID_SDK_ROOT")):
            if root:
                hits = sorted(Path(root).glob("build-tools/*/apksigner"))
                if hits:
                    apksigner = str(hits[-1])
                    break
    attempts = []
    if apksigner:
        attempts.append(("apksigner", [apksigner, "verify",
                                       "--print-certs", str(apk_path)]))
    keytool = shutil.which("keytool")
    if keytool:
        attempts.append(("keytool", [keytool, "-printcert", "-jarfile",
                                     str(apk_path)]))
    for method, argv in attempts:
        try:
            proc = subprocess.run(argv, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, timeout=120)
            out = proc.stdout.decode("utf-8", "replace")
            lines = [redact_text(line.strip()) for line in out.splitlines()
                     if re.search(r"(?i)signer|certificate (dn|sha-256|"
                                  r"sha-1|md5)|verified using|owner|issuer|"
                                  r"sha256", line)][:40]
            digests = sorted({m.lower().replace(":", "") for m in
                              re.findall(r"(?i)sha-?256[^0-9a-f]*"
                                         r"([0-9a-f:]{64,})", out)})
            return {"method": method, "exit_code": proc.returncode,
                    "lines": lines,
                    "sha256_digests": [d for d in digests
                                       if len(d) == 64]}
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"method": method, "error_kind": type(exc).__name__}
    return {"method": None,
            "error": "no apksigner/keytool available"}


def signer_info(apk_path, tools_dir):
    out = {"certificates": [], "sha256_set": []}
    try:
        data = Path(apk_path).read_bytes()
    except OSError as exc:
        out["error"] = f"apk unreadable: {type(exc).__name__}"
        return out
    out["apk_signing_block_present"] = b"APK Sig Block 42" in data
    certs, block_err = _signing_block_certs(data)
    out["signing_block"] = {"certs_found": len(certs), "error": block_err}
    try:
        with zipfile.ZipFile(apk_path) as zf:
            out["meta_inf_entries"] = [n for n in zf.namelist()
                                       if n.startswith("META-INF/")][:60]
            meta_certs = _meta_inf_certs(zf)
    except zipfile.BadZipFile:
        meta_certs = []
        out["meta_inf_error"] = "not a zip"
    out["meta_inf_certificates"] = meta_certs
    all_certs = certs + [c for c in meta_certs if c.get("sha256")]
    seen = {}
    for cert in all_certs:
        seen.setdefault(cert["sha256"], cert)
    out["certificates"] = [seen[k] for k in sorted(seen)]
    out["sha256_set"] = sorted(seen)
    if not out["sha256_set"]:
        out["tool_fallback"] = _tool_signer_lines(apk_path, tools_dir)
        out["sha256_set"] = (out["tool_fallback"].get("sha256_digests")
                             or [])
    out["method"] = ("signing-block" if certs else
                     "meta-inf-pkcs7" if out["certificates"] else
                     "tool-fallback" if out["sha256_set"] else
                     "unavailable")
    return out


# --------------------------------------------------------------------------
# APK census shape + dex header/string/class census (comparable for both
# builds: no decompile of the older build is assumed for the diff)
# --------------------------------------------------------------------------

URL_IN_STRING_RE = re.compile(r"https?://[^\s\"'<>\)\]\}]+")
DEX_RE = re.compile(r"classes\d*\.dex")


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


def dex_census(data):
    """Header counts + class-def package census + string-table shape
    (SDK marker presence, host shapes). String values never emitted
    except SDK hostnames."""
    out = {"size_bytes": len(data)}
    if len(data) < 0x70 or not data.startswith(b"dex\n"):
        out["error"] = "not a dex header"
        return out

    def u32(off):
        return struct.unpack_from("<I", data, off)[0]

    string_count, string_off = u32(0x38), u32(0x3C)
    type_count, type_off = u32(0x40), u32(0x44)
    field_count = u32(0x50)
    method_count = u32(0x58)
    class_count, class_off = u32(0x60), u32(0x64)
    out.update({"string_ids": string_count, "type_ids": type_count,
                "field_ids": field_count, "method_ids": method_count,
                "class_defs": class_count})
    strings = []
    for i in range(min(string_count, 400000)):
        try:
            (s_off,) = struct.unpack_from("<I", data, string_off + 4 * i)
            _len, p = _uleb128(data, s_off)
            end = data.find(b"\x00", p)
            strings.append(data[p:end].decode("utf-8", "replace"))
        except (struct.error, IndexError):
            strings.append("")
    type_desc = []
    for i in range(min(type_count, 200000)):
        try:
            (desc_idx,) = struct.unpack_from("<I", data, type_off + 4 * i)
            type_desc.append(strings[desc_idx]
                             if desc_idx < len(strings) else "")
        except struct.error:
            type_desc.append("")
    package_counter = collections.Counter()
    defpackage = 0
    for i in range(min(class_count, 200000)):
        try:
            (class_idx,) = struct.unpack_from("<I", data,
                                              class_off + 32 * i)
        except struct.error:
            break
        desc = type_desc[class_idx] if class_idx < len(type_desc) else ""
        if desc.startswith("L") and desc.endswith(";"):
            fqcn = desc[1:-1].replace("/", ".")
            # Full package kept for SDK prefix matching; truncating to
            # 3 segments first would false-match e.g. every
            # com.google.android.* class against the exoplayer prefix.
            package_counter[fqcn.rsplit(".", 1)[0] if "." in fqcn
                            else ""] += 1
            if fqcn.startswith("defpackage."):
                defpackage += 1
    out["defpackage_class_defs"] = defpackage
    top3 = collections.Counter()
    for pkg, count in package_counter.items():
        top3[".".join(pkg.split(".")[:3])] += count
    out["top_packages_3seg"] = capped(top3, 40)
    out["_package_counter"] = package_counter
    out["_strings_lower"] = [s.lower() for s in strings]
    # Host shapes from URL strings in the string table.
    sdk_hosts = collections.Counter()
    unknown_shapes = collections.Counter()
    url_strings = 0
    for s in strings:
        for url in URL_IN_STRING_RE.findall(s):
            url_strings += 1
            try:
                host = urllib.parse.urlsplit(url).hostname
            except ValueError:
                host = None
            if not host or "." not in host:
                continue
            if is_sdk_host(host):
                sdk_hosts[host.lower()] += 1
            else:
                unknown_shapes[host_shape(host)] += 1
    out["string_hosts"] = {
        "url_strings": url_strings,
        "sdk_hosts": capped(sdk_hosts, 40),
        "unknown_host_shapes": capped(unknown_shapes, 40),
        "unknown_host_shape_total": sum(unknown_shapes.values()),
    }
    return out


def sdk_fingerprints_from_dex(dex_rows):
    """Presence per SDK: class-def packages + string-table markers,
    using census.py's vocabulary. Comparable across builds."""
    packages = collections.Counter()
    lowered = []
    for row in dex_rows:
        packages.update(row.get("_package_counter") or {})
        lowered.extend(row.get("_strings_lower") or [])
    report = {}
    for sdk, spec in census_mod.SDK_FINGERPRINTS.items():
        pkg_hits = {}
        for prefix in spec["packages"]:
            n = sum(c for p, c in packages.items()
                    if p == prefix or p.startswith(prefix + "."))
            if n:
                pkg_hits[prefix] = n
        marker_hits = {}
        for marker in spec["markers"]:
            needle = marker.lower()
            n = sum(1 for s in lowered if needle in s)
            if n:
                marker_hits[marker] = n
        report[sdk] = {"present": bool(pkg_hits or marker_hits),
                       "package_classes_3seg": pkg_hits,
                       "string_marker_hits": marker_hits}
    return report


def apk_census(apk_path):
    apk_path = Path(apk_path)
    out = {"size_bytes": apk_path.stat().st_size,
           "sha256": sha256_file(apk_path)}
    with zipfile.ZipFile(apk_path) as zf:
        infos = zf.infolist()
        names = [i.filename for i in infos]
        out["entry_count"] = len(infos)
        out["total_uncompressed"] = sum(i.file_size for i in infos)
        out["top_level_counts"] = capped(collections.Counter(
            n.split("/", 1)[0] if "/" in n else "(root)" for n in names), 20)
        dex_rows = []
        for info in sorted((i for i in infos if DEX_RE.fullmatch(i.filename)),
                           key=lambda i: i.filename):
            row = dex_census(zf.read(info.filename))
            row["name"] = info.filename
            dex_rows.append(row)
        out["dex"] = [{k: v for k, v in r.items()
                       if not k.startswith("_")} for r in dex_rows]
        out["dex_count"] = len(dex_rows)
        out["class_defs_total"] = sum(r.get("class_defs", 0)
                                      for r in dex_rows)
        out["defpackage_class_defs_total"] = sum(
            r.get("defpackage_class_defs", 0) for r in dex_rows)
        out["sdk_fingerprints_dex"] = sdk_fingerprints_from_dex(dex_rows)
        native = collections.defaultdict(list)
        for info in infos:
            if info.filename.startswith("lib/") \
                    and info.filename.endswith(".so"):
                parts = info.filename.split("/")
                abi = parts[1] if len(parts) > 2 else "(unknown)"
                native[abi].append({"name": Path(info.filename).name,
                                    "size_bytes": info.file_size})
        out["native_by_abi"] = {
            abi: sorted(libs, key=lambda x: x["name"])
            for abi, libs in sorted(native.items())}
        assets = [{"name_or_shape": entry_name_or_shape(i.filename),
                   "size_bytes": i.file_size}
                  for i in infos if i.filename.startswith("assets/")
                  and not i.filename.endswith("/")]
        out["assets_count"] = len(assets)
        out["assets_total_size"] = sum(a["size_bytes"] for a in assets)
        out["assets_largest"] = sorted(assets,
                                       key=lambda a: -a["size_bytes"])[:40]
        dataf = [i for i in infos if Path(i.filename).name == "dataf"]
        out["dataf"] = {
            "present": bool(dataf),
            "entries": [{"name": i.filename, "size_bytes": i.file_size,
                         "compressed_size_bytes": i.compress_size,
                         "sha256": sha256_bytes(zf.read(i.filename))
                         if i.file_size <= 256 * 1024 * 1024 else None}
                        for i in dataf[:5]],
        }
        out["res_count"] = sum(1 for n in names
                               if n.startswith("res/")
                               and not n.endswith("/"))
        out["meta_inf"] = [{"name": i.filename, "size_bytes": i.file_size}
                           for i in infos
                           if i.filename.startswith("META-INF/")][:80]
        out["largest_entries"] = [
            {"name_or_shape": entry_name_or_shape(i.filename),
             "size_bytes": i.file_size}
            for i in sorted(infos, key=lambda i: -i.file_size)[:20]]
        host_shapes = collections.Counter()
        sdk_hosts = collections.Counter()
        for row in dex_rows:
            sh = row.get("string_hosts") or {}
            sdk_hosts.update(sh.get("sdk_hosts") or {})
            host_shapes.update(sh.get("unknown_host_shapes") or {})
        out["string_hosts_total"] = {
            "sdk_hosts": capped(sdk_hosts, 40),
            "unknown_host_shapes": capped(host_shapes, 40),
            "unknown_host_shape_total": sum(host_shapes.values()),
        }
    return out


def census_diff(first, second):
    """first=v7.5 census, second=older census."""
    def num(c, k):
        return c.get(k) if isinstance(c.get(k), (int, float)) else None

    scalars = {}
    for key in ("size_bytes", "entry_count", "total_uncompressed",
                "dex_count", "class_defs_total",
                "defpackage_class_defs_total", "assets_count",
                "assets_total_size", "res_count"):
        a, b = num(first, key), num(second, key)
        scalars[key] = {"v75": a, "older": b,
                        "delta_v75_minus_older":
                            (a - b) if a is not None and b is not None
                            else None}
    native = {}
    abis = sorted(set(first.get("native_by_abi") or {})
                  | set(second.get("native_by_abi") or {}))
    for abi in abis:
        a = {lib["name"]: lib["size_bytes"]
             for lib in (first.get("native_by_abi") or {}).get(abi, [])}
        b = {lib["name"]: lib["size_bytes"]
             for lib in (second.get("native_by_abi") or {}).get(abi, [])}
        native[abi] = {
            "libs": set_delta(a, b),
            "size_changes": {name: [a[name], b[name]]
                             for name in sorted(set(a) & set(b))
                             if a[name] != b[name]},
        }
    sdk_delta = {}
    for sdk in sorted(set(first.get("sdk_fingerprints_dex") or {})
                      | set(second.get("sdk_fingerprints_dex") or {})):
        a = (first.get("sdk_fingerprints_dex") or {}).get(sdk) or {}
        b = (second.get("sdk_fingerprints_dex") or {}).get(sdk) or {}
        if a.get("present") != b.get("present"):
            sdk_delta[sdk] = {"v75_present": bool(a.get("present")),
                              "older_present": bool(b.get("present"))}
    return {
        "scalars": scalars,
        "native_by_abi": native,
        "dataf": {"v75": first.get("dataf"), "older": second.get("dataf")},
        "sdk_presence_delta": sdk_delta,
        "string_hosts": {"v75": first.get("string_hosts_total"),
                         "older": second.get("string_hosts_total")},
        "top_level_counts": {"v75": first.get("top_level_counts"),
                             "older": second.get("top_level_counts")},
    }


# --------------------------------------------------------------------------
# Leg 1: version diff (older-build fetch is CI-network only; bounded)
# --------------------------------------------------------------------------

class HrefExtractor(html.parser.HTMLParser):
    """Collect candidate-bearing attribute values + JSON-LD script text.

    href/src/action/poster and every data-* attribute are taken as-is;
    any other attribute is taken only when its value already looks like
    a download reference (.apk / wp-content/uploads), which catches
    onclick-style handlers without harvesting the whole page."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.refs = []          # (value, attr_source)
        self.json_ld = []       # raw <script type="application/ld+json">
        self._in_json_ld = False
        self._json_ld_buf = []

    def handle_starttag(self, tag, attrs):
        attr_map = {}
        for key, value in attrs:
            if not value:
                continue
            key = key.lower()
            attr_map[key] = value
            if key in ("href", "src", "action", "poster") \
                    or key.startswith("data-"):
                self.refs.append((value.strip(), key))
            elif ".apk" in value.lower() \
                    or "wp-content/uploads" in value.lower():
                self.refs.append((value.strip(), key))
        if tag == "script" and "ld+json" in (
                attr_map.get("type") or "").lower():
            self._in_json_ld = True
            self._json_ld_buf = []

    def handle_data(self, data):
        if self._in_json_ld:
            self._json_ld_buf.append(data)

    def handle_endtag(self, tag):
        if tag == "script" and self._in_json_ld:
            self.json_ld.append("".join(self._json_ld_buf))
            self._in_json_ld = False
            self._json_ld_buf = []


# File-host link shapes: candidates, but the host is shape-only in
# output (candidate and, for these hosts, final download host alike).
# Stored as (name, tld) pairs, joined at import.
FILE_HOST_SUFFIXES = tuple(
    name + "." + tld for name, tld in (
        ("drive.google", "com"), ("docs.google", "com"),
        ("drive.usercontent.google", "com"), ("mediafire", "com"),
        ("mega", "nz"), ("mega.co", "nz"), ("dropbox", "com"),
        ("dropboxusercontent", "com"), ("onedrive.live", "com"),
        ("1drv", "ms"), ("box", "com"), ("pixeldrain", "com"),
        ("gofile", "io"), ("file", "io"), ("upload", "ee"),
        ("zippyshare", "com"), ("sendspace", "com"),
        ("wetransfer", "com"), ("transfer", "sh"),
        ("userscloud", "com"), ("solidfiles", "com"),
    ))
_STATIC_EXTS = (".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif",
                ".svg", ".ico", ".webp", ".woff", ".woff2", ".ttf",
                ".eot", ".mp4", ".webm", ".mp3", ".xml", ".json",
                ".txt", ".pdf")
_CONTENT_URL_RE = re.compile(
    r"""["'](?:contentUrl|downloadUrl)["']\s*:\s*["']([^"']+)["']""")
_RAW_REL_RE = re.compile(
    r"""["']([^"'\s]*(?:\.apk|wp-content/uploads|/download)[^"'\s]*)["']""",
    re.IGNORECASE)


def _is_file_host(host):
    host = (host or "").lower()
    return any(host == suffix or host.endswith("." + suffix)
               for suffix in FILE_HOST_SUFFIXES)


def _json_ld_refs(script_texts):
    """contentUrl/downloadUrl/url values from JSON-LD blocks; regex
    backstop when a block is not valid JSON."""
    refs = []

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ("contentUrl", "downloadUrl") \
                        and isinstance(value, str):
                    refs.append((value, "json-ld-" + key))
                elif key in ("url", "@id") and isinstance(value, str):
                    refs.append((value, "json-ld"))
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    for text in script_texts:
        try:
            walk(json.loads(text))
        except (ValueError, TypeError):
            for value in _CONTENT_URL_RE.findall(text):
                refs.append((value.replace("\\/", "/"), "json-ld"))
    return refs


def _classify_candidate(url, attr_source):
    """(kind, score) for a possible APK download URL, else None.

    Broader than '.apk hrefs': wp-content/uploads paths, /download
    paths, file-host links and JSON-LD contentUrls all qualify, ranked
    below a direct .apk. Static assets and bare navigation pages do
    not."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    path = urllib.parse.unquote(parts.path or "/")
    lower = path.lower()
    query = urllib.parse.unquote(parts.query or "").lower()
    basename = lower.rsplit("/", 1)[-1]
    if lower.endswith(_STATIC_EXTS):
        return None
    if ".apk" in query and not lower.endswith((".html", ".htm")):
        kind, score = "apk-in-query", 90
    elif lower.endswith(".apk"):
        kind, score = "apk-direct", 100
    elif "wp-content/uploads" in lower:
        kind, score = "wp-content-uploads", 80
    elif _is_file_host(parts.hostname):
        kind, score = "file-host", 70
    elif attr_source.startswith("json-ld"):
        kind, score = "json-ld-content-url", 60
    elif "/download" in lower or basename.startswith("download"):
        # A bare /download landing page (no query, no file extension)
        # usually renders links rather than serving the file: keep it
        # as a last resort, far below anything file-shaped.
        bare = lower.rstrip("/") in ("/download", "/downloads") \
            or basename in ("download", "downloads")
        kind = "download-path"
        score = 25 if bare and not parts.query else 45
    elif "download" in query:
        kind, score = "download-query", 40
    else:
        return None
    if lower in ("/", ""):
        return None
    if basename.endswith((".html", ".htm", ".php")) \
            and "download" not in basename \
            and kind == "json-ld-content-url":
        return None
    if "cric" in lower:
        score += 10
    if re.search(r"v?\d+\.\d+", basename):
        score += 5
    if attr_source.startswith("json-ld"):
        score += 5
    if basename.endswith((".zip", ".xapk", ".apks")):
        score -= 20
    return kind, score


def _rewrite_file_host_url(url):
    """Deterministic direct-download rewrites for landing-page shapes
    (Drive file view, Dropbox share). Internal only: the URL itself is
    never emitted. Other hosts (e.g. MediaFire landing pages) are left
    as-is and will simply fail the APK check."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return url
    host = (parts.hostname or "").lower()
    labels = host.split(".")
    if labels[:1] == ["drive"] and labels[-2:] == ["google", "com"]:
        match = re.search(r"/file/d/([\w-]{10,})", parts.path)
        if not match:
            ids = urllib.parse.parse_qs(parts.query).get("id") or []
            match = re.match(r"([\w-]{10,})$", ids[0]) if ids else None
        if match:
            return urllib.parse.urlunsplit(
                (parts.scheme, parts.netloc, "/uc",
                 "export=download&id=" + match.group(1), ""))
    if "dropbox" in labels:
        query = dict(urllib.parse.parse_qsl(parts.query))
        if query.get("dl") != "1" and ("/s/" in parts.path
                                       or "/scl/fi/" in parts.path):
            query["dl"] = "1"
            return urllib.parse.urlunsplit(
                (parts.scheme, parts.netloc, parts.path,
                 urllib.parse.urlencode(query), ""))
    return url


def _extract_page_candidates(body_text, base_url, source_page_urls):
    """All download candidates on one page, deduped by URL.
    Returns [{url, kind, kinds, score, attr_source}] in page order."""
    parser = HrefExtractor()
    try:
        parser.feed(body_text)
    except Exception:
        pass
    refs = list(parser.refs)
    refs += _json_ld_refs(parser.json_ld)
    for value in _CONTENT_URL_RE.findall(body_text)[:200]:
        refs.append((value.replace("\\/", "/"), "json-ld"))
    for value in URL_IN_STRING_RE.findall(body_text)[:2000]:
        refs.append((value, "raw-url"))
    for value in _RAW_REL_RE.findall(body_text)[:500]:
        refs.append((value, "raw-relative"))
    source_keys = set()
    for page in source_page_urls:
        p = urllib.parse.urlsplit(page)
        source_keys.add(((p.hostname or "").lower(),
                         (p.path or "/").rstrip("/") or "/"))
    by_url = {}
    order = []
    for raw, attr_source in refs:
        if not raw or len(raw) > 2048:
            continue
        value = raw.replace("&amp;", "&").strip().strip("\"'")
        # Attribute values that embed a URL in JS (onclick etc.):
        # pull the URL-shaped token out before resolving.
        embedded = URL_IN_STRING_RE.search(value)
        if embedded and not value.lower().startswith(("http://",
                                                      "https://", "/",
                                                      ".")):
            value = embedded.group(0)
        absolute = urllib.parse.urljoin(base_url, value)
        absolute = urllib.parse.urldefrag(absolute)[0]
        classified = _classify_candidate(absolute, attr_source)
        if not classified:
            continue
        kind, score = classified
        parts = urllib.parse.urlsplit(absolute)
        kinds = [kind]
        if "wp-content/uploads" in (parts.path or "").lower() \
                and "wp-content-uploads" not in kinds:
            kinds.append("wp-content-uploads")
        if _is_file_host(parts.hostname) and "file-host" not in kinds:
            kinds.append("file-host")
        # Never 'download' one of the source pages themselves (the
        # v6.6 slug page, a /download landing, ...): HTML, not an APK.
        if kind != "apk-direct" and (
                ((parts.hostname or "").lower(),
                 (parts.path or "/").rstrip("/") or "/") in source_keys):
            continue
        absolute = _rewrite_file_host_url(absolute)
        if absolute in by_url:
            entry = by_url[absolute]
            for extra_kind in kinds:
                if extra_kind not in entry["kinds"]:
                    entry["kinds"].append(extra_kind)
            if score > entry["score"]:
                entry.update(kind=kind, score=score,
                             attr_source=attr_source)
            continue
        entry = {"url": absolute, "kind": kind, "kinds": kinds,
                 "score": score, "attr_source": attr_source}
        by_url[absolute] = entry
        order.append(entry)
    return order


def _http_get_capped(url, cap_bytes, timeout):
    """GET with size cap. Returns (status, final_url, body_bytes,
    content_type). Raises on transport/HTTP error."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                               "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read(cap_bytes + 1)
        return (getattr(resp, "status", 200), resp.geturl(), body,
                resp.headers.get_content_type())


def _download_capped(url, dest, cap_bytes, timeout):
    """Stream to dest with cap + wall-clock deadline + SHA-256.
    Returns dict; partial files are removed on failure."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                               "Accept": "*/*"})
    started = time.monotonic()
    h = hashlib.sha256()
    total = 0
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            final_url = resp.geturl()
            status = getattr(resp, "status", 200)
            content_type = resp.headers.get_content_type()
            declared = resp.headers.get("Content-Length")
            with open(dest, "wb") as fh:
                while True:
                    if time.monotonic() - started > timeout:
                        raise TimeoutError("download deadline exceeded")
                    chunk = resp.read(256 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > cap_bytes:
                        raise ValueError(
                            f"size cap exceeded ({cap_bytes} bytes)")
                    h.update(chunk)
                    fh.write(chunk)
        return {"ok": True, "http_status": status,
                "final_url": final_url, "content_type": content_type,
                "declared_content_length": declared,
                "size_bytes": total, "sha256": h.hexdigest(),
                "duration_sec": round(time.monotonic() - started, 2)}
    except Exception as exc:
        try:
            Path(dest).unlink()
        except OSError:
            pass
        return {"ok": False, "error_kind": type(exc).__name__,
                "error": str(exc)[:300], "bytes_before_failure": total,
                "duration_sec": round(time.monotonic() - started, 2)}


def find_jadx(tools_dir):
    candidates = []
    if tools_dir:
        base = Path(tools_dir)
        candidates += [base / "jadx" / "bin" / "jadx",
                       base / "bin" / "jadx", base / "jadx"]
    which = shutil.which("jadx")
    if which:
        candidates.append(Path(which))
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def jadx_manifest(apk_path, tools_dir, work_dir, timeout):
    """Decode ONLY resources of the older APK (manifest) via jadx.
    Returns (manifest_dict_or_None, attempt_record)."""
    jadx = find_jadx(tools_dir)
    record = {"jadx_found": jadx is not None,
              "jadx_name": jadx.name if jadx else None}
    if jadx is None:
        record["error"] = "jadx not found under --tools-dir or PATH"
        return None, record
    out_dir = Path(work_dir) / "older-jadx"
    if out_dir.exists():
        shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    argv = [str(jadx), "--no-src", "--no-debug-info",
            "-d", str(out_dir), str(apk_path)]
    started = time.monotonic()
    try:
        proc = subprocess.run(argv, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=timeout)
        record["exit_code"] = proc.returncode
        record["output_lines"] = proc.stdout.decode(
            "utf-8", "replace").count("\n")
    except subprocess.TimeoutExpired:
        record["error"] = f"jadx timed out after {timeout}s"
        return None, record
    except OSError as exc:
        record["error_kind"] = type(exc).__name__
        return None, record
    finally:
        record["duration_sec"] = round(time.monotonic() - started, 2)
    manifest = manifest_from_jadx_dir(out_dir)
    if "error" in manifest:
        record["error"] = manifest["error"]
        return None, record
    return manifest, record


def version_diff_leg(args, v75_census, v75_manifest, v75_signer, work_dir):
    out = {"attempts": [], "conclusion_limits": [], "source_pages": []}
    # Explicit --older-page-url (repeatable) overrides the default
    # ordered source-page list; otherwise every default page is tried.
    raw_pages = getattr(args, "older_page_url", None)
    if isinstance(raw_pages, str):
        page_urls = [raw_pages]
    elif raw_pages:
        page_urls = list(raw_pages)
    else:
        page_urls = list(DEFAULT_OLDER_PAGES)
    # Source-page domains are provenance evidence: named on purpose.
    # Paths stay shape-only. older_page_host/_path_shape keep the
    # first page for backward compatibility.
    first = urllib.parse.urlsplit(page_urls[0]) if page_urls else None
    out["older_page_host"] = first.hostname if first else None
    out["older_page_path_shape"] = d3s.path_shape(first.path) \
        if first and first.hostname else None
    out["older_page_hosts"] = [
        urllib.parse.urlsplit(u).hostname for u in page_urls]
    out["source_page_count"] = len(page_urls)
    cap = args.max_older_mb * 1024 * 1024

    # --- fetch every source page in order, extract candidates ---------
    # A dead/gated page no longer ends the leg: record it and move on.
    # Candidates are pooled across pages, deduped by URL, then ranked
    # by kind strength with page order as tiebreak; at most 3 download
    # attempts total across all pages (below).
    pooled = {}     # url -> candidate dict (+ page provenance)
    reachable = 0
    for page_index, page_url in enumerate(page_urls):
        page_parts = urllib.parse.urlsplit(page_url)
        page_host = page_parts.hostname
        record = {"page_index": page_index, "host": page_host,
                  "path_shape": d3s.path_shape(page_parts.path)
                  if page_host else None,
                  "candidate_count": 0, "new_candidate_count": 0,
                  "candidate_kinds": {}}
        try:
            status, final_url, body, ctype = _http_get_capped(
                page_url, MAX_SOURCE_BYTES, args.older_timeout)
        except Exception as exc:
            record.update(ok=False, error_kind=type(exc).__name__,
                          error=str(exc)[:300])
            out["source_pages"].append(record)
            continue
        reachable += 1
        final_host = urllib.parse.urlsplit(final_url).hostname
        record.update(
            ok=True, http_status=status, content_type=ctype,
            body_bytes_capped=len(body),
            body_truncated_possible=len(body) > MAX_SOURCE_BYTES,
            final_host=final_host,
            redirected_off_page_host=final_host != page_host)
        page_candidates = _extract_page_candidates(
            body.decode("utf-8", "replace"), final_url, page_urls)
        record["candidate_count"] = len(page_candidates)
        record["candidate_kinds"] = capped(collections.Counter(
            c["kind"] for c in page_candidates), 10)
        record["candidate_host_shapes"] = capped(collections.Counter(
            host_shape(urllib.parse.urlsplit(c["url"]).hostname or "")
            for c in page_candidates), 10)
        for cand in page_candidates:
            existing = pooled.get(cand["url"])
            if existing is None:
                pooled[cand["url"]] = {
                    **cand, "page_index": page_index,
                    "page_host": page_host,
                    "source_page_indices": [page_index]}
                record["new_candidate_count"] += 1
            else:
                if page_index not in existing["source_page_indices"]:
                    existing["source_page_indices"].append(page_index)
                for kind in cand["kinds"]:
                    if kind not in existing["kinds"]:
                        existing["kinds"].append(kind)
                if cand["score"] > existing["score"]:
                    existing.update(kind=cand["kind"],
                                    score=cand["score"],
                                    attr_source=cand["attr_source"])
        out["source_pages"].append(record)
    out["source_pages_reachable"] = reachable
    # Backward-compatible fetch summary (per-page detail above).
    out["page_fetch"] = {"ok": reachable > 0,
                         "pages_tried": len(page_urls),
                         "pages_reachable": reachable}
    candidates = sorted(pooled.values(),
                        key=lambda c: (-c["score"], c["page_index"]))
    out["apk_candidate_count"] = len(candidates)
    out["apk_candidate_kind_counts"] = capped(collections.Counter(
        c["kind"] for c in candidates), 10)
    out["apk_candidate_host_shapes"] = capped(collections.Counter(
        host_shape(urllib.parse.urlsplit(c["url"]).hostname or "")
        for c in candidates), 10)
    out["apk_candidate_basenames_shape"] = [
        entry_name_or_shape(Path(urllib.parse.urlsplit(c["url"]).path).name)
        for c in candidates[:10]]
    out["apk_candidates_top"] = [{
        "kind": c["kind"], "kinds": c["kinds"], "score": c["score"],
        "attr_source": c["attr_source"],
        "source_page_index": c["page_index"],
        "source_page_host": c["page_host"],
        "source_page_indices": c["source_page_indices"],
        "host_shape": host_shape(
            urllib.parse.urlsplit(c["url"]).hostname or ""),
        "basename_shape": entry_name_or_shape(
            Path(urllib.parse.urlsplit(c["url"]).path).name),
    } for c in candidates[:10]]
    if not candidates:
        out["verdict"] = (
            f"inconclusive: {len(page_urls)} source page(s) tried, "
            f"{reachable} reachable, but no APK/download candidates "
            "found on any of them")
        out["conclusion_limits"].append(
            "pages may render download links via JS or gate them; "
            "static HTML extraction (href/src/data-*, JSON-LD "
            "contentUrl, .apk//download/wp-content/uploads/file-host "
            "shapes) found none; no older build obtained, version "
            "lineage untested")
        return out

    # --- download candidates: at most 3 attempts total across pages ---
    older_path = Path(work_dir) / "older.apk"
    chosen = None
    for idx, cand in enumerate(candidates[:3]):
        url = cand["url"]
        attempt = {"candidate_index": idx,
                   "candidate_kind": cand["kind"],
                   "candidate_kinds": cand["kinds"],
                   "candidate_attr_source": cand["attr_source"],
                   "source_page_index": cand["page_index"],
                   "source_page_host": cand["page_host"],
                   "candidate_host_shape": host_shape(
                       urllib.parse.urlsplit(url).hostname or ""),
                   "candidate_basename_shape": entry_name_or_shape(
                       Path(urllib.parse.urlsplit(url).path).name)}
        result = _download_capped(url, older_path, cap, args.older_timeout)
        attempt.update({k: v for k, v in result.items()
                        if k != "final_url"})
        if result.get("ok"):
            final = urllib.parse.urlsplit(result["final_url"])
            # Final download host named (provenance); path redacted.
            # File hosts are the exception: shape only in output.
            if _is_file_host(final.hostname):
                attempt["final_download_host"] = None
                attempt["final_download_host_shape"] = host_shape(
                    final.hostname or "")
            else:
                attempt["final_download_host"] = final.hostname
                attempt["final_download_host_shape"] = host_shape(
                    final.hostname or "")
            attempt["final_path_shape"] = d3s.path_shape(final.path)
            attempt["is_zip"] = zipfile.is_zipfile(older_path)
            if attempt["is_zip"]:
                try:
                    with zipfile.ZipFile(older_path) as zf:
                        attempt["has_manifest_entry"] = \
                            "AndroidManifest.xml" in zf.namelist()
                        attempt["has_dex"] = any(
                            DEX_RE.fullmatch(n) for n in zf.namelist())
                except zipfile.BadZipFile:
                    attempt["has_manifest_entry"] = False
                    attempt["has_dex"] = False
            attempt["looks_like_apk"] = bool(
                attempt.get("has_manifest_entry") and attempt.get("has_dex"))
            if attempt["looks_like_apk"]:
                chosen = attempt
                out["attempts"].append(attempt)
                break
            attempt["rejected_reason"] = "downloaded file is not an APK " \
                                         "(no manifest/dex entries)"
            try:
                older_path.unlink()
            except OSError:
                pass
        out["attempts"].append(attempt)
    if chosen is None:
        out["verdict"] = ("inconclusive: no candidate downloaded as a "
                          "valid APK within caps")
        out["conclusion_limits"].append(
            "mirror may be dead, gated, or serving non-APK content; "
            "lineage untested")
        return out

    out["older_download"] = {
        "source_page_index": chosen.get("source_page_index"),
        "source_page_host": chosen.get("source_page_host"),
        "candidate_kind": chosen.get("candidate_kind"),
        "final_download_host": chosen.get("final_download_host"),
        "final_download_host_shape":
            chosen.get("final_download_host_shape"),
        "final_path_shape": chosen.get("final_path_shape"),
        "size_bytes": chosen.get("size_bytes"),
        "sha256": chosen.get("sha256"),
        "content_type": chosen.get("content_type"),
        "size_cap_bytes": cap,
        "note": "downloaded in CI to the work dir only; deleted after "
                "analysis; never committed or uploaded as an artifact",
    }
    try:
        older_census = apk_census(older_path)
        out["older_census"] = older_census
        if "error" in v75_census:
            out["census_diff"] = {"error": "v7.5 census failed; "
                                           "older census recorded only"}
        else:
            out["census_diff"] = census_diff(v75_census, older_census)

        # Manifest: jadx resources preferred, binary AXML fallback;
        # record both when they disagree on identity fields.
        jadx_man, jadx_rec = jadx_manifest(
            older_path, args.tools_dir, work_dir, args.jadx_timeout)
        out["older_manifest_jadx_attempt"] = jadx_rec
        axml_man = manifest_from_apk(older_path)
        older_manifest = jadx_man or axml_man
        out["older_manifest"] = older_manifest
        if jadx_man and "error" not in axml_man:
            out["older_manifest_crosscheck"] = {
                "package_agrees": jadx_man.get("package")
                                  == axml_man.get("package"),
                "version_code_agrees": str(jadx_man.get("version_code"))
                                       == str(axml_man.get("version_code")),
                "axml_package": axml_man.get("package"),
                "axml_version": [axml_man.get("version_name"),
                                 axml_man.get("version_code")],
            }
        out["manifest_diff"] = manifest_diff(v75_manifest, older_manifest)

        older_signer = signer_info(older_path, args.tools_dir)
        out["older_signer"] = older_signer
        out["v75_signer"] = v75_signer
        v75_set = set(v75_signer.get("sha256_set") or [])
        older_set = set(older_signer.get("sha256_set") or [])
        signer_cmp = {
            "v75_sha256_set": sorted(v75_set),
            "older_sha256_set": sorted(older_set),
            "intersection": sorted(v75_set & older_set),
            "same_signer": bool(v75_set & older_set),
            "both_measured": bool(v75_set and older_set),
            "v75_matches_known_prefix": any(
                s.startswith(KNOWN_V75_SIGNER_PREFIX) for s in v75_set),
            "older_matches_known_v75_prefix": any(
                s.startswith(KNOWN_V75_SIGNER_PREFIX) for s in older_set),
            "methods": [v75_signer.get("method"),
                        older_signer.get("method")],
        }
        out["signer_comparison"] = signer_cmp

        pkg_same = (older_manifest.get("package")
                    == v75_manifest.get("package")
                    and older_manifest.get("package") is not None)
        try:
            older_is_older = (int(older_manifest["version_code"])
                              < int(v75_manifest["version_code"]))
        except (KeyError, TypeError, ValueError):
            older_is_older = None
        out["identity"] = {"package_same": pkg_same,
                           "older_version_code_is_lower": older_is_older}
        if not pkg_same:
            verdict = ("different-package: mirror APK is not the same "
                       "app identity; diff is shape context only")
        elif signer_cmp["same_signer"] and older_is_older:
            verdict = ("same-lineage: same package, same signer cert, "
                       "lower versionCode -- consistent with an older "
                       "build of the same app (mirror provenance still "
                       "unverified; see limits)")
        elif signer_cmp["same_signer"]:
            verdict = ("same package and signer, but versionCode is not "
                       "lower: mirror build is same-lineage yet not "
                       " demonstrably older")
        elif signer_cmp["both_measured"]:
            verdict = ("different-signer: same package name signed by a "
                       "different cert -- repackaged or re-signed build; "
                       "treat mirror as untrusted lineage")
        else:
            verdict = ("inconclusive signer: cert digest unavailable on "
                       "one side; package/version shape only")
        out["verdict"] = verdict
        out["conclusion_limits"] += [
            "older build comes from a third-party mirror page, not a "
            "vendor-controlled source: same package+signer proves the "
            "APK was signed with the same key, not that the mirror is "
            "authorised or the build unmodified before signing",
            "census diff is zip/dex/manifest shape only; the older "
            "build was not decompiled wholesale, so code-level deltas "
            "are SDK/permission/component granularity",
        ]
        return out
    finally:
        # The older APK must never ride into an artifact or the repo.
        try:
            older_path.unlink()
            out["older_download"]["deleted_after_analysis"] = True
        except OSError:
            if "older_download" in out:
                out["older_download"]["deleted_after_analysis"] = False
        jadx_tree = Path(work_dir) / "older-jadx"
        if jadx_tree.exists():
            shutil.rmtree(jadx_tree, ignore_errors=True)


# --------------------------------------------------------------------------
# Own single pass over jadx sources: per-class shape features (leg 3),
# dataf reader xrefs (leg 4), version-constant candidates (leg 2).
# String literal VALUES are never stored except: asset-open literals and
# asset-name constants (emitted only via entry_name_or_shape), version
# strings matching a strict version shape inside known SDK packages,
# and safe header/mime/category labels via deep3 categorisation.
# --------------------------------------------------------------------------

IMPORT_RE = d3s.IMPORT_RE
DECL_RE = d3s.DECL_RE
FIELD_RE = d3s.FIELD_RE
METHOD_RE = d3s.METHOD_RE
ANNOTATION_RE = d3s.ANNOTATION_RE
STRING_RE = d3s.STRING_RE
R_REF_RE = d3s.R_REF_RE
INVOKE_RE = re.compile(r"\.(\w{2,48})\s*\(")
STATIC_CALL_RE = re.compile(r"\b([A-Z]\w*)\.(\w{2,48})\s*\(")
NEW_RE = re.compile(r"\bnew\s+([A-Z][\w.]*)\s*[<(]")
CONST_STRING_RE = re.compile(
    r"\bstatic\s+final\s+String\s+(\w+)\s*=\s*\"((?:\\.|[^\"\\])*)\"")
VERSION_CONST_RE = re.compile(
    r"\b([A-Z][A-Z0-9_]*VERSION[A-Z0-9_]*|versionName|sdkVersion|"
    r"libraryVersion|version)\s*=\s*"
    r"\"(\d+\.\d+(?:\.\d+)?(?:[-.+][0-9A-Za-z.-]+)?)\"")
VERSION_SHAPE_RE = re.compile(
    r"^\d+\.\d+(?:\.\d+)?(?:[-.+][0-9A-Za-z.-]+)?$")
UA_VERSION_RE = re.compile(
    r"\b(okhttp|retrofit|glide|coil|exoplayerlib|exoplayer|media3|"
    r"firebase|crashlytics|mintegral|mbridge|admaven|gson|moshi)"
    r"[/\s-](\d+\.\d+(?:\.\d+)?)\b", re.IGNORECASE)
KOTLIN_METADATA_MV_RE = re.compile(
    r"@Metadata\(\s*mv\s*=\s*\{([^}]{1,40})\}")
ASSET_OPEN_RE = re.compile(
    r"(?:getAssets\(\)|assetManager|assets|am)\s*\.\s*open\s*\(\s*"
    r"(?:\"([^\"]{1,160})\")?")
ASSET_ANY_OPEN_RE = re.compile(r"\.open\s*\(")
GET_ASSETS_RE = re.compile(r"getAssets\s*\(\s*\)")
ASSET_MANAGER_TYPE_RE = re.compile(r"\bAssetManager\b")
ASSET_LIST_RE = re.compile(r"(?:getAssets\(\)|assetManager|assets)\s*\.\s*list\s*\(")
ASSET_OPEN_FD_RE = re.compile(r"\.openFd\s*\(")
ZIP_CTOR_RE = re.compile(
    r"new\s+(ZipInputStream|ZipFile|JarFile|JarInputStream|"
    r"GZIPInputStream|InflaterInputStream|CipherInputStream|"
    r"CheckedInputStream)\s*\(")
ZIP_TYPE_RE = re.compile(
    r"\b(ZipInputStream|ZipFile|JarFile|JarInputStream|ZipEntry)\b")
DATAF_WORD_RE = re.compile(r"(?i)dataf")
READER_NEEDLES = {
    "zip_input_stream": "zipinputstream", "zip_file": "zipfile",
    "jar_file": "jarfile", "jar_input_stream": "jarinputstream",
    "gzip_input_stream": "gzipinputstream",
    "inflater_input_stream": "inflaterinputstream",
    "cipher_input_stream": "cipherinputstream",
    "asset_manager_type": "assetmanager", "get_assets_call": "getassets()",
    "asset_open_fd": "openfd(", "asset_list": ".list(",
    "open_raw_resource": "openrawresource",
    "get_identifier": "getidentifier(",
    "dex_class_loader": "dexclassloader",
    "in_memory_dex_class_loader": "inmemorydexclassloader",
    "path_class_loader": "pathclassloader",
    "reflection_class_for_name": "class.forname(",
    "native_load_library": "system.loadlibrary",
    "file_input_stream": "fileinputstream",
    "assets_path_literal": '"assets/',
}
NAME_SUFFIXES = (
    "Activity", "Fragment", "Adapter", "ViewHolder", "Builder",
    "Callback", "Listener", "Exception", "Error", "Factory", "Manager",
    "Helper", "Utils", "Util", "Service", "Receiver", "Provider",
    "View", "Layout", "Dialog", "Player", "Loader", "Parser", "Client",
    "Config", "Settings", "Model", "Data", "Info", "Request", "Response",
    "Interceptor", "Renderer", "Source", "Sink", "Cache", "Store",
    "Repository", "ViewModel", "Worker", "Task", "Handler", "Thread",
    "Animator", "Drawable", "Bitmap", "Codec", "Decoder", "Encoder",
    "Extractor", "Muxer", "Track", "Format", "Session", "Controller",
)


def _bucket(n, edges=(0, 1, 2, 4, 8, 16, 32, 64, 128)):
    for i, edge in enumerate(edges):
        if n <= edge:
            return f"le{edge}"
    return "gt128"


def class_features(text, lower, package, name):
    """Shape features as a set of prefixed tokens (binary presence)."""
    feats = set()
    imports = IMPORT_RE.findall(text)
    for imp in imports:
        parts = imp.split(".")
        if parts[0] == "defpackage":
            continue
        feats.add("imp:" + ".".join(parts[:3]))
        feats.add("imp2:" + ".".join(parts[:2]))
    decl_kinds = []
    for kind, _dn, extends, implements in DECL_RE.findall(text):
        decl_kinds.append(kind)
        supers = []
        if extends:
            supers.append(extends)
        if implements:
            supers += [p.strip().split("<")[0].strip()
                       for p in implements.split(",") if p.strip()]
        for sup in supers:
            if sup.startswith("defpackage") or "." not in sup:
                feats.add("super:defpackage-or-bare")
            else:
                feats.add("super:" + ".".join(sup.split(".")[:3]))
                feats.add("supername:" + sup.rsplit(".", 1)[-1])
    for kind in set(decl_kinds):
        feats.add("decl:" + kind)
    if re.search(r"\babstract\s+(?:class|interface)\b", text):
        feats.add("decl:abstract")
    if re.search(r"\bfinal\s+class\b", text):
        feats.add("decl:final")
    if "$" in name:
        feats.add("shape:inner-class")
    for suffix in NAME_SUFFIXES:
        if name.endswith(suffix) and len(name) > len(suffix):
            feats.add("namesuffix:" + suffix)
    methods = [m for _rt, m, _p in METHOD_RE.findall(text)
               if m not in ("if", "for", "while", "switch", "catch",
                            "return")]
    feats.add("methods:" + _bucket(len(methods)))
    for m in methods:
        if len(m) >= 3 and not re.fullmatch(r"[a-z]{1,2}\d*", m):
            feats.add("declmethod:" + m)
    fields = FIELD_RE.findall(text)
    feats.add("fields:" + _bucket(len(fields)))
    for ftype, _fname in fields:
        base = re.sub(r"<.*>", "", ftype).strip().rstrip("[]")
        if "." in base and not base.startswith("defpackage"):
            feats.add("fieldtype:" + ".".join(base.split(".")[:3]))
        elif base in ("String", "int", "long", "boolean", "float",
                      "double", "byte", "Object", "List", "Map", "Set"):
            feats.add("fieldtype:" + base)
    for ann in set(ANNOTATION_RE.findall(text)):
        if len(ann) >= 3:
            feats.add("annotation:" + ann)
    invoked = INVOKE_RE.findall(text)
    feats.add("invokes:" + _bucket(len(invoked), (0, 2, 5, 10, 25, 50,
                                                  100, 250)))
    for m in set(invoked):
        if len(m) >= 3:
            feats.add("call:" + m)
    for recv, _m in STATIC_CALL_RE.findall(text):
        if len(recv) >= 3:
            feats.add("staticrecv:" + recv)
    for created in NEW_RE.findall(text):
        simple = created.rsplit(".", 1)[-1]
        if len(simple) >= 3:
            feats.add("new:" + simple)
    strings = STRING_RE.findall(text)[:d3s.MAX_STRINGS_PER_FILE]
    feats.add("strings:" + _bucket(len(strings), (0, 1, 3, 8, 20, 50)))
    cats = collections.Counter(d3s.categorize_string(s) for s in strings)
    for cat in cats:
        feats.add("strcat:" + cat)
    for kind, _rname in R_REF_RE.findall(text):
        feats.add("rref:" + kind)
    lines = text.count("\n") + 1
    feats.add("lines:" + _bucket(lines, (10, 30, 80, 200, 500, 1200)))
    if "native " in text:
        feats.add("shape:native-method")
    if "synchronized" in text:
        feats.add("shape:synchronized")
    if "extends Thread" in text or "implements Runnable" in text:
        feats.add("shape:thread-like")
    return feats, {
        "imports": imports[:40], "methods": len(methods),
        "fields": len(fields), "lines": lines,
        "string_categories": dict(cats),
    }


def scan_sources_own(jadx_dir, asset_basenames):
    """Returns (records, dataf_raw, version_hits, error)."""
    sources = jadx_dir / "sources"
    records = []
    dataf = {
        "pattern_files": collections.Counter(),
        "pattern_occurrences": collections.Counter(),
        "pattern_examples": collections.defaultdict(list),
        "asset_open_literals": collections.Counter(),
        "asset_open_nonliteral_examples": [],
        "asset_open_classes": [],
        "zip_classes": [],
        "asset_and_zip_classes": [],
        "dataf_literal_classes": [],
        "dataf_substring_classes": [],
        "dataf_identifier_classes": [],
        "asset_name_constants": [],
        "asset_constants_by_value": collections.Counter(),
    }
    version_hits = []   # {fqcn, package, const, version, kind}
    kotlin_mv = collections.Counter()   # @Metadata mv tuple -> classes
    if not sources.is_dir():
        return records, dataf, version_hits, "jadx sources dir missing"
    asset_set = set(asset_basenames)
    for path in sorted(sources.rglob("*.java")):
        rel = path.relative_to(sources)
        package = ".".join(rel.parts[:-1])
        name = path.stem
        fqcn = f"{package}.{name}" if package else name
        try:
            size = path.stat().st_size
            with open(path, "rb") as fh:
                raw = fh.read(MAX_SOURCE_BYTES)
            text = raw.decode("utf-8", "replace")
        except OSError:
            continue
        lower = text.lower()
        feats, meta = class_features(text, lower, package, name)
        records.append({
            "fqcn": fqcn, "package": package, "name": name,
            "size_bytes": size, "features": feats, **meta,
        })

        # --- dataf reader xrefs ---
        hits = {}
        for label, needle in READER_NEEDLES.items():
            n = lower.count(needle)
            if n:
                hits[label] = n
        opens = ASSET_OPEN_RE.findall(text)
        literal_opens = [o for o in opens if o]
        if opens:
            hits["asset_open_call"] = len(opens)
        if literal_opens:
            hits["asset_open_literal"] = len(literal_opens)
            for lit in literal_opens:
                dataf["asset_open_literals"][lit] += 1
        if len(opens) > len(literal_opens):
            hits["asset_open_nonliteral"] = len(opens) - len(literal_opens)
            if len(dataf["asset_open_nonliteral_examples"]) < 20:
                dataf["asset_open_nonliteral_examples"].append(fqcn)
        zip_ctors = ZIP_CTOR_RE.findall(text)
        if zip_ctors:
            hits["zip_constructor"] = len(zip_ctors)
        has_asset = bool(opens or GET_ASSETS_RE.search(text)
                         or ASSET_MANAGER_TYPE_RE.search(text))
        has_zip = bool(zip_ctors or ZIP_TYPE_RE.search(text))
        if has_asset:
            dataf["asset_open_classes"].append(fqcn)
        if has_zip:
            dataf["zip_classes"].append(fqcn)
        if has_asset and has_zip:
            dataf["asset_and_zip_classes"].append(fqcn)
        for label, n in hits.items():
            dataf["pattern_files"][label] += 1
            dataf["pattern_occurrences"][label] += n
            if len(dataf["pattern_examples"][label]) < 8:
                dataf["pattern_examples"][label].append(fqcn)
        # 'dataf' contexts: exact literal vs substring-in-literal vs
        # identifier/comment mention. Values never stored.
        strings = STRING_RE.findall(text)
        exact = any(s == "dataf" or s == "assets/dataf" for s in strings)
        substring = any("dataf" in s.lower() and s not in ("dataf",
                                                           "assets/dataf")
                        for s in strings)
        if exact:
            dataf["dataf_literal_classes"].append(fqcn)
        if substring:
            dataf["dataf_substring_classes"].append(fqcn)
        if not exact and not substring and DATAF_WORD_RE.search(text):
            dataf["dataf_identifier_classes"].append(fqcn)
        # Asset filename constants: static final String whose value is
        # an actual asset basename (or any short filename shape).
        for const_name, value in CONST_STRING_RE.findall(text):
            if value in asset_set or Path(value).name in asset_set:
                dataf["asset_name_constants"].append({
                    "class": fqcn, "constant": const_name,
                    "value_shape": entry_name_or_shape(value),
                    "matches_asset": True})
                dataf["asset_constants_by_value"][value] += 1
            elif re.fullmatch(r"[\w./-]{1,60}\.[a-z0-9]{2,8}", value) \
                    and "/" not in value.strip("/").split("/")[0][:1]:
                # filename-shaped constant, not a known asset: count
                # shape only via the value-shape list (capped later)
                if len(dataf["asset_name_constants"]) < 400:
                    dataf["asset_name_constants"].append({
                        "class": fqcn, "constant": const_name,
                        "value_shape": entry_name_or_shape(value),
                        "matches_asset": False})

        # --- version constant candidates (leg 2) ---
        seen_consts = set()
        for const_name, version in VERSION_CONST_RE.findall(text):
            if (const_name, version) in seen_consts:
                continue
            seen_consts.add((const_name, version))
            version_hits.append({"fqcn": fqcn, "package": package,
                                 "constant": const_name,
                                 "version": version,
                                 "kind": "named-constant"})
        # BuildConfig VERSION* fields: any static-final String field
        # of a BuildConfig class whose value is version-shaped (the
        # SBOM leg only credits these inside an SDK's own package, so
        # the app's own BuildConfig cannot leak in as an SDK version).
        if name == "BuildConfig" or name.endswith("BuildConfig"):
            for const_name, value in CONST_STRING_RE.findall(text):
                if "VERSION" not in const_name.upper() \
                        or not VERSION_SHAPE_RE.match(value) \
                        or (const_name, value) in seen_consts:
                    continue
                seen_consts.add((const_name, value))
                version_hits.append({"fqcn": fqcn, "package": package,
                                     "constant": const_name,
                                     "version": value,
                                     "kind": "buildconfig-version"})
        for sdk_word, version in UA_VERSION_RE.findall(text):
            version_hits.append({"fqcn": fqcn, "package": package,
                                 "constant": f"{sdk_word.lower()}/<version>",
                                 "version": version,
                                 "kind": "ua-or-string-shape"})
        for mv in KOTLIN_METADATA_MV_RE.findall(text):
            parts = [p.strip() for p in mv.split(",") if p.strip()]
            if 2 <= len(parts) <= 4 and all(p.isdigit() for p in parts):
                kotlin_mv[".".join(parts)] += 1
    for mv_version, class_count in sorted(kotlin_mv.items()):
        version_hits.append({
            "fqcn": "kotlin.Metadata", "package": "kotlin",
            "constant": f"@Metadata mv ({class_count} classes)",
            "version": mv_version, "kind": "kotlin-metadata-version"})
    return records, dataf, version_hits, None


# --------------------------------------------------------------------------
# Leg 2: SDK SBOM
# --------------------------------------------------------------------------

# dependency -> (package prefixes, .version-file name fragments)
SBOM_DEPS = {
    "media3_exoplayer": (["androidx.media3",
                           "com.google.android.exoplayer"],
                          ["media3", "exoplayer"]),
    "mintegral": (["com.mbridge", "com.mintegral"], ["mbridge",
                                                      "mintegral"]),
    "admaven": (["com.admaven", "admaven"], ["admaven"]),
    "firebase_core": (["com.google.firebase"],
                      ["firebase-common", "firebase-components",
                       "firebase-core"]),
    "firebase_analytics": (["com.google.firebase.analytics",
                            "com.google.android.gms.measurement"],
                           ["firebase-analytics", "play-services-measurement"]),
    "firebase_crashlytics": (["com.google.firebase.crashlytics"],
                             ["crashlytics"]),
    "firebase_messaging": (["com.google.firebase.messaging"],
                           ["firebase-messaging"]),
    "firebase_remote_config": (["com.google.firebase.remoteconfig"],
                               ["firebase-config"]),
    "androidx_core": (["androidx.core"], ["androidx.core"]),
    "androidx_appcompat": (["androidx.appcompat"],
                           ["androidx.appcompat"]),
    "androidx_fragment": (["androidx.fragment"], ["androidx.fragment"]),
    "androidx_recyclerview": (["androidx.recyclerview"],
                              ["androidx.recyclerview"]),
    "material": (["com.google.android.material"], ["material"]),
    "okhttp": (["okhttp3"], ["okhttp"]),
    "retrofit": (["retrofit2"], ["retrofit"]),
    "kotlin_stdlib": (["kotlin"], ["kotlin-stdlib", "kotlin_stdlib"]),
    "kotlinx_coroutines": (["kotlinx.coroutines"], ["coroutines"]),
    "glide": (["com.bumptech.glide"], ["glide"]),
    "coil": (["coil", "coil3"], ["coil"]),
    "gson": (["com.google.gson"], ["gson"]),
    "moshi": (["com.squareup.moshi"], ["moshi"]),
    "room": (["androidx.room"], ["androidx.room"]),
    "workmanager": (["androidx.work"], ["androidx.work"]),
    "datastore": (["androidx.datastore"], ["androidx.datastore"]),
    "play_services_ads_admob": (["com.google.android.gms.ads"],
                                ["play-services-ads"]),
    "play_services_base": (["com.google.android.gms.common"],
                           ["play-services-base", "play-services-basement"]),
}
VERSION_VALUE_RE = re.compile(
    r"^\d+\.\d+(?:\.\d+)?(?:[-.+][0-9A-Za-z.-]+)?$")

# Presence beyond named classes (an SDK can be present with every class
# obfuscated into defpackage, yet still declare manifest meta-data /
# components, leave dex string markers, be imported by app code, or
# register a META-INF/services provider). Meta-data patterns are
# lowercase prefixes/substrings matched against the meta-data NAME
# only (values are never read); e.g. com.admaven.ads.APP_ID proves
# admaven even with zero com.admaven classes in the jadx tree.
SBOM_META_PATTERNS = {
    "media3_exoplayer": ["androidx.media3", "exoplayer"],
    "mintegral": ["com.mbridge", "com.mintegral", "mintegral"],
    "admaven": ["com.admaven", "admaven"],
    "firebase_core": ["com.google.firebase", "firebase-common",
                      "firebase-components"],
    "firebase_analytics": ["com.google.firebase.analytics",
                           "firebase_analytics", "google_analytics",
                           "com.google.android.gms.analytics"],
    "firebase_crashlytics": ["com.google.firebase.crashlytics",
                             "firebase_crashlytics", "crashlytics"],
    "firebase_messaging": ["com.google.firebase.messaging",
                           "firebase_messaging"],
    "firebase_remote_config": ["com.google.firebase.remoteconfig",
                               "firebase_remote_config"],
    "workmanager": ["androidx.work"],
    "play_services_ads_admob": ["com.google.android.gms.ads"],
    "play_services_base": ["com.google.android.gms.version",
                           "com.google.android.gms.common"],
}
# Dex string-table markers (lowercase substrings; counts only emitted).
SBOM_STRING_MARKERS = {
    "media3_exoplayer": ["androidx.media3", "androidx/media3",
                         "exoplayer"],
    "mintegral": ["com.mbridge", "com.mintegral", "mbridge",
                  "mintegral"],
    "admaven": ["com.admaven", "com/admaven", "admaven"],
    "firebase_core": ["com.google.firebase", "firebaseapp",
                      "firebase-common", "firebase-components"],
    "firebase_analytics": ["com.google.firebase.analytics",
                           "firebase-analytics",
                           "play-services-measurement"],
    "firebase_crashlytics": ["com.google.firebase.crashlytics",
                             "crashlytics"],
    "firebase_messaging": ["com.google.firebase.messaging",
                           "firebasemessagingservice",
                           "firebase-messaging"],
    "firebase_remote_config": ["com.google.firebase.remoteconfig",
                               "firebaseremoteconfig", "firebase-config"],
    "androidx_core": ["androidx.core", "androidx/core"],
    "androidx_appcompat": ["androidx.appcompat"],
    "androidx_fragment": ["androidx.fragment"],
    "androidx_recyclerview": ["androidx.recyclerview"],
    "material": ["com.google.android.material"],
    "okhttp": ["okhttp3", "okhttp/"],
    "retrofit": ["retrofit2"],
    "kotlin_stdlib": ["kotlin-stdlib", "kotlin.jvm", "kotlin/"],
    "kotlinx_coroutines": ["kotlinx.coroutines",
                           "kotlinx-coroutines"],
    "glide": ["com.bumptech.glide"],
    "coil": ["coil3.", "coil."],
    "gson": ["com.google.gson"],
    "moshi": ["com.squareup.moshi"],
    "room": ["androidx.room"],
    "workmanager": ["androidx.work"],
    "datastore": ["androidx.datastore"],
    "play_services_ads_admob": ["com.google.android.gms.ads",
                                "ca-app-pub"],
    "play_services_base": ["com.google.android.gms.common",
                           "play-services-base"],
}
# Specific tokens that may sit next to a version in resource/asset
# text. Deliberately narrower than the fragments: a bare "firebase"
# next to a version must not credit every firebase sub-dependency.
SBOM_VERSION_TOKENS = {
    "media3_exoplayer": ["media3", "exoplayer"],
    "mintegral": ["mintegral", "mbridge"],
    "admaven": ["admaven"],
    "firebase_core": ["firebase-common", "firebase-components",
                      "firebase-core", "firebase_core"],
    "firebase_analytics": ["firebase-analytics", "firebase_analytics",
                           "play-services-measurement",
                           "google-analytics", "google_analytics"],
    "firebase_crashlytics": ["crashlytics"],
    "firebase_messaging": ["firebase-messaging", "firebase_messaging"],
    "firebase_remote_config": ["firebase-config", "remoteconfig",
                               "remote-config", "firebase_remote_config"],
    "androidx_core": ["androidx.core", "androidx-core"],
    "androidx_appcompat": ["androidx.appcompat", "appcompat"],
    "androidx_fragment": ["androidx.fragment"],
    "androidx_recyclerview": ["androidx.recyclerview", "recyclerview"],
    "material": ["material"],
    "okhttp": ["okhttp"],
    "retrofit": ["retrofit"],
    "kotlin_stdlib": ["kotlin-stdlib", "kotlin_stdlib",
                      "kotlin-version", "kotlin_version"],
    "kotlinx_coroutines": ["kotlinx-coroutines", "coroutines"],
    "glide": ["glide"],
    "coil": ["coil"],
    "gson": ["gson"],
    "moshi": ["moshi"],
    "room": ["androidx.room", "room-runtime"],
    "workmanager": ["androidx.work", "work-runtime"],
    "datastore": ["androidx.datastore", "datastore"],
    "play_services_ads_admob": ["play-services-ads",
                                "google-mobile-ads"],
    "play_services_base": ["play-services-base",
                           "play-services-basement"],
}
# UA/string token -> dependency (token alone need not appear in the
# dependency name, e.g. ExoPlayerLib/<version> is media3).
UA_TOKEN_TO_DEP = {
    "exoplayerlib": "media3_exoplayer", "exoplayer": "media3_exoplayer",
    "media3": "media3_exoplayer", "firebase": "firebase_core",
    "crashlytics": "firebase_crashlytics",
    "mintegral": "mintegral", "mbridge": "mintegral",
    "admaven": "admaven", "okhttp": "okhttp", "retrofit": "retrofit",
    "glide": "glide", "coil": "coil", "gson": "gson", "moshi": "moshi",
}
_VERSION_IN_TEXT_RE = re.compile(
    r"\b(\d+\.\d+(?:\.\d+)?(?:[-.+][0-9A-Za-z.-]+)?)\b")
_RESOURCE_NAME_VERSION_RE = re.compile(
    r"""name\s*=\s*"([^"]{1,120})"\s*>\s*"""
    r"(\d+\.\d+(?:\.\d+)?(?:[-.+][0-9A-Za-z.-]+)?)\s*<")


def _sbom_exclusions(dep):
    """Sub-dependency package prefixes nested under dep's prefixes
    (firebase_core must not claim crashlytics' BuildConfig/classes)."""
    prefixes = SBOM_DEPS[dep][0]
    excluded = []
    for other, (other_prefixes, _frags) in SBOM_DEPS.items():
        if other == dep:
            continue
        for prefix in prefixes:
            for other_prefix in other_prefixes:
                if other_prefix.startswith(prefix + "."):
                    excluded.append(other_prefix)
    return excluded


def _under_prefix(name, prefixes, exclusions=()):
    if not name:
        return False
    if any(name == e or name.startswith(e + ".") for e in exclusions):
        return False
    return any(name == p or name.startswith(p + ".") for p in prefixes)


def _safe_entry_source(name):
    """Entry/resource path safe to emit, else a shape placeholder."""
    if len(name) <= 140 and re.fullmatch(r"[\w./-]+", name) and all(
            len(seg) <= 48 and not re.search(r"\d{6,}", seg)
            for seg in name.split("/")):
        return name
    return "{entry-shape}"


def _text_version_hits(text):
    """{dep: [(version, constant_or_None)]} from SDK token sitting
    next to a version-shaped string in resource/asset text. Only the
    version and a safe resource name leave this function, never the
    surrounding text."""
    hits = collections.defaultdict(list)
    lowered = text.lower().replace("_", "-")
    for match in _RESOURCE_NAME_VERSION_RE.finditer(text):
        res_name, version = match.group(1), match.group(2)
        if not re.fullmatch(r"[A-Za-z][\w.]{0,119}", res_name):
            continue
        name_norm = res_name.lower().replace("_", "-")
        for dep, tokens in SBOM_VERSION_TOKENS.items():
            if any(token.replace("_", "-") in name_norm
                   for token in tokens):
                hits[dep].append((version, res_name))
    versions = [(m.start(), m.group(1)) for m in
                list(_VERSION_IN_TEXT_RE.finditer(lowered))[:500]
                if VERSION_VALUE_RE.match(m.group(1))]
    if not versions:
        return hits
    for dep, tokens in SBOM_VERSION_TOKENS.items():
        positions = []
        for token in tokens:
            needle = token.replace("_", "-")
            start = lowered.find(needle)
            while start >= 0 and len(positions) < 100:
                positions.append((start, start + len(needle)))
                start = lowered.find(needle, start + 1)
        if not positions:
            continue
        for version_start, version in versions:
            # Version within ~100 chars after the SDK token, or just
            # before it (name="...">version shapes are handled above).
            if any(token_start - 40 <= version_start <= token_end + 100
                   for token_start, token_end in positions):
                if (version, None) not in hits[dep]:
                    hits[dep].append((version, None))
    return hits


def _version_file_kind(fname):
    if fname.startswith("META-INF/"):
        return "meta-inf-version-file"
    if fname.startswith("assets/"):
        return "assets-version-file"
    if fname.startswith("jadx-resources/"):
        return "resources-version-file"
    return "version-file"


def sbom_leg(apk_path, records, version_hits, manifest=None,
             jadx_dir=None):
    manifest = manifest or {}
    rows = {}
    # (a) *.version files wherever they landed (META-INF, assets, root;
    # AndroidX artifacts ship one per artifact and packaging can move
    # them), maven pom.properties, META-INF/services providers,
    # kotlin_module files, MANIFEST.MF, small asset/META-INF text, and
    # the dex string table (markers + UA-shaped versions).
    version_files = {}
    pom_files = []
    services_files = []     # {interface, providers}
    kotlin_modules = []     # {name, versions}
    manifest_mf = {}
    text_hits = []          # {source, kind, hits}
    dex_strings_lower = []
    try:
        with zipfile.ZipFile(apk_path) as zf:
            for info in zf.infolist():
                name = info.filename
                lower = name.lower()
                try:
                    if lower.endswith(".version") \
                            and info.file_size <= 4096:
                        content = zf.read(name).decode(
                            "utf-8", "replace").strip()
                        version_files[name] = \
                            content.splitlines()[0].strip()[:80] \
                            if content else ""
                    elif lower.endswith("pom.properties") \
                            and info.file_size <= 8192:
                        content = zf.read(name).decode(
                            "utf-8", "replace")
                        props = {}
                        for line in content.splitlines():
                            if "=" in line and not line.startswith("#"):
                                k, v = line.split("=", 1)
                                props[k.strip()] = v.strip()[:80]
                        pom_files.append({"path": name, "props": props})
                    elif name.startswith("META-INF/services/") \
                            and info.file_size <= 8192:
                        providers = [
                            line.strip() for line in zf.read(name).decode(
                                "utf-8", "replace").splitlines()
                            if line.strip()
                            and not line.strip().startswith("#")]
                        services_files.append({
                            "interface": name.rsplit("/", 1)[-1],
                            "providers": providers[:20]})
                    elif lower.endswith(".kotlin_module") \
                            and info.file_size <= 256 * 1024:
                        blob = zf.read(name)
                        printable = b"\n".join(re.findall(
                            rb"[ -~]{4,}", blob)).decode(
                                "utf-8", "replace")
                        kotlin_modules.append({
                            "name": name,
                            "versions": sorted({
                                m for m in _VERSION_IN_TEXT_RE.findall(
                                    printable)
                                if VERSION_VALUE_RE.match(m)})[:5]})
                    elif name == "META-INF/MANIFEST.MF" \
                            and info.file_size <= 65536:
                        unfolded = []
                        for line in zf.read(name).decode(
                                "utf-8", "replace").splitlines():
                            if line.startswith(" ") and unfolded:
                                unfolded[-1] += line[1:]
                            else:
                                unfolded.append(line)
                        for line in unfolded:
                            if ": " in line:
                                k, v = line.split(": ", 1)
                                if k.lower() in (
                                        "implementation-version",
                                        "bundle-version",
                                        "specification-version",
                                        "implementation-title",
                                        "implementation-vendor",
                                        "bundle-name", "bundle-symbolicname"):
                                    manifest_mf[k.lower()] = v.strip()[:120]
                    elif DEX_RE.fullmatch(name):
                        row = dex_census(zf.read(name))
                        dex_strings_lower.extend(
                            row.get("_strings_lower") or [])
                    elif (name.startswith(("assets/", "META-INF/"))
                          and lower.endswith(
                              (".properties", ".json", ".txt"))
                          and info.file_size <= 256 * 1024
                          and len(text_hits) < 200):
                        text = zf.read(name).decode("utf-8", "replace")
                        if "\x00" not in text:
                            hits = _text_version_hits(text)
                            if hits:
                                text_hits.append({
                                    "source": _safe_entry_source(name),
                                    "kind": "assets-text-version"
                                            if name.startswith("assets/")
                                            else "meta-inf-text-version",
                                    "hits": hits})
                except Exception:
                    continue
    except zipfile.BadZipFile:
        pass
    # (b) jadx resources: decoded strings.xml etc. (SDK name next to a
    # version) plus any .version files the decoder copied out.
    resource_files_scanned = 0
    if jadx_dir is not None:
        resources = Path(jadx_dir) / "resources"
        if resources.is_dir():
            # .version files and values/strings first: the file cap
            # must not cut them off behind thousands of layout XMLs.
            ordered = sorted(
                resources.rglob("*"),
                key=lambda p: (0 if p.suffix.lower() == ".version"
                               else 1 if "values" in p.parts else 2,
                               p.as_posix()))
            for path in ordered:
                if resource_files_scanned >= 2000 or not path.is_file():
                    continue
                rel = path.relative_to(resources).as_posix()
                try:
                    size = path.stat().st_size
                    if rel.lower().endswith(".version") and size <= 4096:
                        resource_files_scanned += 1
                        if any(Path(f).name == path.name
                               for f in version_files):
                            continue    # same file already read in APK
                        content = path.read_text(
                            encoding="utf-8", errors="replace").strip()
                        version_files["jadx-resources/" + rel] = \
                            content.splitlines()[0].strip()[:80] \
                            if content else ""
                    elif path.suffix.lower() in (
                            ".xml", ".json", ".txt", ".properties") \
                            and size <= 2 * 1024 * 1024:
                        text = path.read_text(
                            encoding="utf-8", errors="replace")
                        resource_files_scanned += 1
                        hits = _text_version_hits(text)
                        if hits:
                            text_hits.append({
                                "source": _safe_entry_source(
                                    rel if rel.startswith(
                                        ("res/", "assets/", "META-INF/"))
                                    else "res/" + rel),
                                "kind": "resources-string-version",
                                "hits": hits})
                except OSError:
                    continue
    # Dex string markers + UA-shaped versions, counted over the joined
    # string table (markers contain no newline, so joins cannot create
    # cross-string matches).
    joined_dex = "\n".join(dex_strings_lower)
    marker_counts = {}
    for dep, markers in SBOM_STRING_MARKERS.items():
        counts = {m: joined_dex.count(m) for m in markers}
        marker_counts[dep] = {m: n for m, n in counts.items() if n}
    dex_ua_counts = collections.Counter()
    for token, version in UA_VERSION_RE.findall(joined_dex):
        dep = UA_TOKEN_TO_DEP.get(token.lower())
        if dep:
            dex_ua_counts[(dep, token.lower(), version)] += 1
    # Source imports of SDK packages (app code importing an SDK whose
    # own classes were obfuscated still proves presence).
    flat_prefixes = [(dep, prefix, _sbom_exclusions(dep))
                     for dep, (prefixes, _f) in SBOM_DEPS.items()
                     for prefix in prefixes]
    import_counts = collections.defaultdict(collections.Counter)
    for record in records:
        matched = set()
        for imp in record.get("imports") or []:
            for dep, prefix, exclusions in flat_prefixes:
                if _under_prefix(imp, [prefix], exclusions):
                    matched.add((dep, prefix))
        for dep, prefix in matched:
            import_counts[dep][prefix] += 1

    package_counts = collections.Counter(r["package"] for r in records)
    meta_data_names = manifest.get("meta_data_names") or []
    component_names = []    # (tag, class name)
    manifest_package = manifest.get("package") or ""

    def fqcn(name):
        # Manifest names may be package-relative (".ui.MainActivity").
        if name and name.startswith(".") and manifest_package:
            return manifest_package + name
        return name

    for tag, names in (manifest.get("components") or {}).items():
        component_names += [(tag, fqcn(n)) for n in names or []]
    app_name = (manifest.get("application") or {}).get("name")
    if app_name:
        component_names.append(("application", fqcn(app_name)))

    def classes_under(prefix, exclusions):
        return sum(c for p, c in package_counts.items()
                   if _under_prefix(p, [prefix], exclusions))

    for dep, (prefixes, fragments) in SBOM_DEPS.items():
        exclusions = _sbom_exclusions(dep)
        present_classes = {p: classes_under(p, exclusions)
                           for p in prefixes
                           if classes_under(p, exclusions)}
        evidence = []
        presence = []
        versions = {}   # version -> best confidence rank
        rank = {"high": 3, "medium": 2, "low": 1}

        def add_version(kind, source, version, confidence, **extra):
            evidence.append({"kind": kind, "source": source,
                             "version": version,
                             "confidence": confidence, **extra})
            versions[version] = max(versions.get(version, 0),
                                    rank[confidence])

        def add_presence(kind, source, **extra):
            presence.append({"kind": kind, "source": source,
                             "version": None,
                             "confidence": "presence-only", **extra})

        for fname, content in sorted(version_files.items()):
            base = Path(fname).name.lower()
            if any(frag in base for frag in fragments):
                if VERSION_VALUE_RE.match(content):
                    add_version(_version_file_kind(fname),
                                _safe_entry_source(fname), content, "high")
                else:
                    add_presence(_version_file_kind(fname),
                                 _safe_entry_source(fname))
        for pom in pom_files:
            artifact = (pom["props"].get("artifactId") or "").lower()
            group = (pom["props"].get("groupId") or "").lower()
            version = pom["props"].get("version") or ""
            if any(frag in artifact or frag in group
                   for frag in fragments) \
                    and VERSION_VALUE_RE.match(version):
                add_version("maven-pom-properties",
                            _safe_entry_source(pom["path"]), version,
                            "high", group_id=group, artifact_id=artifact)
        hit_confidence = {"buildconfig-version": "high",
                          "named-constant": "medium",
                          "kotlin-metadata-version": "low",
                          "ua-or-string-shape": "low"}
        for hit in version_hits:
            under = _under_prefix(hit["package"], prefixes, exclusions)
            ua_match = hit["kind"] == "ua-or-string-shape" and \
                UA_TOKEN_TO_DEP.get(
                    hit["constant"].split("/")[0]) == dep
            if under or ua_match:
                add_version(hit["kind"], hit["fqcn"], hit["version"],
                            hit_confidence.get(hit["kind"], "low"),
                            constant=hit["constant"])
        # Resource/asset/META-INF text: SDK token next to a version.
        for text_hit in text_hits:
            for version, const_name in text_hit["hits"].get(dep, []):
                extra = {"constant": const_name} if const_name else {}
                add_version(text_hit["kind"], text_hit["source"],
                            version,
                            "medium" if const_name else "low", **extra)
        # Dex string UA shapes (ExoPlayerLib/<version> and friends).
        for (ua_dep, token, version), count in sorted(
                dex_ua_counts.items()):
            if ua_dep == dep:
                # Library-generated UA constants (ExoPlayerLib/,
                # okhttp/) are stronger than a generic string shape.
                add_version("dex-string-version",
                            f"{token}/<version>", version,
                            "medium" if token in ("exoplayerlib",
                                                  "okhttp") else "low",
                            count=count)
        # kotlin_module metadata + MANIFEST.MF implementation version.
        for module in kotlin_modules:
            base = Path(module["name"]).name.lower()
            if any(frag in base for frag in fragments):
                add_presence("kotlin-module-file",
                             _safe_entry_source(module["name"]))
                for version in module["versions"]:
                    add_version("kotlin-module-version",
                                _safe_entry_source(module["name"]),
                                version, "low")
        mf_title = " ".join(manifest_mf.get(k, "") for k in
                            ("implementation-title",
                             "implementation-vendor", "bundle-name",
                             "bundle-symbolicname")).lower()
        if mf_title and any(token in mf_title for token in
                            SBOM_VERSION_TOKENS.get(dep, [])):
            for attr in ("implementation-version", "bundle-version",
                         "specification-version"):
                if VERSION_VALUE_RE.match(manifest_mf.get(attr, "")):
                    add_version("manifest-mf-version",
                                "META-INF/MANIFEST.MF",
                                manifest_mf[attr], "medium",
                                constant=attr)
                    break
        # --- presence-only evidence -----------------------------------
        # Manifest meta-data NAMES (values never read): an SDK that
        # declares e.g. com.admaven.ads.APP_ID is present even when
        # every one of its classes was obfuscated into defpackage.
        meta_patterns = SBOM_META_PATTERNS.get(dep, [])
        meta_hits = []
        for meta_name in meta_data_names:
            lowered = meta_name.lower()
            if _under_prefix(lowered, prefixes, exclusions) or any(
                    pattern in lowered for pattern in meta_patterns
                    if not _under_prefix(lowered, exclusions)):
                meta_hits.append(meta_name)
        for meta_name in meta_hits[:3]:
            add_presence("manifest-metadata", meta_name,
                         count=len(meta_hits))
        component_hits = [(tag, name) for tag, name in component_names
                          if _under_prefix(name, prefixes, exclusions)]
        for tag, name in component_hits[:3]:
            add_presence("manifest-component", name, component=tag,
                         count=len(component_hits))
        for marker, count in sorted(
                (marker_counts.get(dep) or {}).items()):
            add_presence("dex-string-marker", marker, count=count)
        for prefix, count in sorted(
                (import_counts.get(dep) or {}).items()):
            add_presence("source-import", prefix, count=count)
        service_hits = []
        for service in services_files:
            names = [service["interface"]] + service["providers"]
            matched = [n for n in names
                       if _under_prefix(n, prefixes, exclusions)]
            if matched:
                service_hits.append((matched[0], service["interface"]))
        for matched, interface in service_hits[:3]:
            add_presence("meta-inf-services", matched,
                         interface=interface, count=len(service_hits))
        # Dedupe evidence (version evidence first, then presence), cap.
        seen = set()
        deduped = []
        for ev in evidence + presence:
            key = (ev["kind"], ev["source"], ev.get("version"))
            if key not in seen:
                seen.add(key)
                deduped.append(ev)
        present = bool(present_classes or deduped)
        if versions:
            best_rank = max(versions.values())
            best = sorted(v for v, r in versions.items() if r == best_rank)
            version = best[0] if len(best) == 1 else None
            confidence = {3: "high", 2: "medium", 1: "low"}[best_rank]
            if len(best) > 1:
                confidence = "conflicting"
        else:
            version, confidence = None, "unknown"
        rows[dep] = {
            "dependency": dep,
            "present": present,
            "package_classes": present_classes,
            "presence_sources": sorted(
                {ev["kind"] for ev in deduped
                 if ev["confidence"] == "presence-only"}
                | ({"named-classes"} if present_classes else set())),
            "version": version,
            "version_candidates": sorted(versions),
            "confidence": confidence if present else "absent",
            "evidence": deduped[:16],
        }
    # Extra .version files not mapped to a tracked dependency: still
    # SBOM rows (AndroidX artifacts ship one file per artifact).
    all_fragments = [frag for _p, frags in SBOM_DEPS.values()
                     for frag in frags]
    extras = []
    seen_extra_names = set()
    for fname, content in sorted(version_files.items()):
        base = Path(fname).name
        if any(frag in base.lower() for frag in all_fragments):
            continue
        dep_name = base[:-len(".version")]
        if dep_name in seen_extra_names:
            continue
        seen_extra_names.add(dep_name)
        valid = bool(VERSION_VALUE_RE.match(content))
        extras.append({
            "dependency": dep_name,
            "present": True, "package_classes": {},
            "presence_sources": [_version_file_kind(fname)],
            "version": content if valid else None,
            "version_candidates": [content] if valid else [],
            "confidence": "high" if valid else "unknown",
            "evidence": [{"kind": _version_file_kind(fname),
                          "source": _safe_entry_source(fname),
                          "version": content if valid else None,
                          "confidence": "high" if valid
                                        else "presence-only"}],
        })
    table = [rows[d] for d in SBOM_DEPS] + extras[:80]
    return {
        "table": table,
        "version_files_total": len(version_files),
        "meta_inf_version_files_total": sum(
            1 for f in version_files if f.startswith("META-INF/")),
        "maven_pom_properties_total": len(pom_files),
        "meta_inf_services_total": len(services_files),
        "kotlin_module_files_total": len(kotlin_modules),
        "manifest_meta_data_names_total": len(meta_data_names),
        "manifest_components_total": len(component_names),
        "dex_strings_scanned": len(dex_strings_lower),
        "resource_files_scanned": resource_files_scanned,
        "method": "*.version files in META-INF/assets/resources + "
                  "maven pom.properties + BuildConfig VERSION fields "
                  "in the dependency's own package (high); named "
                  "VERSION* constants and resource strings naming the "
                  "SDK (medium); UA/dex-string shapes, kotlin_module "
                  "and @Metadata versions (low). Presence also counts "
                  "manifest meta-data names, manifest component "
                  "prefixes, dex string markers, source imports and "
                  "META-INF/services, so an obfuscated SDK still "
                  "registers. No version is inferred from presence "
                  "alone; unknown stays unknown.",
        "known_versions": sum(1 for r in table if r["version"]),
        "present_unknown_version": [r["dependency"] for r in table
                                    if r["present"] and not r["version"]],
        "absent": [r["dependency"] for r in table if not r["present"]],
    }


# --------------------------------------------------------------------------
# Leg 3: clustering v3 for the v2-unassigned defpackage classes.
# Training labels come from NAMED (non-defpackage) classes only, mapped
# to subsystems by package; features never include the class's own
# package, so the classifier must match library *shape*: imports of
# named APIs, supertypes, declared/invoked method vocabulary, field
# types, annotations, string categories, R-ref kinds, size buckets,
# and (for named classes) name suffixes. Multinomial naive Bayes over
# binary feature presence, deterministic throughout.
# --------------------------------------------------------------------------

EXTRA_PACKAGE_LABELS = [
    ("app.cricfy", "app_shell"),
    ("kotlinx.coroutines", "kotlin_lifecycle"),
    ("kotlinx.serialization", "json_serialization"),
    ("kotlin", "kotlin_stdlib"),
    ("androidx.media3", "player_media3"),
    ("androidx.appcompat", "ui"), ("androidx.fragment", "ui"),
    ("androidx.recyclerview", "ui"), ("androidx.viewpager", "ui"),
    ("androidx.viewpager2", "ui"), ("androidx.drawerlayout", "ui"),
    ("androidx.coordinatorlayout", "ui"), ("androidx.constraintlayout", "ui"),
    ("com.google.android.material", "ui"),
    ("androidx.lifecycle", "kotlin_lifecycle"),
    ("androidx.core", "androidx_core"),
    ("androidx.annotation", "androidx_core"),
    ("androidx.collection", "androidx_core"),
    ("androidx.customview", "ui"), ("androidx.legacy", "androidx_core"),
    ("androidx.activity", "ui"), ("androidx.savedstate", "androidx_core"),
    ("androidx.loader", "androidx_core"),
    ("androidx.transition", "ui"), ("androidx.vectordrawable", "ui"),
    ("androidx.cardview", "ui"), ("androidx.gridlayout", "ui"),
    ("androidx.media", "player_media3"),
    ("androidx.room", "storage_room_sqlite"),
    ("androidx.sqlite", "storage_room_sqlite"),
    ("androidx.work", "workmanager"),
    ("androidx.datastore", "storage_datastore_prefs"),
    ("androidx.preference", "storage_datastore_prefs"),
    ("androidx.browser", "webview"), ("androidx.webkit", "webview"),
    ("com.google.android.gms.ads", "ads_admob"),
    ("com.google.android.gms.measurement", "firebase_analytics"),
    ("com.google.android.gms", "gms_common"),
    ("com.google.firebase", "firebase_analytics"),
    ("com.google.android.datatransport", "firebase_analytics"),
    ("com.google.gson", "json_serialization"),
    ("com.squareup.moshi", "json_serialization"),
    ("org.json", "json_serialization"),
    ("okhttp3", "network_okhttp_retrofit"),
    ("okio", "network_okhttp_retrofit"),
    ("retrofit2", "network_okhttp_retrofit"),
    ("com.bumptech.glide", "image_glide_coil"),
    ("coil3", "image_glide_coil"), ("coil", "image_glide_coil"),
    ("com.squareup.picasso", "image_glide_coil"),
    ("com.mbridge", "ads_mintegral"), ("com.mintegral", "ads_mintegral"),
    ("com.admaven", "ads_admaven"),
    ("org.jetbrains.annotations", "kotlin_stdlib"),
    ("javax.inject", "kotlin_lifecycle"),
    ("dagger", "kotlin_lifecycle"),
]


def training_label(package):
    for prefix, label in EXTRA_PACKAGE_LABELS:
        if package == prefix or package.startswith(prefix + "."):
            return label
    return d3s.anchor_for(package + ".X") if package else None


NAME_FEATURE_PREFIXES = ("namesuffix:", "declmethod:", "staticrecv:",
                         "new:", "supername:")


def ablate_name_features(features):
    return {f for f in features
            if not f.startswith(NAME_FEATURE_PREFIXES)}


class NaiveBayes:
    def __init__(self, alpha=0.1, min_df=2, max_vocab=30000):
        self.alpha = alpha
        self.min_df = min_df
        self.max_vocab = max_vocab
        self.labels = []
        self.log_prior = {}
        self.log_prob = {}      # label -> {feature: log p}
        self.default_log_prob = {}
        self.vocab = set()

    def fit(self, docs):
        """docs: [(label, feature_set)]"""
        df = collections.Counter()
        for _label, feats in docs:
            df.update(feats)
        vocab = [f for f, n in df.items() if n >= self.min_df]
        vocab.sort(key=lambda f: (-df[f], f))
        self.vocab = set(vocab[:self.max_vocab])
        label_docs = collections.Counter(label for label, _ in docs)
        self.labels = sorted(label_docs)
        total = len(docs)
        counts = {label: collections.Counter() for label in self.labels}
        totals = collections.Counter()
        for label, feats in docs:
            kept = feats & self.vocab
            counts[label].update(kept)
            totals[label] += len(kept)
        v = max(len(self.vocab), 1)
        for label in self.labels:
            self.log_prior[label] = math.log(label_docs[label] / total)
            denom = totals[label] + self.alpha * v
            self.default_log_prob[label] = math.log(self.alpha / denom)
            self.log_prob[label] = {
                f: math.log((counts[label][f] + self.alpha) / denom)
                for f in counts[label]}
        return self

    def predict(self, features):
        """-> (label, margin, share, discriminative_feature_count)"""
        kept = features & self.vocab
        scores = {}
        for label in self.labels:
            lp = self.log_prob[label]
            default = self.default_log_prob[label]
            scores[label] = self.log_prior[label] + sum(
                lp.get(f, default) for f in kept)
        ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
        top_label, top = ranked[0]
        second = ranked[1][1] if len(ranked) > 1 else top - 1.0
        # Softmax share (temperature 1 on log scores; indicative only).
        peak = top
        weights = {label: math.exp(min(score - peak, 0.0))
                   for label, score in scores.items()}
        share = weights[top_label] / sum(weights.values())
        return top_label, top - second, share, len(kept)


def v3_tier(margin, share, n_feats):
    if n_feats < 3:
        return "still-unassigned"
    if margin >= 6.0 and share >= 0.90 and n_feats >= 8:
        return "v3-high"
    if margin >= 3.0 and share >= 0.70 and n_feats >= 5:
        return "v3-medium"
    if margin >= 1.5 and share >= 0.50:
        return "v3-low-candidate"
    return "still-unassigned"


def holdout_eval(docs, ablate):
    """Deterministic 80/20 split by fqcn hash. Reports accuracy and
    per-tier precision/coverage under the same tier rule as leg 3."""
    train, test = [], []
    for fqcn, label, feats in docs:
        bucket = int(hashlib.sha256(fqcn.encode()).hexdigest()[:8], 16) % 5
        (test if bucket == 0 else train).append((label, feats))
    if not train or not test:
        return {"error": "holdout split empty"}
    model = NaiveBayes().fit(train)
    correct = 0
    tier_stats = collections.defaultdict(
        lambda: {"n": 0, "correct": 0})
    per_label = collections.defaultdict(lambda: {"n": 0, "correct": 0})
    for label, feats in test:
        use = ablate_name_features(feats) if ablate else feats
        pred, margin, share, n_feats = model.predict(use)
        tier = v3_tier(margin, share, n_feats)
        ok = pred == label
        correct += ok
        tier_stats[tier]["n"] += 1
        tier_stats[tier]["correct"] += ok
        per_label[label]["n"] += 1
        per_label[label]["correct"] += ok
    return {
        "train_docs": len(train), "test_docs": len(test),
        "accuracy": round(correct / len(test), 4),
        "by_tier": {tier: {"n": s["n"],
                           "precision": round(s["correct"] / s["n"], 4)
                           if s["n"] else None,
                           "coverage": round(s["n"] / len(test), 4)}
                    for tier, s in sorted(tier_stats.items())},
        "per_label_accuracy": {
            label: {"n": s["n"],
                    "accuracy": round(s["correct"] / s["n"], 4)}
            for label, s in sorted(per_label.items()) if s["n"] >= 5},
    }


def clustering_v3_leg(jadx_dir, records):
    out = {"baseline_round3": {"total": BASELINE_TOTAL,
                               "assigned": BASELINE_ASSIGNED,
                               "unassigned": BASELINE_UNASSIGNED}}
    # Reproduce the v2 baseline from sources alone (same code path as
    # round 3). If it does not reproduce 3,199/4,272, say so: the
    # delta is then reported against both numbers.
    scan, scan_error = d3s.scan_sources(jadx_dir)
    if scan_error:
        out["error"] = scan_error
        return out
    v2_section, assignments = d3s.clustering_v2(scan)
    out["v2_reproduction"] = {
        "total": v2_section["decompiled_defpackage_classes"],
        "assigned": v2_section["assigned_total"],
        "unassigned": v2_section["unassigned_other"],
        "matches_baseline": (
            v2_section["assigned_total"] == BASELINE_ASSIGNED
            and v2_section["decompiled_defpackage_classes"]
            == BASELINE_TOTAL),
        "by_subsystem": v2_section["by_subsystem"],
        "by_tier": v2_section["by_tier"],
    }
    unassigned_names = {name for name, a in assignments.items()
                        if a["subsystem"] == "other"}
    by_name = {}
    for rec in records:
        if rec["package"].startswith("defpackage"):
            by_name.setdefault(rec["name"], rec)
    targets = [by_name[n] for n in sorted(unassigned_names)
               if n in by_name]
    out["v2_unassigned_targets"] = len(targets)
    out["v2_unassigned_missing_from_own_scan"] = (
        len(unassigned_names) - len(targets))

    # Training docs: named classes with a subsystem label.
    train_docs = []
    label_counts = collections.Counter()
    unlabelled_named = 0
    for rec in records:
        if rec["package"].startswith("defpackage") or not rec["package"]:
            continue
        label = training_label(rec["package"])
        if label is None:
            unlabelled_named += 1
            continue
        train_docs.append((rec["fqcn"], label, rec["features"]))
        label_counts[label] += 1
    out["training"] = {
        "named_labelled_classes": len(train_docs),
        "named_unlabelled_classes": unlabelled_named,
        "labels": capped(label_counts, 40),
        "note": "labels from package->subsystem map over non-defpackage "
                "classes; own package is never a feature",
    }
    if len(train_docs) < 50 or len(label_counts) < 3:
        out["error"] = "too little labelled named-class training data"
        return out
    out["holdout_full_features"] = holdout_eval(train_docs, ablate=False)
    out["holdout_name_ablated"] = holdout_eval(train_docs, ablate=True)

    model = NaiveBayes().fit([(label, feats)
                              for _fqcn, label, feats in train_docs])
    out["model"] = {"vocab_size": len(model.vocab),
                    "labels": model.labels,
                    "alpha": model.alpha, "min_df": model.min_df}
    predictions = []
    for rec in targets:
        # Defpackage names are obfuscated: name features are noise
        # there, so predict on the ablated feature set (the honest
        # domain-shift setting the second holdout measures).
        feats = ablate_name_features(rec["features"])
        label, margin, share, n_feats = model.predict(feats)
        tier = v3_tier(margin, share, n_feats)
        predictions.append({
            "class": rec["fqcn"], "predicted": label, "tier": tier,
            "margin": round(margin, 3), "share": round(share, 4),
            "discriminative_features": n_feats,
            "methods": rec["methods"], "fields": rec["fields"],
            "lines": rec["lines"], "size_bytes": rec["size_bytes"],
        })
    by_tier = collections.Counter(p["tier"] for p in predictions)
    assigned_v3 = by_tier.get("v3-high", 0) + by_tier.get("v3-medium", 0)
    by_label_tier = {}
    for label in sorted({p["predicted"] for p in predictions}):
        tiers = collections.Counter(p["tier"] for p in predictions
                                    if p["predicted"] == label)
        by_label_tier[label] = dict(tiers.most_common())
    representatives = {}
    for label in sorted(by_label_tier):
        members = [p for p in predictions
                   if p["predicted"] == label
                   and p["tier"] in ("v3-high", "v3-medium")]
        members.sort(key=lambda p: (-p["margin"], p["class"]))
        if members:
            representatives[label] = members[:8]
    out["predictions"] = {
        "by_tier": dict(by_tier.most_common()),
        "by_label_x_tier": by_label_tier,
        "assigned_v3_high_medium": assigned_v3,
        "low_candidates_not_counted": by_tier.get("v3-low-candidate", 0),
        "still_unassigned": by_tier.get("still-unassigned", 0),
        "representatives": representatives,
    }
    repro_assigned = v2_section["assigned_total"]
    out["delta"] = {
        "assigned_after_v3_vs_reproduced_v2": repro_assigned + assigned_v3,
        "delta_vs_reproduced_v2": assigned_v3,
        "assigned_after_v3_vs_round3_baseline_3199":
            BASELINE_ASSIGNED + assigned_v3,
        "delta_vs_round3_baseline_3199": assigned_v3,
        "like_for_like_note": (
            "v3 only labels classes v2 left unassigned, and the v2 "
            "baseline is reproduced by the identical round-3 code "
            "path on the same jadx tree, so the increment is "
            "like-for-like IF v2_reproduction.matches_baseline; "
            "otherwise read the delta against the reproduced number. "
            "v3 labels are shape inference with holdout-measured "
            "precision, not recovered architecture."),
    }
    # Honest floor: what remains, and why it is hard.
    remaining = [p for p in predictions
                 if p["tier"] in ("still-unassigned",
                                  "v3-low-candidate")]
    tiny = [p for p in remaining if p["methods"] <= 2
            and p["fields"] <= 2]
    sparse = [p for p in remaining if p["discriminative_features"] < 5]
    out["floor_analysis"] = {
        "remaining_after_v3": len(remaining),
        "tiny_classes_le2_methods_le2_fields": len(tiny),
        "sparse_feature_classes_lt5_discriminative": len(sparse),
        "remaining_size_bytes_total": sum(p["size_bytes"]
                                          for p in remaining),
        "remaining_methods_total": sum(p["methods"] for p in remaining),
        "note": "the floor is dominated by tiny/sparse classes "
                "(R8-synthesised lambdas, bridges, accessors, enum/"
                "constant holders) whose shape is subsystem-neutral; "
                "forcing labels on them would manufacture precision. "
                "Name-ablated holdout precision by tier is the "
                "calibration for how far v3-high/medium can be "
                "trusted; obfuscated targets additionally lose "
                "declared-method vocabulary, so true precision is "
                "likely below the ablated-holdout figure.",
    }
    out["method"] = (
        "multinomial naive Bayes (binary features, alpha=0.1, "
        "min_df=2) trained on named classes; features: named-API "
        "imports (2-3 segments), supertypes, invoked-method "
        "vocabulary, field types, annotations, string categories, "
        "R-ref kinds, method/field/line buckets; name-derived "
        "features ablated for defpackage prediction; tiers by "
        "log-margin + softmax share + feature count; only "
        "v3-high+v3-medium count as assigned")
    return out


# --------------------------------------------------------------------------
# Leg 4: dataf reader verdict (static)
# --------------------------------------------------------------------------

def dataf_reader_leg(dataf, asset_basenames, scan_error):
    out = {"scan_error": scan_error,
           "asset_basenames_in_apk": sorted(
               {entry_name_or_shape(a).get("name", "{redacted}")
                for a in asset_basenames})[:60]}
    out["pattern_files"] = capped(dataf["pattern_files"], 40)
    out["pattern_occurrences"] = capped(dataf["pattern_occurrences"], 40)
    out["pattern_examples"] = {
        label: sorted(set(examples))[:8]
        for label, examples in sorted(dataf["pattern_examples"].items())}
    out["asset_open_literals"] = [
        {"literal_shape": entry_name_or_shape(lit), "call_sites": n,
         "is_dataf": Path(lit).name == "dataf"}
        for lit, n in dataf["asset_open_literals"].most_common(60)]
    out["asset_open_nonliteral_examples"] = sorted(
        set(dataf["asset_open_nonliteral_examples"]))[:20]
    out["asset_open_class_count"] = len(set(dataf["asset_open_classes"]))
    out["zip_class_count"] = len(set(dataf["zip_classes"]))
    out["asset_and_zip_classes"] = sorted(
        set(dataf["asset_and_zip_classes"]))[:40]
    out["asset_and_zip_class_count"] = len(
        set(dataf["asset_and_zip_classes"]))
    out["dataf_literal_classes"] = sorted(
        set(dataf["dataf_literal_classes"]))[:40]
    out["dataf_substring_classes"] = sorted(
        set(dataf["dataf_substring_classes"]))[:40]
    out["dataf_identifier_classes"] = sorted(
        set(dataf["dataf_identifier_classes"]))[:40]
    constants = dataf["asset_name_constants"]
    out["asset_name_constants_matching_assets"] = [
        c for c in constants if c["matches_asset"]][:60]
    out["asset_name_constants_filename_shaped_total"] = len(constants)
    out["asset_name_constants_filename_shaped_sample"] = [
        c for c in constants if not c["matches_asset"]][:30]

    literal_read = [row for row in out["asset_open_literals"]
                    if row["is_dataf"]]
    exact_classes = set(dataf["dataf_literal_classes"])
    substring_classes = set(dataf["dataf_substring_classes"])
    both = set(dataf["asset_and_zip_classes"])
    if literal_read:
        verdict = "read"
        evidence = ["an AssetManager.open call site passes the literal "
                    "'dataf' (or assets/dataf)"]
    elif exact_classes and both & exact_classes:
        verdict = "read-candidate-strong"
        evidence = ["exact 'dataf' string literal exists in class(es) "
                    "that also combine asset access with zip reading"]
    elif exact_classes:
        verdict = "candidate"
        evidence = ["exact 'dataf' string literal exists but no "
                    "asset-open call site passes it literally; the "
                    "name may flow through a constant/variable"]
    elif substring_classes or both:
        verdict = "candidate"
        evidence = []
        if substring_classes:
            evidence.append("'dataf' appears as a substring of longer "
                            "string literals (shape only recorded)")
        if both:
            evidence.append(f"{len(both)} class(es) combine asset "
                            "access with zip-stream types, the shape a "
                            "MEMU-ZIP bundle reader would have, without "
                            "naming dataf literally")
    else:
        verdict = "never-read-static"
        evidence = ["no 'dataf' literal/substring, no class combining "
                    "asset access with zip reading"]
    out["verdict"] = verdict
    out["verdict_evidence"] = evidence
    out["caveats"] = [
        "static jadx-source evidence only: a constructed/decrypted "
        "asset name, reflection, or native (JNI) reader would not "
        "appear here; pattern counts for reflection/native loaders "
        "bound that possibility but cannot close it",
        "jadx-failed classes contribute partial source; a reader "
        "inside one could be under-counted",
        "'candidate' means the reader shape exists, not that dataf "
        "is the asset it opens",
    ]
    return out


# --------------------------------------------------------------------------
# Residual scan + markdown + main
# --------------------------------------------------------------------------

RESIDUAL_PATTERNS = {
    "jwt": d3s.JWT_RE,
    "uuid": d3s.UUID_RE,
    "tls_pin": d3s.TLS_PIN_RE,
    "ad_unit": d3s.AD_UNIT_RE,
    "google_app_id": d3s.GOOGLE_APP_ID_RE,
    "ipv4": d3s.IPV4_RE,
}


def residual_scan(text, allowed_hosts, allowed_versions=()):
    """Post-redaction sweep: any URL whose host is neither an SDK host
    nor an explicitly allowed provenance host, plus secret shapes.
    Four-part SBOM version strings are not IPs and are excluded."""
    bad_urls = 0
    for url in d3s.URL_RE.findall(text):
        try:
            host = urllib.parse.urlsplit(url).hostname
        except ValueError:
            host = None
        if host and not is_sdk_host(host) and host not in allowed_hosts:
            bad_urls += 1
    counts = {"non_allowlisted_url_hosts": bad_urls}
    for label, pattern in RESIDUAL_PATTERNS.items():
        hits = pattern.findall(text)
        if label == "ipv4":
            hits = [h for h in hits if h not in allowed_versions]
        counts[label] = len(hits)
    counts["long_hex_non_sha256"] = sum(
        1 for m in d3s.LONG_HEX_RE.findall(text) if len(m) != 64)
    counts["clean"] = all(v == 0 for v in counts.values())
    return counts


def render_md(doc):
    lines = ["# Cricfy RE round 4 -- slice D static "
             "(version diff + SBOM + clustering v3 + dataf reader)", ""]
    apk = doc.get("apk") or {}
    lines += [f"- Main APK: `{apk.get('name')}` "
              f"({apk.get('size_bytes')} bytes, sha256 "
              f"`{apk.get('sha256')}`)",
              f"- Section errors: {doc.get('section_errors')}", ""]

    vd = doc.get("sections", {}).get("version_diff") or {}
    lines += ["## 1. Version diff (older mirror build vs v7.5)", ""]
    if vd.get("error"):
        lines.append(f"- ERROR: {vd['error']}")
    else:
        lines += [
            f"- Source pages tried: {vd.get('source_page_count')} "
            f"({vd.get('source_pages_reachable')} reachable); "
            f"candidates pooled: {vd.get('apk_candidate_count')} "
            f"by kind {vd.get('apk_candidate_kind_counts')}; "
            f"download attempts: {len(vd.get('attempts') or [])}/3",
            f"- Verdict: **{vd.get('verdict')}**",
        ]
        for page in vd.get("source_pages") or []:
            lines.append(
                f"  - page {page.get('page_index')}: "
                f"`{page.get('host')}` path "
                f"`{page.get('path_shape')}` ok={page.get('ok')} "
                f"status={page.get('http_status')} candidates="
                f"{page.get('candidate_count')} "
                f"(new {page.get('new_candidate_count')}) kinds="
                f"{page.get('candidate_kinds')}"
                + (f" error={page.get('error_kind')}"
                   if not page.get("ok") else ""))
        dl = vd.get("older_download") or {}
        if dl:
            lines.append(
                f"- Older download: source page "
                f"{dl.get('source_page_index')} "
                f"`{dl.get('source_page_host')}` via "
                f"{dl.get('candidate_kind')}; host "
                f"`{dl.get('final_download_host') or dl.get('final_download_host_shape')}`"
                f" path `{dl.get('final_path_shape')}`, "
                f"{dl.get('size_bytes')} bytes, sha256 "
                f"`{dl.get('sha256')}`, deleted after analysis: "
                f"{dl.get('deleted_after_analysis')}")
        man = vd.get("older_manifest") or {}
        if man and "error" not in man:
            lines.append(
                f"- Older manifest ({man.get('method')}): package "
                f"`{man.get('package')}` version "
                f"{man.get('version_name')} ({man.get('version_code')}), "
                f"minSdk {man.get('min_sdk')}, targetSdk "
                f"{man.get('target_sdk')}, permissions "
                f"{len(man.get('permissions') or [])}, components "
                f"{man.get('component_counts')}")
        cmp_ = vd.get("signer_comparison") or {}
        if cmp_:
            lines += [
                f"- Signer v7.5: {cmp_.get('v75_sha256_set')} "
                f"(known-prefix match: "
                f"{cmp_.get('v75_matches_known_prefix')})",
                f"- Signer older: {cmp_.get('older_sha256_set')}",
                f"- Same signer: **{cmp_.get('same_signer')}** "
                f"(methods {cmp_.get('methods')})",
            ]
            for cert in (vd.get("older_signer") or {}).get(
                    "certificates", []):
                lines.append(f"  - older cert subject: "
                             f"{cert.get('subject')}")
        diff = vd.get("census_diff") or {}
        if diff:
            lines += ["", "| scalar | v7.5 | older | delta |",
                      "|---|---|---|---|"]
            for key, row in (diff.get("scalars") or {}).items():
                lines.append(f"| {key} | {row.get('v75')} | "
                             f"{row.get('older')} | "
                             f"{row.get('delta_v75_minus_older')} |")
            lines += ["",
                      f"- dataf: v7.5 {(diff.get('dataf') or {}).get('v75')}"
                      f" vs older {(diff.get('dataf') or {}).get('older')}",
                      f"- SDK presence delta: "
                      f"{diff.get('sdk_presence_delta')}"]
        mdiff = vd.get("manifest_diff") or {}
        if mdiff and "error" not in mdiff:
            perms = mdiff.get("permissions") or {}
            lines.append(
                f"- Permissions only in v7.5: "
                f"{perms.get('only_in_first')}; only in older: "
                f"{perms.get('only_in_second')}")
        for limit in vd.get("conclusion_limits") or []:
            lines.append(f"- Limit: {limit}")
    lines.append("")

    sbom = doc.get("sections", {}).get("sdk_sbom") or {}
    lines += ["## 2. SDK SBOM", ""]
    if sbom.get("error"):
        lines.append(f"- ERROR: {sbom['error']}")
    else:
        lines += ["| dependency | present | version | confidence | "
                  "evidence |", "|---|---|---|---|---|"]
        for row in sbom.get("table", []):
            ev = "; ".join(f"{e['kind']}:{e['source']}"
                           for e in row.get("evidence", [])[:3])
            lines.append(f"| {row['dependency']} | {row['present']} | "
                         f"{row.get('version') or 'unknown'} | "
                         f"{row.get('confidence')} | {ev} "
                         f"[presence: "
                         f"{','.join(row.get('presence_sources') or [])}] |")
        lines += ["", f"- Method: {sbom.get('method')}"]
    lines.append("")

    cl = doc.get("sections", {}).get("clustering_v3") or {}
    lines += ["## 3. Clustering v3 (v2-unassigned defpackage)", ""]
    if cl.get("error"):
        lines.append(f"- ERROR: {cl['error']}")
    else:
        repro = cl.get("v2_reproduction") or {}
        pred = cl.get("predictions") or {}
        delta = cl.get("delta") or {}
        lines += [
            f"- v2 reproduction: {repro.get('assigned')}/"
            f"{repro.get('total')} assigned (baseline "
            f"{BASELINE_ASSIGNED}/{BASELINE_TOTAL}, matches: "
            f"{repro.get('matches_baseline')})",
            f"- v3 tiers over {cl.get('v2_unassigned_targets')} "
            f"unassigned: {pred.get('by_tier')}",
            f"- Assigned after v3: "
            f"{delta.get('assigned_after_v3_vs_reproduced_v2')} "
            f"(delta +{delta.get('delta_vs_reproduced_v2')}); vs "
            f"round-3 baseline {BASELINE_ASSIGNED}: "
            f"{delta.get('assigned_after_v3_vs_round3_baseline_3199')}",
            f"- Holdout accuracy full: "
            f"{(cl.get('holdout_full_features') or {}).get('accuracy')}; "
            f"name-ablated: "
            f"{(cl.get('holdout_name_ablated') or {}).get('accuracy')}",
            f"- By label x tier: {pred.get('by_label_x_tier')}",
            f"- Floor: {(cl.get('floor_analysis') or {}).get('note')}",
            f"- {delta.get('like_for_like_note')}",
        ]
    lines.append("")

    dr = doc.get("sections", {}).get("dataf_reader") or {}
    lines += ["## 4. dataf reader (static)", ""]
    if dr.get("error"):
        lines.append(f"- ERROR: {dr['error']}")
    else:
        lines += [
            f"- Verdict: **{dr.get('verdict')}**",
        ]
        lines += [f"  - {e}" for e in dr.get("verdict_evidence") or []]
        lines += [
            f"- Asset-open classes: {dr.get('asset_open_class_count')}; "
            f"zip classes: {dr.get('zip_class_count')}; both: "
            f"{dr.get('asset_and_zip_class_count')} "
            f"{dr.get('asset_and_zip_classes')}",
            f"- dataf literal classes: {dr.get('dataf_literal_classes')}",
            f"- dataf substring classes: "
            f"{dr.get('dataf_substring_classes')}",
            f"- Asset-open literals: {dr.get('asset_open_literals')}",
            f"- Pattern files: {dr.get('pattern_files')}",
        ]
        lines += [f"- Caveat: {c}" for c in dr.get("caveats") or []]
    lines += ["", f"Residual scan: {doc.get('residual_scan')}", ""]
    return redact_text("\n".join(lines)) + "\n"


def run_section(name, fn, sections):
    try:
        sections[name] = fn()
    except Exception:
        sections[name] = {"error": traceback.format_exc(limit=3)[-1500:]}
        print(f"deep4: section {name} failed (recorded, not fatal)",
              file=sys.stderr, flush=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--apk", required=True,
                    help="main v7.5 APK (hash-verified by workflow)")
    ap.add_argument("--jadx-dir", default="out/jadx",
                    help="v7.5 decompiled tree from the workflow")
    ap.add_argument("--out-dir", default="out")
    ap.add_argument("--older-page-url", action="append", default=None,
                    help="older-build source page (repeatable, tried in "
                         "order); default: the built-in source-page list")
    ap.add_argument("--tools-dir", default="tools",
                    help="jadx available under here (jadx/bin/jadx)")
    ap.add_argument("--work-dir", default=None,
                    help="scratch for older APK/jadx (default: "
                         "<out-dir>/../work/deep4-static)")
    ap.add_argument("--older-timeout", type=int, default=120,
                    help="per-request timeout/deadline, seconds")
    ap.add_argument("--max-older-mb", type=int, default=60)
    ap.add_argument("--jadx-timeout", type=int, default=600)
    args = ap.parse_args(argv)

    apk_path = Path(args.apk)
    jadx_dir = Path(args.jadx_dir)
    out_dir = Path(args.out_dir)
    if not apk_path.is_file() or not zipfile.is_zipfile(apk_path):
        print(f"::error::deep4-static: main APK missing/not a zip: "
              f"{apk_path}", file=sys.stderr)
        return 1
    out_dir.mkdir(parents=True, exist_ok=True)
    work_dir = Path(args.work_dir) if args.work_dir else \
        out_dir.parent / "work" / "deep4-static"
    work_dir.mkdir(parents=True, exist_ok=True)

    # Main-build facts shared by legs (each guarded).
    try:
        v75_census = apk_census(apk_path)
    except Exception:
        v75_census = {"error": traceback.format_exc(limit=3)[-1000:]}
    v75_manifest = manifest_from_jadx_dir(jadx_dir)
    if "error" in v75_manifest:
        axml = manifest_from_apk(apk_path)
        if "error" not in axml:
            axml["jadx_manifest_error"] = v75_manifest["error"]
            v75_manifest = axml
    try:
        v75_signer = signer_info(apk_path, args.tools_dir)
    except Exception:
        v75_signer = {"error": traceback.format_exc(limit=3)[-1000:],
                      "sha256_set": []}

    # Own source pass (legs 2-4 share it).
    asset_basenames = []
    try:
        with zipfile.ZipFile(apk_path) as zf:
            asset_basenames = [Path(n).name for n in zf.namelist()
                               if n.startswith("assets/")
                               and not n.endswith("/")]
    except zipfile.BadZipFile:
        pass
    records, dataf_raw, version_hits, scan_error = [], None, [], None
    try:
        records, dataf_raw, version_hits, scan_error = \
            scan_sources_own(jadx_dir, asset_basenames)
    except Exception:
        scan_error = traceback.format_exc(limit=3)[-1500:]
        dataf_raw = {
            "pattern_files": collections.Counter(),
            "pattern_occurrences": collections.Counter(),
            "pattern_examples": collections.defaultdict(list),
            "asset_open_literals": collections.Counter(),
            "asset_open_nonliteral_examples": [],
            "asset_open_classes": [], "zip_classes": [],
            "asset_and_zip_classes": [], "dataf_literal_classes": [],
            "dataf_substring_classes": [], "dataf_identifier_classes": [],
            "asset_name_constants": [],
            "asset_constants_by_value": collections.Counter(),
        }

    sections = {}
    run_section("version_diff",
                lambda: version_diff_leg(args, v75_census, v75_manifest,
                                         v75_signer, work_dir),
                sections)
    run_section("sdk_sbom",
                lambda: sbom_leg(apk_path, records, version_hits,
                                 manifest=v75_manifest,
                                 jadx_dir=jadx_dir),
                sections)
    run_section("clustering_v3",
                lambda: clustering_v3_leg(jadx_dir, records), sections)
    run_section("dataf_reader",
                lambda: dataf_reader_leg(dataf_raw, asset_basenames,
                                         scan_error),
                sections)

    doc = {
        "apk": {"name": apk_path.name,
                "size_bytes": apk_path.stat().st_size,
                "sha256": sha256_file(apk_path)},
        "jadx_dir": str(jadx_dir),
        "v75_manifest": v75_manifest,
        "v75_census_summary": {
            k: v75_census.get(k) for k in
            ("entry_count", "dex_count", "class_defs_total",
             "defpackage_class_defs_total", "assets_count", "dataf",
             "native_by_abi", "string_hosts_total")},
        "v75_signer": v75_signer,
        "source_scan": {"java_files": len(records), "error": scan_error},
        "boundary": "shape only; no stream URLs/keys/tokens/config "
                    "values/backend hosts; SDK domains + older source/"
                    "download hosts named; signer fingerprints reported",
        "sections": sections,
        "section_errors": sorted(
            name for name, sec in sections.items()
            if isinstance(sec, dict) and "error" in sec),
    }
    doc = redact_obj(doc)
    # The shared redactor rewrites IPv4 shapes; a validated four-part
    # SBOM version (e.g. 1.2.3.4) is not an IP, so restore those exact
    # fields from the pre-redaction section.
    allowed_versions = set()
    sbom_raw = sections.get("sdk_sbom") or {}
    sbom_doc = doc.get("sections", {}).get("sdk_sbom") or {}
    for raw_row, doc_row in zip(sbom_raw.get("table", []),
                                sbom_doc.get("table", [])):
        for field in ("version", "version_candidates"):
            value = raw_row.get(field)
            values = value if isinstance(value, list) else [value]
            if all(v is None or VERSION_VALUE_RE.match(str(v))
                   for v in values):
                doc_row[field] = value
                allowed_versions.update(str(v) for v in values if v)
        for raw_ev, doc_ev in zip(raw_row.get("evidence", []),
                                  doc_row.get("evidence", [])):
            if VERSION_VALUE_RE.match(str(raw_ev.get("version") or "")):
                doc_ev["version"] = raw_ev["version"]
                allowed_versions.add(str(raw_ev["version"]))
    allowed_hosts = set()
    vd = sections.get("version_diff") or {}
    named_hosts = [vd.get("older_page_host"),
                   (vd.get("older_download") or {}).get(
                       "final_download_host")]
    named_hosts += vd.get("older_page_hosts") or []
    named_hosts += [page.get("host") for page in
                    vd.get("source_pages") or []]
    named_hosts += [page.get("final_host") for page in
                    vd.get("source_pages") or []]
    named_hosts += [attempt.get("final_download_host")
                    for attempt in vd.get("attempts") or []]
    for host in named_hosts:
        if host:
            allowed_hosts.add(host)
    json_text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    md_text = render_md(doc)
    scan = residual_scan(json_text + md_text, allowed_hosts, allowed_versions)
    doc["residual_scan"] = scan
    # Re-render so the md carries the final scan, then re-check: the
    # scan block itself contains only counts.
    json_text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    md_text = render_md(doc)
    final_scan = residual_scan(json_text + md_text, allowed_hosts, allowed_versions)
    if final_scan != scan:
        doc["residual_scan"] = final_scan
        json_text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
        md_text = render_md(doc)
    (out_dir / "deep4-static.json").write_text(json_text, encoding="utf-8")
    (out_dir / "deep4-static.md").write_text(md_text, encoding="utf-8")
    cl = sections.get("clustering_v3") or {}
    print(f"deep4: wrote {out_dir / 'deep4-static.json'} + "
          f"{out_dir / 'deep4-static.md'} "
          f"(version_verdict={(vd.get('verdict') or '')[:60]!r}, "
          f"sbom_known={(sections.get('sdk_sbom') or {}).get('known_versions')}, "
          f"v3_assigned={(cl.get('predictions') or {}).get('assigned_v3_high_medium')}, "
          f"dataf_verdict={(sections.get('dataf_reader') or {}).get('verdict')}, "
          f"residual_clean={doc['residual_scan'].get('clean')}, "
          f"section_errors={doc['section_errors']})", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
