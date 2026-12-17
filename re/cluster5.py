#!/usr/bin/env python3
"""Deep RE round 5 (66 unassigned + SBOM exact), slice C. CI only.

Two legs, each isolated; exit 0 with evidence unless the APK hash
gate fails (the only nonzero exit):

  1. unassigned66  Reproduce the round-4 clustering inputs on the
     same JADX tree (deep3_sources.scan_sources + clustering_v2,
     then deep4_static scan_sources_own features + naive-Bayes v3
     with identical tier rules) and isolate the classes v3 left
     "still-unassigned" (round-4 headline: 4,128/4,272 assigned,
     66 still-unassigned; the remaining 144-66=78 are v3
     low-candidates, which round 4 did not count as assigned --
     this script reports all three numbers and flags any
     reproduction drift instead of assuming the headline).
     For each still-unassigned class: a per-class fingerprint dump
     from an in-script DEX parse (superclass, interfaces, access
     flags, declared method/field counts and type packages,
     invoked-method owner packages + vocabulary, field/type refs,
     const-string CATEGORIES only -- values never emitted), plus
     the jadx-side shape (imports, string categories, fingerprint
     scores, anchors). The 66 are then clustered among themselves
     (Jaccard over fingerprint feature sets, connected components)
     and given a best-guess subsystem by combining signals round 4
     did not combine for these classes: labelled-neighbour graph
     vote (v2 assignments + v3 predictions of referenced/referencing
     defpackage classes), the v3 naive-Bayes margin/share, the v2
     fingerprint scores, and DEX API-package anchors. Confidence
     is capped at medium and is explicitly uncalibrated; classes
     below the rule stay on an honest floor, unassigned. The 78
     low-candidates get the same fingerprint/guess/cluster
     treatment in a separate section, never added to the headline.
     Name mapping: R8 classes live in the DEX default package
     (La9;) and jadx calls them defpackage.a9 -- every DEX-derived
     name is canonicalised to jadx form in descriptor_to_fqcn
     (dex_fqcn inverts it), so class_def, superclass/interface and
     invoke/field/type-owner joins actually meet the jadx names.
     (First round-5 CI lacked this: defpackage_class_defs=0, all
     66 missing_from_dex, empty fingerprints/guesses.)

  2. sbom_exact    Exact dependency versions only where evidence
     pins them. Reuses deep4_static.sbom_leg (META-INF/*.version,
     pom.properties, BuildConfig/named VERSION constants in jadx
     sources, UA/dex-string shapes, manifest meta-data/components,
     services) and adds DEX-level evidence that does not depend on
     decompilation: static-final String field values read from
     class static_values (VERSION-named, version-shaped, inside the
     dependency's own package), kotlin @Metadata mv tuples parsed
     from DEX annotations, and SDK-token+version strings from the
     DEX string table. On top of that, Maven/AAR-style class-set
     fingerprints: for each dependency (and each submodule package
     group, e.g. androidx.media3.*) a canonical hash over named
     classes, supertypes, declared method signatures (name + proto)
     and field types, plus a public-API-surface variant -- the
     fingerprint a future AAR comparison would match against,
     recorded here as a 16-hex prefix with class/method counts.
     Where no evidence pins an exact version, the output gives a
     narrowed constraint only when a real mechanism supports one
     (Media3 release-train co-versioning across modules, Kotlin
     metadata floor); otherwise unknown stays unknown. Player
     evidence/classes are split app androidx.media3 vs bundled
     ExoPlayer2 before any exact claim: ExoPlayerLib/2.8.4 is
     Mintegral's bundled player (round 4), never app Media3. A
     dependency-graph shape (nodes + class-pair reference edges
     between app / defpackage / named SDK packages, from DEX
     invoke/field/type refs) is emitted as JSON.

BOUNDARY: shape only. No stream URLs, hosts, keys, tokens, or
config values. String literal values are never emitted (categories
only); SDK names/packages and version strings are the evidence.
Every output byte passes re/redact4.py redaction plus a residual
scan; hashes are truncated to 16 hex chars so they survive the
>=32-hex redaction rule as evidence prefixes.

Reuse by import (same directory): deep3_sources (scan/clustering
v2, string categorisation, anchors), deep4_static (source features,
naive Bayes, SBOM tables/leg), redact4. Stdlib only. No local
runs: CI is the judge.
"""

import argparse
import collections
import hashlib
import json
import math
import re
import struct
import sys
import time
import traceback
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import deep3_sources as d3s          # noqa: E402
import deep4_static as d4s           # noqa: E402
import redact4                       # noqa: E402

APK_EXPECTED_SIZE = 20168036
APK_EXPECTED_SHA256 = (
    "43293f09dcd1a7090b9469305f90b46944fffaf440329c1b9e7876698b31b8ba")
EXPECTED_TOTAL = 4272
EXPECTED_ASSIGNED_R4 = 4128
EXPECTED_STILL_UNASSIGNED = 66
# 4272 - 4128 - 66 = 78 v3 low-candidates (not counted assigned).
EXPECTED_LOW_CANDIDATES = EXPECTED_TOTAL - EXPECTED_ASSIGNED_R4 \
    - EXPECTED_STILL_UNASSIGNED
MAX_LIST = 200
VERSION_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?(?:[-.+][0-9A-Za-z.-]+)?$")
OBFUSCATED_NAME_RE = re.compile(r"^[a-z]{1,2}\d*$")

ACCESS_FLAG_NAMES = [
    (0x0001, "public"), (0x0002, "private"), (0x0004, "protected"),
    (0x0008, "static"), (0x0010, "final"), (0x0020, "synchronized"),
    (0x0040, "volatile"), (0x0080, "transient"), (0x0100, "native"),
    (0x0200, "interface"), (0x0400, "abstract"), (0x0800, "strictfp"),
    (0x1000, "synthetic"), (0x2000, "annotation"), (0x4000, "enum"),
    (0x10000, "constructor"), (0x20000, "declared_synchronized"),
]


def access_names(flags):
    return [name for bit, name in ACCESS_FLAG_NAMES if flags & bit]


def digest_prefix(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def run_section(name, fn, sections):
    try:
        sections[name] = fn()
    except Exception:
        sections[name] = {"error": traceback.format_exc(limit=3)[-1500:]}
        print(f"cluster5: section {name} failed (recorded, not fatal)",
              file=sys.stderr, flush=True)


def capped(counter, n=30):
    return dict(counter.most_common(n))


# --------------------------------------------------------------------------
# DEX parsing (in-script; strings/types/protos/fields/methods/classes,
# class_data, code_item refs, static_values, annotations)
# --------------------------------------------------------------------------

def _uleb128(data, off):
    result = shift = 0
    while off < len(data) and shift < 35:
        byte = data[off]
        off += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, off
        shift += 7
    return result, off


def _sleb128(data, off):
    result = shift = 0
    while off < len(data) and shift < 35:
        byte = data[off]
        off += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            if byte & 0x40:
                result -= 1 << shift
            return result, off
    return result, off


PRIMITIVE_NAMES = {"V": "void", "Z": "boolean", "B": "byte",
                   "C": "char", "S": "short", "I": "int", "J": "long",
                   "F": "float", "D": "double"}


def descriptor_to_fqcn(desc):
    """DEX descriptor -> canonical (jadx) fqcn.

    R8 puts obfuscated classes in the DEX *default* package
    (``La9;``); jadx presents the same class as ``defpackage.a9``.
    Canonicalising here -- the single point every DEX-derived name
    passes through (class_defs, superclass/interfaces, invoke /
    field / type owners, annotation types) -- makes every join
    against jadx names (scan.defpackage keys, assignments,
    predictions) compare like with like.  Primitives stay bare.
    """
    if not desc:
        return ""
    array_depth = 0
    while desc.startswith("["):
        array_depth += 1
        desc = desc[1:]
    if desc.startswith("L") and desc.endswith(";"):
        base = desc[1:-1].replace("/", ".")
    else:
        base = PRIMITIVE_NAMES.get(desc, desc)
    return jadx_fqcn(base) + "[]" * array_depth


def package_of(fqcn):
    base = fqcn.rstrip("[]")
    return base.rsplit(".", 1)[0] if "." in base else ""


def is_dex_default_package_fqcn(fqcn):
    """True for a bare DEX name (``a9``, ``a9$b``): default package,
    i.e. jadx ``defpackage.*``.  Primitives are not classes."""
    base = (fqcn or "").rstrip("[]")
    return bool(base) and "." not in base \
        and base not in PRIMITIVE_NAMES.values()


def jadx_fqcn(dex_fqcn):
    """DEX name -> jadx name: ``a9`` -> ``defpackage.a9``;
    named / already-jadx / primitive names pass through."""
    base = (dex_fqcn or "").rstrip("[]")
    suffix = (dex_fqcn or "")[len(base):]
    if is_dex_default_package_fqcn(base):
        return f"defpackage.{base}{suffix}"
    return dex_fqcn or ""


def dex_fqcn(jadx_name):
    """Jadx name -> DEX name: ``defpackage.a9`` -> ``a9`` (the
    descriptor is ``La9;``); other names pass through."""
    base = (jadx_name or "").rstrip("[]")
    suffix = (jadx_name or "")[len(base):]
    if base.startswith("defpackage."):
        return base[len("defpackage."):] + suffix
    return jadx_name or ""


def is_defpackage_package(package):
    """Canonical defpackage test for either naming side: DEX
    default package (``""``, pre-canonicalisation) or jadx
    ``defpackage`` / ``defpackage.*``."""
    return package in ("", "defpackage") \
        or (package or "").startswith("defpackage.")


def defpackage_simple_name(fqcn):
    """Simple name if fqcn is a defpackage class in either naming
    (``a9`` or ``defpackage.a9``), else None.  This is the key
    space of scan.defpackage / assignments / predictions."""
    base = (fqcn or "").rstrip("[]")
    if base.startswith("defpackage."):
        return base[len("defpackage."):]
    if is_dex_default_package_fqcn(base):
        return base
    return None


class Dex:
    """One classes*.dex: id tables + class defs. Bounded everywhere;
    malformed entries degrade to empty shapes, never raise."""

    def __init__(self, name, data):
        self.name = name
        self.data = data
        self.strings = []
        self.types = []          # descriptor strings
        self.protos = []         # {shorty, return_desc, param_descs}
        self.fields = []         # {owner_fqcn, type_desc, name}
        self.methods = []        # {owner_fqcn, proto_idx, name}
        self.classes = []        # class_def dicts
        self.error = None
        try:
            self._parse()
        except Exception as exc:
            self.error = f"dex parse failed: {exc!r}"[:300]

    def _u32(self, off):
        return struct.unpack_from("<I", self.data, off)[0]

    def _parse(self):
        data = self.data
        if len(data) < 0x70 or not data.startswith(b"dex\n"):
            self.error = "not a dex header"
            return
        string_count, string_off = self._u32(0x38), self._u32(0x3C)
        type_count, type_off = self._u32(0x40), self._u32(0x44)
        proto_count, proto_off = self._u32(0x48), self._u32(0x4C)
        field_count, field_off = self._u32(0x50), self._u32(0x54)
        method_count, method_off = self._u32(0x58), self._u32(0x5C)
        class_count, class_off = self._u32(0x60), self._u32(0x64)
        for i in range(min(string_count, 400000)):
            try:
                (s_off,) = struct.unpack_from("<I", data,
                                              string_off + 4 * i)
                _len, pos = _uleb128(data, s_off)
                end = data.find(b"\x00", pos)
                self.strings.append(
                    data[pos:end].decode("utf-8", "replace")
                    if end >= 0 else "")
            except (struct.error, IndexError):
                self.strings.append("")
        for i in range(min(type_count, 200000)):
            try:
                (desc_idx,) = struct.unpack_from("<I", data,
                                                 type_off + 4 * i)
                self.types.append(self.strings[desc_idx]
                                  if desc_idx < len(self.strings) else "")
            except struct.error:
                self.types.append("")
        for i in range(min(proto_count, 200000)):
            try:
                shorty_idx, return_idx, params_off = struct.unpack_from(
                    "<III", data, proto_off + 12 * i)
                params = []
                if params_off:
                    (size,) = struct.unpack_from("<I", data, params_off)
                    for j in range(min(size, 256)):
                        (type_idx,) = struct.unpack_from(
                            "<H", data, params_off + 4 + 2 * j)
                        params.append(self.types[type_idx]
                                      if type_idx < len(self.types)
                                      else "")
                self.protos.append({
                    "shorty": self.strings[shorty_idx]
                    if shorty_idx < len(self.strings) else "",
                    "return_desc": self.types[return_idx]
                    if return_idx < len(self.types) else "",
                    "param_descs": params})
            except struct.error:
                self.protos.append({"shorty": "", "return_desc": "",
                                    "param_descs": []})
        for i in range(min(field_count, 400000)):
            try:
                class_idx, type_idx, name_idx = struct.unpack_from(
                    "<HHI", data, field_off + 8 * i)
                self.fields.append({
                    "owner_desc": self.types[class_idx]
                    if class_idx < len(self.types) else "",
                    "type_desc": self.types[type_idx]
                    if type_idx < len(self.types) else "",
                    "name": self.strings[name_idx]
                    if name_idx < len(self.strings) else ""})
            except struct.error:
                self.fields.append({"owner_desc": "", "type_desc": "",
                                    "name": ""})
        for i in range(min(method_count, 400000)):
            try:
                class_idx, proto_idx, name_idx = struct.unpack_from(
                    "<HHI", data, method_off + 8 * i)
                self.methods.append({
                    "owner_desc": self.types[class_idx]
                    if class_idx < len(self.types) else "",
                    "proto_idx": proto_idx,
                    "name": self.strings[name_idx]
                    if name_idx < len(self.strings) else ""})
            except struct.error:
                self.methods.append({"owner_desc": "", "proto_idx": 0,
                                     "name": ""})
        for i in range(min(class_count, 200000)):
            try:
                vals = struct.unpack_from("<IIIIIIII", data,
                                          class_off + 32 * i)
            except struct.error:
                break
            (class_idx, access, superclass_idx, interfaces_off,
             source_idx, annotations_off, class_data_off,
             static_values_off) = vals
            desc = self.types[class_idx] \
                if class_idx < len(self.types) else ""
            fqcn = descriptor_to_fqcn(desc)
            superclass = ""
            if superclass_idx != 0xFFFFFFFF \
                    and superclass_idx < len(self.types):
                superclass = descriptor_to_fqcn(
                    self.types[superclass_idx])
            interfaces = []
            if interfaces_off:
                try:
                    (size,) = struct.unpack_from("<I", data,
                                                 interfaces_off)
                    for j in range(min(size, 256)):
                        (type_idx,) = struct.unpack_from(
                            "<H", data, interfaces_off + 4 + 2 * j)
                        if type_idx < len(self.types):
                            interfaces.append(descriptor_to_fqcn(
                                self.types[type_idx]))
                except struct.error:
                    pass
            self.classes.append({
                "dex": self.name, "descriptor": desc, "fqcn": fqcn,
                "package": package_of(fqcn),
                "name": fqcn.rsplit(".", 1)[-1] if fqcn else "",
                "access_flags": access,
                "superclass": superclass, "interfaces": interfaces,
                "annotations_off": annotations_off,
                "class_data_off": class_data_off,
                "static_values_off": static_values_off,
            })

    def class_data(self, cls):
        """Declared fields/methods from class_data_item."""
        out = {"static_fields": [], "instance_fields": [],
               "direct_methods": [], "virtual_methods": []}
        off = cls.get("class_data_off") or 0
        if not off:
            return out
        data = self.data
        try:
            static_n, off = _uleb128(data, off)
            instance_n, off = _uleb128(data, off)
            direct_n, off = _uleb128(data, off)
            virtual_n, off = _uleb128(data, off)
            for key, count in (("static_fields", static_n),
                               ("instance_fields", instance_n)):
                field_idx = 0
                for _ in range(min(count, 100000)):
                    diff, off = _uleb128(data, off)
                    access, off = _uleb128(data, off)
                    field_idx += diff
                    field = self.fields[field_idx] \
                        if field_idx < len(self.fields) else {}
                    out[key].append({
                        "field_idx": field_idx, "access_flags": access,
                        "name": field.get("name", ""),
                        "type_desc": field.get("type_desc", "")})
            for key, count in (("direct_methods", direct_n),
                               ("virtual_methods", virtual_n)):
                method_idx = 0
                for _ in range(min(count, 100000)):
                    diff, off = _uleb128(data, off)
                    access, off = _uleb128(data, off)
                    code_off, off = _uleb128(data, off)
                    method_idx += diff
                    method = self.methods[method_idx] \
                        if method_idx < len(self.methods) else {}
                    proto = self.protos[method.get("proto_idx", 0)] \
                        if method.get("proto_idx", 0) < len(self.protos) \
                        else {"shorty": "", "return_desc": "",
                              "param_descs": []}
                    out[key].append({
                        "method_idx": method_idx,
                        "access_flags": access, "code_off": code_off,
                        "name": method.get("name", ""),
                        "proto": proto})
        except (struct.error, IndexError):
            out["parse_error"] = True
        return out

    def encoded_value(self, off, depth=0):
        """Parse one encoded_value -> (python_value, next_off).
        Strings return ('string', idx); types/fields/methods/enums
        return (kind, idx); arrays return list; annotations dict."""
        if depth > 8 or off >= len(self.data):
            return None, off + 1
        header = self.data[off]
        off += 1
        value_type, arg = header & 0x1F, header >> 5
        size = arg + 1
        if value_type in (0x00, 0x02, 0x03, 0x04, 0x06, 0x10, 0x11):
            raw = self.data[off:off + size].ljust(8, b"\x00")
            value = int.from_bytes(raw[:size], "little", signed=True) \
                if value_type not in (0x03, 0x10, 0x11) else \
                int.from_bytes(raw[:size], "little")
            return value, off + size
        if value_type in (0x17, 0x18, 0x19, 0x1A, 0x1B):
            idx = int.from_bytes(
                self.data[off:off + size].ljust(4, b"\x00")[:size],
                "little")
            kind = {0x17: "string", 0x18: "type", 0x19: "field",
                    0x1A: "method", 0x1B: "enum"}[value_type]
            return (kind, idx), off + size
        if value_type == 0x1C:                      # array
            count, off = _uleb128(self.data, off)
            values = []
            for _ in range(min(count, 4096)):
                value, off = self.encoded_value(off, depth + 1)
                values.append(value)
            return values, off
        if value_type == 0x1D:                      # annotation
            return self.encoded_annotation(off, depth + 1)
        if value_type == 0x1E:
            return None, off
        if value_type == 0x1F:
            return bool(arg), off
        return None, off

    def encoded_annotation(self, off, depth=0):
        type_idx, off = _uleb128(self.data, off)
        size, off = _uleb128(self.data, off)
        elements = {}
        for _ in range(min(size, 1024)):
            name_idx, off = _uleb128(self.data, off)
            value, off = self.encoded_value(off, depth + 1)
            name = self.strings[name_idx] \
                if name_idx < len(self.strings) else ""
            elements[name] = value
        desc = self.types[type_idx] if type_idx < len(self.types) else ""
        return {"type_desc": desc, "elements": elements}, off

    def static_values(self, cls):
        off = cls.get("static_values_off") or 0
        if not off:
            return []
        try:
            count, pos = _uleb128(self.data, off)
            values = []
            for _ in range(min(count, 100000)):
                value, pos = self.encoded_value(pos)
                values.append(value)
            return values
        except (struct.error, IndexError):
            return []

    def class_annotations(self, cls):
        """Class-level annotations (type_desc + elements)."""
        out = []
        off = cls.get("annotations_off") or 0
        if not off:
            return out
        try:
            class_annotations_off = self._u32(off)
            if not class_annotations_off:
                return out
            (size,) = struct.unpack_from("<I", self.data,
                                         class_annotations_off)
            for i in range(min(size, 1024)):
                (entry_off,) = struct.unpack_from(
                    "<I", self.data,
                    class_annotations_off + 4 + 4 * i)
                if entry_off + 1 > len(self.data):
                    continue
                annotation, _pos = self.encoded_annotation(entry_off + 1)
                out.append(annotation)
        except (struct.error, IndexError):
            pass
        return out


# Dalvik instruction lengths in 16-bit units; 0 = unused opcode
# (walk aborts for that method and the partial refs are flagged).
def _insn_lengths():
    lengths = [1] * 256
    for op in (0x02, 0x05, 0x08, 0x13, 0x15, 0x16, 0x19, 0x1A, 0x1C,
               0x1F, 0x20, 0x22, 0x23, 0x29, 0xFE, 0xFF):
        lengths[op] = 2
    for op in (0x03, 0x06, 0x09, 0x14, 0x17, 0x1B, 0x24, 0x25, 0x26,
               0x2A, 0x2B, 0x2C):
        lengths[op] = 3
    lengths[0x18] = 5
    for op in range(0x2D, 0x3E):        # cmp + if-test/if-testz
        lengths[op] = 2
    for op in range(0x3E, 0x44):        # unused
        lengths[op] = 0
    for op in range(0x44, 0x6E):        # aget/aput/iget/iput/sget/sput
        lengths[op] = 2
    for op in range(0x6E, 0x73):        # invoke-*
        lengths[op] = 3
    lengths[0x73] = 0
    for op in range(0x74, 0x79):        # invoke-*/range
        lengths[op] = 3
    lengths[0x79] = lengths[0x7A] = 0
    for op in range(0x90, 0xB0):        # binop
        lengths[op] = 2
    for op in range(0xD0, 0xE3):        # binop/lit16 + binop/lit8
        lengths[op] = 2
    for op in range(0xE3, 0xFA):        # unused
        lengths[op] = 0
    lengths[0xFA] = lengths[0xFB] = 4   # invoke-polymorphic
    lengths[0xFC] = lengths[0xFD] = 3   # invoke-custom
    return lengths


INSN_LENGTHS = _insn_lengths()


def code_refs(dex, code_off, insn_cap=200000):
    """Walk one code_item collecting string/type/field/method ref
    indices. Returns (refs, insns_walked, complete)."""
    refs = {"strings": [], "types": [], "fields": [], "methods": []}
    if not code_off or code_off + 16 > len(dex.data):
        return refs, 0, False
    try:
        insns_size = struct.unpack_from("<I", dex.data, code_off + 12)[0]
    except struct.error:
        return refs, 0, False
    base = code_off + 16
    pos = 0
    walked = 0
    while pos < insns_size and walked < insn_cap:
        off = base + pos * 2
        if off + 2 > len(dex.data):
            return refs, walked, False
        unit = struct.unpack_from("<H", dex.data, off)[0]
        opcode = unit & 0xFF
        if opcode == 0x00 and unit != 0:        # payload pseudo-insn
            kind = unit >> 8
            try:
                if kind == 0x01:                # packed-switch
                    size = struct.unpack_from(
                        "<H", dex.data, off + 2)[0]
                    pos += 4 + 2 * size
                elif kind == 0x02:              # sparse-switch
                    size = struct.unpack_from(
                        "<H", dex.data, off + 2)[0]
                    pos += 2 + 4 * size
                elif kind == 0x03:              # fill-array-data
                    width = struct.unpack_from(
                        "<H", dex.data, off + 2)[0]
                    size = struct.unpack_from(
                        "<I", dex.data, off + 4)[0]
                    pos += 4 + (width * size + 1) // 2
                else:
                    return refs, walked, False
            except struct.error:
                return refs, walked, False
            walked += 1
            continue
        length = INSN_LENGTHS[opcode]
        if length == 0 or pos + length > insns_size:
            return refs, walked, False
        if length >= 2 and off + 4 <= len(dex.data):
            idx16 = struct.unpack_from("<H", dex.data, off + 2)[0]
            if opcode == 0x1A:
                refs["strings"].append(idx16)
            elif opcode == 0x1B and length == 3 \
                    and off + 6 <= len(dex.data):
                idx32 = idx16 | (struct.unpack_from(
                    "<H", dex.data, off + 4)[0] << 16)
                refs["strings"].append(idx32)
            elif opcode in (0x1C, 0x1F, 0x20, 0x22, 0x23, 0x24, 0x25):
                refs["types"].append(idx16)
            elif 0x52 <= opcode <= 0x6D:
                refs["fields"].append(idx16)
            elif 0x6E <= opcode <= 0x72 or 0x74 <= opcode <= 0x78 \
                    or opcode in (0xFA, 0xFB):
                refs["methods"].append(idx16)
        pos += length
        walked += 1
    return refs, walked, pos == insns_size


# --------------------------------------------------------------------------
# Per-class DEX fingerprint (shape only; string values never emitted)
# --------------------------------------------------------------------------

def api_package(fqcn, segments=3):
    # Defpackage (either naming) and primitives have no API package.
    if defpackage_simple_name(fqcn) is not None:
        return None
    pkg = package_of(fqcn)
    if not pkg or is_defpackage_package(pkg):
        return None
    return ".".join(pkg.split(".")[:segments])


def dex_fingerprint(dex, cls):
    data = dex.class_data(cls)
    declared_methods = data["direct_methods"] + data["virtual_methods"]
    declared_fields = data["static_fields"] + data["instance_fields"]
    string_cats = collections.Counter()
    string_len_buckets = collections.Counter()
    invoke_owner_pkgs = collections.Counter()
    field_owner_pkgs = collections.Counter()
    type_ref_pkgs = collections.Counter()
    invoked_vocab = collections.Counter()
    defpackage_refs = set()
    methods_with_code = 0
    methods_walked_complete = 0
    insns_total = 0
    for method in declared_methods:
        if not method["code_off"]:
            continue
        methods_with_code += 1
        refs, walked, complete = code_refs(dex, method["code_off"])
        insns_total += walked
        methods_walked_complete += 1 if complete else 0
        for idx in refs["strings"]:
            if idx < len(dex.strings):
                text = dex.strings[idx]
                string_cats[d3s.categorize_string(text)] += 1
                bucket = ("0" if not text else "1-7" if len(text) < 8
                          else "8-31" if len(text) < 32
                          else "32-127" if len(text) < 128 else "128+")
                string_len_buckets[bucket] += 1
        for idx in refs["methods"]:
            if idx < len(dex.methods):
                ref = dex.methods[idx]
                owner = descriptor_to_fqcn(ref["owner_desc"])
                pkg = api_package(owner)
                if pkg:
                    invoke_owner_pkgs[pkg] += 1
                elif defpackage_simple_name(owner) is not None:
                    defpackage_refs.add(defpackage_simple_name(owner))
                name = ref["name"]
                if len(name) >= 3 and not OBFUSCATED_NAME_RE.match(name):
                    invoked_vocab[name] += 1
        for idx in refs["fields"]:
            if idx < len(dex.fields):
                owner = descriptor_to_fqcn(dex.fields[idx]["owner_desc"])
                pkg = api_package(owner)
                if pkg:
                    field_owner_pkgs[pkg] += 1
                elif defpackage_simple_name(owner) is not None:
                    defpackage_refs.add(defpackage_simple_name(owner))
        for idx in refs["types"]:
            if idx < len(dex.types):
                fqcn = descriptor_to_fqcn(dex.types[idx])
                pkg = api_package(fqcn)
                if pkg:
                    type_ref_pkgs[pkg] += 1
                elif defpackage_simple_name(fqcn) is not None:
                    defpackage_refs.add(defpackage_simple_name(fqcn))
    field_type_pkgs = collections.Counter()
    for field in declared_fields:
        field_fqcn = descriptor_to_fqcn(field["type_desc"])
        pkg = api_package(field_fqcn)
        if pkg:
            field_type_pkgs[pkg] += 1
        elif defpackage_simple_name(field_fqcn) is not None:
            defpackage_refs.add(defpackage_simple_name(field_fqcn))
    # Supertypes are neighbour edges too (DEX side, canonicalised).
    for supertype in [cls["superclass"]] + list(cls["interfaces"]):
        simple = defpackage_simple_name(supertype or "")
        if simple is not None:
            defpackage_refs.add(simple)
    declared_vocab = collections.Counter(
        m["name"] for m in declared_methods
        if len(m["name"]) >= 3
        and not OBFUSCATED_NAME_RE.match(m["name"]))
    annotations = dex.class_annotations(cls)
    annotation_types = sorted({
        descriptor_to_fqcn(a["type_desc"]) for a in annotations
        if a.get("type_desc")})
    flags = access_names(cls["access_flags"])
    shape_flags = []
    if "interface" in flags:
        shape_flags.append("interface")
    if "annotation" in flags:
        shape_flags.append("annotation_type")
    if "enum" in flags:
        shape_flags.append("enum")
    if "abstract" in flags:
        shape_flags.append("abstract")
    if "synthetic" in flags:
        shape_flags.append("synthetic")
    if len(declared_methods) <= 2 and len(declared_fields) <= 2:
        shape_flags.append("tiny")
    if not declared_methods and declared_fields:
        shape_flags.append("field_holder")
    if any(m["name"] == "<clinit>" for m in declared_methods):
        shape_flags.append("has_clinit")
    if any("native" in access_names(m["access_flags"])
           for m in declared_methods):
        shape_flags.append("has_native_method")
    superclass = cls["superclass"]
    return {
        # fqcn is canonical jadx form (defpackage.a9); dex_name is
        # the raw DEX default-package name (a9, descriptor La9;).
        "fqcn": jadx_fqcn(cls["fqcn"]),
        "dex_name": dex_fqcn(cls["fqcn"]),
        "dex_descriptor": cls.get("descriptor"),
        "dex": cls["dex"],
        "access_flags": flags,
        "superclass": jadx_fqcn(superclass) if superclass else None,
        "interfaces": [jadx_fqcn(i) for i in cls["interfaces"][:16]],
        "declared_methods": len(declared_methods),
        "declared_direct_methods": len(data["direct_methods"]),
        "declared_virtual_methods": len(data["virtual_methods"]),
        "declared_fields": len(declared_fields),
        "declared_static_fields": len(data["static_fields"]),
        "methods_with_code": methods_with_code,
        "methods_walked_complete": methods_walked_complete,
        "instructions_walked": insns_total,
        "declared_method_vocab": capped(declared_vocab, 24),
        "invoked_method_vocab": capped(invoked_vocab, 24),
        "invoke_owner_packages": capped(invoke_owner_pkgs, 16),
        "field_owner_packages": capped(field_owner_pkgs, 12),
        "type_ref_packages": capped(type_ref_pkgs, 12),
        "field_type_packages": capped(field_type_pkgs, 12),
        "string_categories": capped(string_cats, 16),
        "string_length_buckets": dict(string_len_buckets),
        "annotation_types": annotation_types[:16],
        "shape_flags": shape_flags,
        "_defpackage_refs": sorted(defpackage_refs),
        "_api_packages_all": sorted(
            set(invoke_owner_pkgs) | set(field_owner_pkgs)
            | set(type_ref_pkgs) | set(field_type_pkgs)),
    }


# --------------------------------------------------------------------------
# Leg 1: reproduce round-4 clustering, fingerprint + cluster the 66
# --------------------------------------------------------------------------

def reproduce_round4(jadx_dir):
    """Identical inputs/rules to deep4_static.clustering_v3_leg, but
    per-class predictions are kept (round 4 emitted aggregates only).
    Returns (summary, context) or (summary, None) when degraded."""
    scan, scan_error = d3s.scan_sources(jadx_dir)
    if scan_error:
        return {"status": "jadx_sources_missing", "error": scan_error}, None
    v2_section, assignments = d3s.clustering_v2(scan)
    asset_basenames = []
    records, _dataf, version_hits, own_error = d4s.scan_sources_own(
        jadx_dir, asset_basenames)
    if own_error:
        return {"status": "own_scan_failed", "error": own_error}, None
    unassigned_names = {name for name, a in assignments.items()
                        if a["subsystem"] == "other"}
    by_name = {}
    for rec in records:
        if rec["package"].startswith("defpackage"):
            by_name.setdefault(rec["name"], rec)
    targets = [by_name[n] for n in sorted(unassigned_names)
               if n in by_name]
    train_docs = []
    label_counts = collections.Counter()
    for rec in records:
        if rec["package"].startswith("defpackage") or not rec["package"]:
            continue
        label = d4s.training_label(rec["package"])
        if label is None:
            continue
        train_docs.append((rec["fqcn"], label, rec["features"]))
        label_counts[label] += 1
    if len(train_docs) < 50 or len(label_counts) < 3:
        return {"status": "insufficient_training_data",
                "training_docs": len(train_docs)}, None
    model = d4s.NaiveBayes().fit(
        [(label, feats) for _fqcn, label, feats in train_docs])
    predictions = {}
    for rec in targets:
        feats = d4s.ablate_name_features(rec["features"])
        label, margin, share, n_feats = model.predict(feats)
        predictions[rec["name"]] = {
            "class": rec["fqcn"], "predicted": label,
            "tier": d4s.v3_tier(margin, share, n_feats),
            "margin": round(margin, 3), "share": round(share, 4),
            "discriminative_features": n_feats,
            "methods": rec["methods"], "fields": rec["fields"],
            "lines": rec["lines"], "size_bytes": rec["size_bytes"],
        }
    by_tier = collections.Counter(p["tier"]
                                  for p in predictions.values())
    assigned_v3 = by_tier.get("v3-high", 0) + by_tier.get("v3-medium", 0)
    total = v2_section["decompiled_defpackage_classes"]
    assigned_total = v2_section["assigned_total"] + assigned_v3
    summary = {
        "status": "ok",
        "total_defpackage": total,
        "v2_assigned": v2_section["assigned_total"],
        "v2_unassigned": v2_section["unassigned_other"],
        "v3_assigned_high_medium": assigned_v3,
        "assigned_total_after_v3": assigned_total,
        "v3_by_tier": dict(by_tier.most_common()),
        "still_unassigned": by_tier.get("still-unassigned", 0),
        "low_candidates": by_tier.get("v3-low-candidate", 0),
        "expected_round4": {
            "total": EXPECTED_TOTAL,
            "assigned": EXPECTED_ASSIGNED_R4,
            "still_unassigned": EXPECTED_STILL_UNASSIGNED,
            "low_candidates_derived": EXPECTED_LOW_CANDIDATES,
            "arithmetic_note": "4272 - 4128 = 144 remaining, of "
                               "which 66 still-unassigned and 78 "
                               "low-candidates (not counted as "
                               "assigned in round 4)",
        },
        "matches_round4_headline": (
            total == EXPECTED_TOTAL
            and assigned_total == EXPECTED_ASSIGNED_R4
            and by_tier.get("still-unassigned", 0)
            == EXPECTED_STILL_UNASSIGNED),
        "training_named_classes": len(train_docs),
        "method": "deep3_sources.clustering_v2 + deep4_static "
                  "naive-Bayes v3 (name-ablated features, identical "
                  "tier rule) on the same jadx tree",
    }
    context = {
        "scan": scan, "assignments": assignments, "records": records,
        "version_hits": version_hits, "predictions": predictions,
        "by_name": by_name,
    }
    return summary, context


def neighbour_votes(context, dex_refs_by_name):
    """Labelled-neighbour vote per defpackage class: v2 assignments
    (tier-weighted) + v3 predictions of neighbours, over jadx ref
    edges (both directions) + DEX defpackage type refs."""
    scan = context["scan"]
    assignments = context["assignments"]
    predictions = context["predictions"]
    v2_weight = {"high": 1.0, "medium": 0.9, "propagated": 0.75,
                 "low": 0.6, "unassigned": 0.0}
    v3_weight = {"v3-high": 0.9, "v3-medium": 0.8,
                 "v3-low-candidate": 0.4, "still-unassigned": 0.0}

    def neighbour_label(name):
        assignment = assignments.get(name) or {}
        if assignment.get("subsystem") not in (None, "other"):
            return assignment["subsystem"], \
                v2_weight.get(assignment.get("tier"), 0.5)
        prediction = predictions.get(name)
        if prediction and v3_weight.get(prediction["tier"], 0) > 0:
            return prediction["predicted"], v3_weight[prediction["tier"]]
        return None, 0.0

    adjacency = collections.defaultdict(dict)
    for name, rec in scan.defpackage.items():
        for target, weight in (rec.get("refs") or {}).items():
            if target == name:
                continue
            if weight > adjacency[name].get(target, 0):
                adjacency[name][target] = weight
            if weight > adjacency[target].get(name, 0):
                adjacency[target][name] = max(
                    adjacency[target].get(name, 0), weight)
    votes = {}
    for name in scan.defpackage:
        counter = collections.Counter()
        labelled = 0
        for neighbour, weight in adjacency.get(name, {}).items():
            label, label_weight = neighbour_label(neighbour)
            if label and label_weight:
                counter[label] += weight * label_weight
                labelled += 1
        for neighbour in dex_refs_by_name.get(name, []):
            if neighbour == name:
                continue
            label, label_weight = neighbour_label(neighbour)
            if label and label_weight:
                counter[label] += 0.7 * label_weight
                labelled += 1
        total = sum(counter.values())
        ranked = counter.most_common()
        votes[name] = {
            "votes": {k: round(v, 3) for k, v in ranked[:6]},
            "total_vote": round(total, 3),
            "labelled_neighbours": labelled,
            "top": ranked[0][0] if ranked else None,
            "top_share": round(ranked[0][1] / total, 4)
            if ranked and total else 0.0,
            "margin": round(ranked[0][1]
                            - (ranked[1][1] if len(ranked) > 1 else 0),
                            3) if ranked else 0.0,
        }
    return votes


def combine_guess(prediction, vote, fingerprint_scores, dex_fp):
    """Combine neighbour vote + NB + fingerprint + DEX anchors into
    a best guess with capped, uncalibrated confidence."""
    points = collections.Counter()
    basis = collections.defaultdict(list)
    if vote and vote["total_vote"] >= 2.0 and vote["top"]:
        points[vote["top"]] += 3.0 * vote["top_share"]
        basis[vote["top"]].append(
            f"neighbour vote share {vote['top_share']} over "
            f"{vote['labelled_neighbours']} labelled neighbours")
    if prediction:
        if prediction["tier"] == "v3-low-candidate":
            points[prediction["predicted"]] += 1.5
            basis[prediction["predicted"]].append(
                "v3 low-candidate prediction")
        elif prediction["share"] >= 0.5:
            points[prediction["predicted"]] += 0.5
            basis[prediction["predicted"]].append(
                "v3 top label despite still-unassigned tier")
    if fingerprint_scores:
        top_sub, top_score = max(fingerprint_scores.items(),
                                 key=lambda kv: kv[1])
        if top_score >= 3:
            points[top_sub] += 1.0
            basis[top_sub].append(
                f"v2 fingerprint score {top_score} (below seed rules)")
    anchor_votes = collections.Counter()
    for pkg in (dex_fp or {}).get("_api_packages_all", []):
        label = d3s.anchor_for(pkg + ".X") or d4s.training_label(pkg)
        if label:
            anchor_votes[label] += 1
    if anchor_votes:
        top_anchor, _count = anchor_votes.most_common(1)[0]
        points[top_anchor] += 1.0
        basis[top_anchor].append(
            "DEX API-package anchor: "
            + ", ".join(sorted(anchor_votes)[:4]))
    if not points:
        return {"best_guess": None, "confidence": "floor",
                "points": {}, "basis": [],
                "counted_assigned": False}
    ranked = points.most_common()
    best, best_points = ranked[0]
    margin = best_points - (ranked[1][1] if len(ranked) > 1 else 0)
    neighbour_share = vote["top_share"] if vote else 0.0
    if best_points >= 3.5 and margin >= 1.5 \
            and neighbour_share >= 0.6 and vote \
            and vote["top"] == best:
        confidence = "v5-medium"
    elif best_points >= 2.0 and margin >= 0.5:
        confidence = "v5-low-candidate"
    else:
        confidence = "floor"
    return {
        "best_guess": best,
        "confidence": confidence,
        "points": {k: round(v, 3) for k, v in ranked[:6]},
        "margin": round(margin, 3),
        "basis": basis[best],
        "counted_assigned": confidence == "v5-medium",
        "calibration": "uncalibrated rule; confidence capped at "
                       "medium; only v5-medium counts as assigned",
    }


def cluster_targets(fingerprints):
    """Jaccard connected-components clustering of the target set
    over fingerprint feature sets. Deterministic."""
    features = {}
    for name, fp in fingerprints.items():
        feats = set()
        for pkg in fp.get("_api_packages_all", []):
            feats.add("api:" + pkg)
        for cat in fp.get("string_categories", {}):
            feats.add("strcat:" + cat)
        for flag in fp.get("shape_flags", []):
            feats.add("shape:" + flag)
        superclass = fp.get("superclass") or ""
        if superclass \
                and defpackage_simple_name(superclass) is None:
            feats.add("super:" + ".".join(
                superclass.split(".")[:3]))
        for vocab in list(fp.get("invoked_method_vocab", {}))[:8]:
            feats.add("call:" + vocab)
        guess = (fp.get("guess") or {}).get("best_guess")
        if guess:
            feats.add("guess:" + guess)
        features[name] = feats
    names = sorted(features)
    parent = {name: name for name in names}

    def find(node):
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    edges = 0
    for i, left in enumerate(names):
        for right in names[i + 1:]:
            union = features[left] | features[right]
            if not union:
                continue
            jaccard = len(features[left] & features[right]) / len(union)
            if jaccard >= 0.34:
                edges += 1
                root_left, root_right = find(left), find(right)
                if root_left != root_right:
                    parent[max(root_left, root_right)] = min(
                        root_left, root_right)
    groups = collections.defaultdict(list)
    for name in names:
        groups[find(name)].append(name)
    clusters = []
    singletons = []
    for root in sorted(groups, key=lambda r: (-len(groups[r]), r)):
        members = sorted(groups[root])
        if len(members) == 1:
            singletons.append(members[0])
            continue
        common = set.intersection(
            *[features[m] for m in members]) if members else set()
        guesses = collections.Counter(
            (fingerprints[m].get("guess") or {}).get("best_guess")
            for m in members)
        clusters.append({
            "size": len(members),
            "members": [fingerprints[m]["fqcn"] for m in members],
            "common_features": sorted(common)[:16],
            "best_guess_distribution": {
                str(k): v for k, v in guesses.most_common()},
        })
    return {
        "method": "Jaccard >= 0.34 over API packages, string "
                  "categories, shape flags, superclass package, "
                  "invoked vocabulary, best guess; connected "
                  "components",
        "edges": edges,
        "clusters": clusters,
        "cluster_count": len(clusters),
        "singleton_count": len(singletons),
        "singletons": [fingerprints[m]["fqcn"] for m in singletons],
    }


def unassigned_leg(apk_path, jadx_dir, dexes, deadline):
    summary, context = reproduce_round4(jadx_dir)
    if context is None:
        # Degraded: DEX-only shape census of defpackage classes; the
        # 66 cannot be identified without the jadx tree.  DEX
        # default-package class_defs are jadx defpackage.* (see
        # descriptor_to_fqcn), so this count is the R8 mass.
        defpackage = [cls for dex in dexes for cls in dex.classes
                      if is_defpackage_package(cls["package"])]
        return {
            "reproduction": summary,
            "verdict": "degraded_no_jadx",
            "dex_defpackage_class_defs": len(defpackage),
            "name_mapping": "DEX default package (La9;) == jadx "
                            "defpackage.a9",
            "note": "the still-unassigned set is defined by the "
                    "round-4 jadx clustering; without the jadx tree "
                    "it cannot be reproduced, so no per-class dump "
                    "is emitted rather than a guessed set",
        }, None
    predictions = context["predictions"]
    still_names = sorted(
        name for name, p in predictions.items()
        if p["tier"] == "still-unassigned")
    low_names = sorted(
        name for name, p in predictions.items()
        if p["tier"] == "v3-low-candidate")
    # DEX class lookup keyed by the jadx simple name.  In raw DEX
    # these classes sit in the default package (descriptor La9;,
    # package ""), which descriptor_to_fqcn canonicalises to
    # defpackage.a9 -- keying on cls["package"] startswith
    # "defpackage" without that mapping matched nothing (round-5
    # first CI: defpackage_class_defs=0, all 66 missing).  Both
    # directions are indexed explicitly: simple name and raw DEX
    # name (dex_fqcn of the jadx name).
    dex_by_name = {}
    duplicate_dex_names = []
    for dex in dexes:
        for cls in dex.classes:
            simple = defpackage_simple_name(cls["fqcn"])
            if simple is None \
                    and not is_defpackage_package(cls["package"]):
                continue
            if simple is None:
                simple = cls["name"]
            if simple in dex_by_name:
                duplicate_dex_names.append(f"defpackage.{simple}")
                continue
            dex_by_name[simple] = (dex, cls)
            dex_by_name.setdefault(dex_fqcn(f"defpackage.{simple}"),
                                   (dex, cls))
    fingerprints = {}
    low_fingerprints = {}
    dex_refs_by_name = {}
    missing_dex = []
    truncated_dex = []

    def fingerprint_names(names, sink):
        for name in names:
            if time.time() >= deadline:
                truncated_dex.append(f"defpackage.{name}")
                continue
            # jadx simple name -> DEX default-package name -> class.
            found = dex_by_name.get(name) \
                or dex_by_name.get(dex_fqcn(f"defpackage.{name}"))
            if found is None:
                missing_dex.append(f"defpackage.{name}")
                continue
            dex, cls = found
            fp = dex_fingerprint(dex, cls)
            dex_refs_by_name[name] = fp["_defpackage_refs"]
            sink[name] = fp

    fingerprint_names(still_names, fingerprints)
    # The 78 v3 low-candidates get the same fingerprint + guess
    # treatment, reported separately and never added to the
    # headline assigned total (round 4 did not count them).
    fingerprint_names(low_names, low_fingerprints)
    # Neighbour votes need DEX refs only for targets; jadx edges
    # cover the rest of the graph.
    votes = neighbour_votes(context, dex_refs_by_name)
    scan = context["scan"]

    def build_rows(names, fps):
        rows = []
        for name in names:
            fp = fps.get(name)
            if fp is None:
                continue
            jadx_rec = scan.defpackage.get(name) or {}
            own_rec = context["by_name"].get(name) or {}
            guess = combine_guess(predictions.get(name),
                                  votes.get(name),
                                  jadx_rec.get("scores") or {}, fp)
            fp["guess"] = guess
            rows.append({
                "class": fp["fqcn"],
                "dex_name": fp["dex_name"],
                "v3_prediction": predictions.get(name),
                "neighbour_vote": votes.get(name),
                "v2_fingerprint_scores": jadx_rec.get("scores") or {},
                "v2_marker_labels": jadx_rec.get("marker_labels")
                or {},
                "jadx_shape": {
                    "imports": (own_rec.get("imports") or [])[:24],
                    "methods": own_rec.get("methods"),
                    "fields": own_rec.get("fields"),
                    "lines": own_rec.get("lines"),
                    "size_bytes": own_rec.get("size_bytes"),
                    "string_categories": own_rec.get(
                        "string_categories"),
                    "supertypes": jadx_rec.get("supertypes") or [],
                    "anchors": jadx_rec.get("anchors") or {},
                },
                "dex_fingerprint": {
                    k: v for k, v in fp.items()
                    if not k.startswith("_") and k != "guess"},
                "guess": guess,
            })
        return rows

    per_class = build_rows(still_names, fingerprints)
    low_per_class = build_rows(low_names, low_fingerprints)
    by_confidence = collections.Counter(
        row["guess"]["confidence"] for row in per_class)
    by_guess = collections.Counter(
        row["guess"]["best_guess"] for row in per_class
        if row["guess"]["best_guess"])
    assigned_v5 = by_confidence.get("v5-medium", 0)
    floor_rows = [row for row in per_class
                  if row["guess"]["confidence"] == "floor"]
    floor_tiny = sum(
        1 for row in floor_rows
        if "tiny" in row["dex_fingerprint"]["shape_flags"])
    clusters = cluster_targets(fingerprints)
    low_by_confidence = collections.Counter(
        row["guess"]["confidence"] for row in low_per_class)
    low_by_guess = collections.Counter(
        row["guess"]["best_guess"] for row in low_per_class
        if row["guess"]["best_guess"])
    out = {
        "reproduction": summary,
        "name_mapping": {
            "rule": "DEX default package (descriptor La9;, package "
                    "'') == jadx defpackage.a9; canonicalised in "
                    "descriptor_to_fqcn, inverted by dex_fqcn",
            "dex_defpackage_class_defs": sum(
                1 for dex in dexes for cls in dex.classes
                if is_defpackage_package(cls["package"])),
            "duplicate_dex_defpackage_names": duplicate_dex_names,
        },
        "still_unassigned_count": len(still_names),
        "low_candidate_count": len(low_names),
        "low_candidate_classes": [f"defpackage.{n}" for n in low_names],
        "per_class_fingerprints": per_class,
        "low_candidate_fingerprints": low_per_class,
        "low_candidate_guess_summary": {
            "by_confidence": dict(low_by_confidence.most_common()),
            "by_best_guess": dict(low_by_guess.most_common()),
            "note": "same fingerprint/guess rule as the 66, "
                    "reported separately; NOT added to "
                    "assigned_total_after_v5 (round 4 did not "
                    "count v3 low-candidates as assigned)",
        },
        "clusters_among_low_candidates": cluster_targets(
            low_fingerprints),
        "missing_from_dex": missing_dex,
        "truncated_by_deadline": truncated_dex,
        "guess_summary": {
            "by_confidence": dict(by_confidence.most_common()),
            "by_best_guess": dict(by_guess.most_common()),
            "assigned_v5_medium": assigned_v5,
            "assigned_total_after_v5": summary["assigned_total_after_v3"]
            + assigned_v5,
            "floor_remaining": len(floor_rows),
            "floor_tiny_classes": floor_tiny,
            "note": "only v5-medium counts as assigned; v5-low "
                    "candidates and floor classes remain unassigned "
                    "in the headline count",
        },
        "clusters_among_still_unassigned": clusters,
        "honest_floor": (
            f"{len(floor_rows)} of {len(per_class)} still-unassigned "
            f"classes stay on the floor ({floor_tiny} of them tiny: "
            "<=2 declared methods and <=2 fields). These are "
            "dominated by R8-synthesised lambdas/bridges/accessors "
            "and constant holders whose shape is subsystem-neutral; "
            "neighbour votes are weak because their labelled "
            "neighbourhood is thin or split. Forcing labels would "
            "manufacture precision."),
        "verdict": ("reproduced_and_fingerprinted"
                    if summary["matches_round4_headline"]
                    else "reproduction_drift_flagged"),
    }
    return out, context


# --------------------------------------------------------------------------
# Leg 2: SBOM exact (class-set fingerprints + version evidence + graph)
# --------------------------------------------------------------------------

def dep_of_package(package):
    """Longest-prefix dependency match (firebase sub-products win
    over firebase_core, media3 over generic androidx, ...)."""
    best = None
    best_len = -1
    for dep, (prefixes, _fragments) in d4s.SBOM_DEPS.items():
        for prefix in prefixes:
            if package == prefix or package.startswith(prefix + "."):
                if len(prefix) > best_len:
                    best, best_len = dep, len(prefix)
    return best


def submodule_group(dep, package):
    prefixes = d4s.SBOM_DEPS[dep][0]
    prefix = max((p for p in prefixes
                  if package == p or package.startswith(p + ".")),
                 key=len, default=package)
    segments = package.split(".")
    keep = min(len(prefix.split(".")) + 1, 4, len(segments))
    return ".".join(segments[:keep])


def class_set_fingerprint(dex, cls, data):
    """Canonical per-class lines for the AAR-matching fingerprint.
    Returns (all_line, api_line)."""
    methods = data["direct_methods"] + data["virtual_methods"]
    fields = data["static_fields"] + data["instance_fields"]

    def method_sig(method):
        proto = method["proto"]
        return (f"{method['name']}({','.join(proto['param_descs'])})"
                f"{proto['return_desc']}")

    def is_api(access):
        return bool(access & 0x0001) or bool(access & 0x0004)

    all_methods = sorted(method_sig(m) for m in methods)
    api_methods = sorted(method_sig(m) for m in methods
                         if is_api(m["access_flags"]))
    all_fields = sorted(f"{f['name']}:{f['type_desc']}" for f in fields)
    api_fields = sorted(f"{f['name']}:{f['type_desc']}" for f in fields
                        if is_api(f["access_flags"]))
    header = (f"{cls['fqcn']}<{cls['superclass']}"
              f"[{','.join(sorted(cls['interfaces']))}]")
    all_line = (header + "|M:" + ";".join(all_methods)
                + "|F:" + ";".join(all_fields))
    api_line = (header + "|M:" + ";".join(api_methods)
                + "|F:" + ";".join(api_fields))
    return all_line, api_line, len(methods), len(api_methods)


# Player split (round-4 finding, re-asserted round 5): the
# ExoPlayerLib/2.8.4 UA marker is Mintegral's bundled ExoPlayer2,
# NOT the app's androidx.media3 player.  deep4_static merges both
# under "media3_exoplayer" (prefixes androidx.media3 +
# com.google.android.exoplayer, UA token exoplayerlib -> media3),
# which made the first round-5 CI claim media3 exact 2.8.4 medium.
# Media3 ships on a 1.x train; a 2.x ExoPlayer version cannot pin
# it.  Everything player-shaped is therefore split here into
# app_media3 vs bundled_exoplayer2 before any exact claim.
BUNDLED_EXOPLAYER2 = "bundled_exoplayer2"


def player_family_of_package(package):
    if package == "androidx.media3" \
            or package.startswith("androidx.media3."):
        return "app_media3"
    if package == "com.google.android.exoplayer2" \
            or package.startswith("com.google.android.exoplayer2.") \
            or package == "com.google.android.exoplayer" \
            or package.startswith("com.google.android.exoplayer."):
        return BUNDLED_EXOPLAYER2
    return None


def player_evidence_family(evidence_row):
    """Which player a media3_exoplayer evidence row belongs to."""
    text = " ".join(str(evidence_row.get(k) or "") for k in
                    ("source", "constant", "kind")).lower()
    if "androidx.media3" in text or "androidx/media3" in text \
            or text.startswith("media3/") or "/media3" in text \
            or "media3-" in text or "media3_" in text:
        return "app_media3"
    if "exoplayer" in text:
        return BUNDLED_EXOPLAYER2
    version = str(evidence_row.get("version") or "")
    major = version.split(".", 1)[0]
    if major.isdigit() and int(major) >= 2:
        # Credited to the merged media3 row but 2.x: ExoPlayer2
        # train, not Media3 (1.x).
        return BUNDLED_EXOPLAYER2
    return "app_media3"


def dex_version_evidence(dexes):
    """DEX-level version evidence: static VERSION string fields,
    kotlin @Metadata mv, SDK-token+version strings."""
    evidence = collections.defaultdict(list)
    metadata_mv = collections.Counter()
    for dex in dexes:
        for cls in dex.classes:
            family = player_family_of_package(cls["package"])
            dep = BUNDLED_EXOPLAYER2 if family == BUNDLED_EXOPLAYER2 \
                else dep_of_package(cls["package"])
            # @Metadata mv (any class; counts only).
            for annotation in dex.class_annotations(cls):
                if annotation["type_desc"] == "Lkotlin/Metadata;":
                    mv = annotation["elements"].get("mv")
                    if isinstance(mv, list) and mv and all(
                            isinstance(v, int) for v in mv):
                        metadata_mv[".".join(str(v) for v in mv)] += 1
            if dep is None:
                continue
            data = dex.class_data(cls)
            values = dex.static_values(cls)
            for field, value in zip(data["static_fields"], values):
                if "VERSION" not in field["name"].upper():
                    continue
                if not (isinstance(value, tuple)
                        and value[0] == "string"
                        and value[1] < len(dex.strings)):
                    continue
                text = dex.strings[value[1]]
                if VERSION_RE.match(text):
                    evidence[dep].append({
                        "kind": "dex-static-version-field",
                        "source": cls["fqcn"],
                        "version": text,
                        "confidence": "high",
                        "constant": field["name"],
                    })
        # SDK token + version in one string-table entry.
        for text in dex.strings:
            if len(text) > 200 or len(text) < 6:
                continue
            lower = text.lower().replace("_", "-")
            for match in d4s.UA_VERSION_RE.finditer(text):
                token = match.group(1).lower()
                dep = d4s.UA_TOKEN_TO_DEP.get(token)
                if dep:
                    # ExoPlayerLib/<2.x> is the bundled ExoPlayer2
                    # UA, never app Media3 evidence.
                    if token in ("exoplayerlib", "exoplayer"):
                        dep = BUNDLED_EXOPLAYER2
                    evidence[dep].append({
                        "kind": "dex-string-version",
                        "source": f"{token}/<version>",
                        "version": match.group(2),
                        "confidence": "medium" if token
                        in ("exoplayerlib", "okhttp") else "low",
                        **({"player_family": BUNDLED_EXOPLAYER2}
                           if dep == BUNDLED_EXOPLAYER2 else {}),
                    })
            for dep, tokens in d4s.SBOM_VERSION_TOKENS.items():
                if not any(token.replace("_", "-") in lower
                           for token in tokens):
                    continue
                for version in d4s._VERSION_IN_TEXT_RE.findall(lower):
                    if VERSION_RE.match(version):
                        target = dep
                        if dep == "media3_exoplayer" \
                                and "media3" not in lower:
                            target = BUNDLED_EXOPLAYER2
                        evidence[target].append({
                            "kind": "dex-string-token-version",
                            "source": "dex string table (token+version)",
                            "version": version,
                            "confidence": "low",
                            **({"player_family": BUNDLED_EXOPLAYER2}
                               if target == BUNDLED_EXOPLAYER2
                               else {}),
                        })
                        break
    # Dedupe per dep.
    deduped = {}
    for dep, rows in evidence.items():
        seen = set()
        unique = []
        for row in rows:
            key = (row["kind"], row["source"], row["version"])
            if key not in seen:
                seen.add(key)
                unique.append(row)
        deduped[dep] = unique[:24]
    return deduped, metadata_mv


def dependency_graph(dexes, deadline):
    """Class-pair reference edges between app / defpackage / named
    SDK buckets, from DEX invoke/field/type refs + supertypes."""
    def bucket(fqcn):
        # fqcn, not package: a DEX default-package class is
        # defpackage.* after canonicalisation, while a primitive
        # array (int[]) also has package "" and must not land in
        # the defpackage bucket.
        if defpackage_simple_name(fqcn) is not None:
            return "defpackage"
        package = package_of(fqcn)
        if not package:
            return "platform_kotlin"
        if package.startswith("app.cricfy"):
            return "app"
        if player_family_of_package(package) == BUNDLED_EXOPLAYER2:
            return BUNDLED_EXOPLAYER2
        dep = dep_of_package(package)
        if dep:
            return dep
        if package.startswith(("android.", "java.", "javax.",
                               "kotlin.", "kotlinx.")):
            return "platform_kotlin"
        return "other_named"

    edges = collections.Counter()
    nodes = collections.Counter()
    for dex in dexes:
        for cls in dex.classes:
            if time.time() >= deadline:
                break
            src = bucket(cls["fqcn"])
            nodes[src] += 1
            targets = set()
            if cls["superclass"]:
                targets.add(bucket(cls["superclass"]))
            for interface in cls["interfaces"]:
                targets.add(bucket(interface))
            data = dex.class_data(cls)
            for method in data["direct_methods"] \
                    + data["virtual_methods"]:
                if not method["code_off"]:
                    continue
                refs, _walked, _complete = code_refs(
                    dex, method["code_off"], insn_cap=50000)
                for idx in refs["methods"]:
                    if idx < len(dex.methods):
                        owner = descriptor_to_fqcn(
                            dex.methods[idx]["owner_desc"])
                        targets.add(bucket(owner))
                for idx in refs["fields"]:
                    if idx < len(dex.fields):
                        owner = descriptor_to_fqcn(
                            dex.fields[idx]["owner_desc"])
                        targets.add(bucket(owner))
                for idx in refs["types"]:
                    if idx < len(dex.types):
                        fqcn = descriptor_to_fqcn(dex.types[idx])
                        targets.add(bucket(fqcn))
            for target in targets:
                if target != src:
                    edges[(src, target)] += 1
    return {
        "nodes": [{"id": node, "class_defs": count}
                  for node, count in sorted(nodes.items())],
        "edges": [{"from": src, "to": dst, "referencing_classes": count}
                  for (src, dst), count in sorted(
                      edges.items(), key=lambda kv: -kv[1])][:MAX_LIST],
        "method": "one edge count per (source class, target bucket) "
                  "pair over invoke/field/type refs + supertypes/"
                  "interfaces; self-bucket edges excluded",
    }


def sbom_leg(apk_path, jadx_dir, dexes, context, deadline):
    records = context["records"] if context else []
    version_hits = context["version_hits"] if context else []
    manifest = d4s.manifest_from_jadx_dir(jadx_dir)
    if "error" in manifest:
        axml = d4s.manifest_from_apk(apk_path)
        if "error" not in axml:
            manifest = axml
    round4 = d4s.sbom_leg(apk_path, records, version_hits,
                          manifest=manifest, jadx_dir=jadx_dir)
    round4_rows = {row["dependency"]: row
                   for row in round4.get("table", [])}
    dex_evidence, metadata_mv = dex_version_evidence(dexes)

    # Class-set fingerprints per dep + submodule group.  Player
    # classes are split first: bundled ExoPlayer2 classes
    # (com.google.android.exoplayer{,2}.*) never enter the app
    # Media3 fingerprint, and vice versa.
    dep_classes = collections.defaultdict(list)
    group_classes = collections.defaultdict(list)
    player_class_counts = collections.Counter()
    for dex in dexes:
        for cls in dex.classes:
            family = player_family_of_package(cls["package"])
            if family:
                player_class_counts[family] += 1
            if family == BUNDLED_EXOPLAYER2:
                dep = BUNDLED_EXOPLAYER2
            else:
                dep = dep_of_package(cls["package"])
            if dep is None:
                continue
            data = dex.class_data(cls)
            all_line, api_line, n_methods, n_api = \
                class_set_fingerprint(dex, cls, data)
            entry = (all_line, api_line, n_methods, n_api)
            dep_classes[dep].append(entry)
            if dep in d4s.SBOM_DEPS:
                group_classes[(dep, submodule_group(
                    dep, cls["package"]))].append(entry)

    def fingerprint_of(entries):
        if not entries:
            return None
        all_text = "\n".join(sorted(e[0] for e in entries))
        api_text = "\n".join(sorted(e[1] for e in entries))
        return {
            "class_count": len(entries),
            "method_count": sum(e[2] for e in entries),
            "api_method_count": sum(e[3] for e in entries),
            "class_set_hash_prefix16": digest_prefix(all_text),
            "api_surface_hash_prefix16": digest_prefix(api_text),
            "note": "canonical hash over named classes, supertypes, "
                    "declared method signatures and field types; "
                    "the value a Maven/AAR class-hash comparison "
                    "would match (no AAR download in this leg, so "
                    "no version is claimed from the hash alone)",
        }

    rank = {"high": 3, "medium": 2, "low": 1}
    rows = []
    for dep in d4s.SBOM_DEPS:
        base = round4_rows.get(dep) or {}
        evidence = list(base.get("evidence") or [])
        seen = {(e.get("kind"), e.get("source"), e.get("version"))
                for e in evidence}
        for row in dex_evidence.get(dep, []):
            key = (row["kind"], row["source"], row["version"])
            if key not in seen:
                evidence.append(row)
                seen.add(key)
        bundled_evidence = []
        if dep == "media3_exoplayer":
            # deep4's merged row credits ExoPlayerLib/2.8.4 (and
            # any exoplayer-token evidence) to media3; move every
            # bundled-ExoPlayer2 row out before versions/exact are
            # computed, so it cannot pin the app player.
            app_evidence = []
            for ev in evidence:
                if player_evidence_family(ev) == BUNDLED_EXOPLAYER2:
                    bundled_evidence.append(
                        {**ev, "player_family": BUNDLED_EXOPLAYER2})
                else:
                    app_evidence.append(
                        {**ev, "player_family": "app_media3"})
            evidence = app_evidence
            bundled_seen = {(e.get("kind"), e.get("source"),
                             e.get("version"))
                            for e in bundled_evidence}
            for row in dex_evidence.get(BUNDLED_EXOPLAYER2, []):
                key = (row["kind"], row["source"], row["version"])
                if key not in bundled_seen:
                    bundled_evidence.append(row)
                    bundled_seen.add(key)
        versions = {}
        for ev in evidence:
            version = ev.get("version")
            confidence = ev.get("confidence")
            if version and confidence in rank:
                versions[version] = max(versions.get(version, 0),
                                        rank[confidence])
        present = bool(base.get("present") or dep_classes.get(dep)
                       or evidence)
        if dep == "media3_exoplayer":
            # App-Media3 presence needs app-side proof: named
            # androidx.media3 classes (DEX or jadx), app evidence,
            # or an androidx.media3 presence source.  Bundled
            # ExoPlayer2 evidence alone does not make it present.
            jadx_media3 = sum(
                count for pkg, count
                in (base.get("package_classes") or {}).items()
                if player_family_of_package(pkg) == "app_media3")
            present = bool(
                player_class_counts.get("app_media3") or jadx_media3
                or evidence
                or "androidx.media3" in str(
                    base.get("presence_sources") or []))
        if versions:
            best_rank = max(versions.values())
            best = sorted(v for v, r in versions.items()
                          if r == best_rank)
            confidence = {3: "high", 2: "medium", 1: "low"}[best_rank]
            if len(best) > 1:
                confidence = "conflicting"
                exact = None
            elif best_rank >= 2:
                exact = best[0]
            else:
                exact = None      # low evidence: candidate, not exact
        else:
            exact, confidence, best = None, "unknown", []
        if not present:
            confidence = "absent"
        groups = {}
        for (group_dep, group), entries in sorted(group_classes.items()):
            if group_dep == dep and len(entries) >= 3:
                groups[group] = fingerprint_of(entries)
        player_extra = {}
        if dep == "media3_exoplayer":
            bundled_versions = {}
            for ev in bundled_evidence:
                version = ev.get("version")
                conf = ev.get("confidence")
                if version and conf in rank:
                    bundled_versions[version] = max(
                        bundled_versions.get(version, 0), rank[conf])
            bundled_best = []
            bundled_exact = None
            bundled_confidence = "unknown"
            if bundled_versions:
                top = max(bundled_versions.values())
                bundled_best = sorted(
                    v for v, r in bundled_versions.items() if r == top)
                bundled_confidence = {3: "high", 2: "medium",
                                      1: "low"}[top]
                if len(bundled_best) == 1 and top >= 2:
                    bundled_exact = bundled_best[0]
                elif len(bundled_best) > 1:
                    bundled_confidence = "conflicting"
            player_extra = {
                "label": "androidx.media3 (app player)",
                "player_family": "app_media3",
                "player_class_counts": {
                    "app_media3_named_dex_classes":
                        player_class_counts.get("app_media3", 0),
                    "bundled_exoplayer2_named_dex_classes":
                        player_class_counts.get(BUNDLED_EXOPLAYER2, 0),
                    "note": "named class_defs only; obfuscated "
                            "bundled-player mass sits in defpackage "
                            "and is not counted here",
                },
                "bundled_exoplayer2": {
                    "label": "bundled ExoPlayer2 (ads SDK player, "
                             "round-4: Mintegral-bundled) -- not "
                             "app Media3",
                    "present": bool(bundled_evidence
                                    or player_class_counts.get(
                                        BUNDLED_EXOPLAYER2)),
                    "exact_version": bundled_exact,
                    "confidence": bundled_confidence,
                    "version_candidates": sorted(bundled_versions),
                    "best_evidence_versions": bundled_best,
                    "fingerprint": fingerprint_of(
                        dep_classes.get(BUNDLED_EXOPLAYER2) or []),
                    "evidence": bundled_evidence[:20],
                    "attribution": "round-4 finding: 2.8.4 is "
                                   "Mintegral's bundled ExoPlayer2; "
                                   "attribution is inherited, the "
                                   "version marker is re-derived "
                                   "here, and neither pins "
                                   "androidx.media3",
                },
            }
        rows.append({
            "dependency": dep,
            "present": present,
            "exact_version": exact,
            "confidence": confidence,
            "version_candidates": sorted(versions),
            "best_evidence_versions": best,
            "package_classes": base.get("package_classes") or {},
            "presence_sources": base.get("presence_sources") or [],
            "fingerprint": fingerprint_of(dep_classes.get(dep) or []),
            "submodule_fingerprints": groups,
            "evidence": evidence[:20],
            "constraint": None,
            **player_extra,
        })
    by_dep = {row["dependency"]: row for row in rows}

    # Narrowed constraints only where a mechanism supports one.
    media3 = by_dep.get("media3_exoplayer") or {}
    bundled = media3.get("bundled_exoplayer2") or {}
    if media3.get("present"):
        if media3.get("exact_version"):
            media3["constraint"] = (
                "app player only: all androidx.media3 modules ship "
                "on one 1.x release train; submodule fingerprints "
                "above are the same version "
                f"{media3['exact_version']} by co-versioning "
                "(inference, labelled). Bundled ExoPlayer2 "
                f"({bundled.get('exact_version')}, "
                f"{bundled.get('confidence')}) is a separate ads-SDK "
                "player and does not pin this version")
        else:
            media3["constraint"] = (
                "app androidx.media3 present but version NOT "
                "pinned: no app-side in-APK marker pins the 1.x "
                "release-train version; submodule class-set "
                "fingerprints are recorded for AAR matching, "
                "which is the remaining exact route. The "
                f"{bundled.get('exact_version')} ExoPlayerLib "
                "marker belongs to the bundled ExoPlayer2 "
                "(round-4: Mintegral-bundled), not to app Media3, "
                "and is excluded from this row's exact version")
    elif bundled.get("present"):
        media3["constraint"] = (
            "no app androidx.media3 proof; only the bundled "
            "ExoPlayer2 marker is present (see "
            "bundled_exoplayer2), which must not be read as app "
            "Media3 presence or version")
    kotlin_row = by_dep.get("kotlin_stdlib") or {}
    if metadata_mv:
        top_mv = metadata_mv.most_common(1)[0][0]
        kotlin_row["constraint"] = (
            f"@Metadata mv {top_mv} is the dominant compiled-with "
            "metadata version (floor for the stdlib, not the "
            "stdlib version itself); exact stdlib version only "
            "from a .version/pom/BuildConfig marker")
    for dep in ("firebase_core", "firebase_analytics",
                "firebase_crashlytics", "firebase_messaging",
                "firebase_remote_config"):
        row = by_dep.get(dep) or {}
        if row.get("present") and not row.get("exact_version"):
            row["constraint"] = (
                "Firebase products are BoM-aligned but versioned "
                "per product; a sibling product's version does not "
                "pin this one")
    okhttp = by_dep.get("okhttp") or {}
    retrofit = by_dep.get("retrofit") or {}
    mintegral = by_dep.get("mintegral") or {}
    if okhttp.get("present"):
        okhttp["constraint"] = (
            "round-4 finding: OkHttp is consistent with a "
            "Mintegral-bundled copy (Mintegral present, Retrofit "
            f"{'present' if retrofit.get('present') else 'absent'}); "
            "bundling is not proven by class presence alone, and "
            "the UA-string version is graded medium, not high")
    admaven = by_dep.get("admaven") or {}
    admob = by_dep.get("play_services_ads_admob") or {}
    graph = dependency_graph(dexes, deadline)
    return {
        "table": rows,
        "exact_versions": {row["dependency"]: row["exact_version"]
                           for row in rows if row["exact_version"]},
        "present_unknown_version": [
            row["dependency"] for row in rows
            if row["present"] and not row["exact_version"]],
        "absent": [row["dependency"] for row in rows
                   if not row["present"]],
        "kotlin_metadata_mv_counts": capped(metadata_mv, 12),
        "round4_sbom_summary": {
            "version_files_total": round4.get("version_files_total"),
            "maven_pom_properties_total": round4.get(
                "maven_pom_properties_total"),
            "meta_inf_services_total": round4.get(
                "meta_inf_services_total"),
            "kotlin_module_files_total": round4.get(
                "kotlin_module_files_total"),
            "known_versions_round4": round4.get("known_versions"),
        },
        "player_split": {
            "app_media3": {
                "present": bool(media3.get("present")),
                "exact_version": media3.get("exact_version"),
                "confidence": media3.get("confidence"),
                "named_dex_classes": player_class_counts.get(
                    "app_media3", 0),
            },
            "bundled_exoplayer2": {
                "present": bool(bundled.get("present")),
                "exact_version": bundled.get("exact_version"),
                "confidence": bundled.get("confidence"),
                "named_dex_classes": player_class_counts.get(
                    BUNDLED_EXOPLAYER2, 0),
                "attribution": "ads-SDK bundled player "
                               "(round-4: Mintegral); not app "
                               "Media3",
            },
        },
        "special_verdicts": {
            "admaven": ("present" if admaven.get("present")
                        else "absent"),
            "admob_play_services_ads": (
                "present" if admob.get("present")
                else "absent (dead: no classes, meta-data, "
                     "components, or string markers)"),
            "mintegral": ("present" if mintegral.get("present")
                          else "absent"),
            "app_media3": (
                f"present, exact {media3.get('exact_version')} "
                f"({media3.get('confidence')})"
                if media3.get("exact_version") else
                "present, version unpinned"
                if media3.get("present") else "absent/unproven"),
            "bundled_exoplayer2": (
                f"present, exact {bundled.get('exact_version')} "
                f"({bundled.get('confidence')}); Mintegral-bundled "
                "per round 4, not app Media3"
                if bundled.get("present") else "absent"),
        },
        "dependency_graph": graph,
        "method": "deep4_static.sbom_leg evidence (version files, "
                  "pom.properties, BuildConfig/named constants, UA "
                  "shapes, manifest/services presence) merged with "
                  "DEX static VERSION fields (high), DEX "
                  "token+version strings (low/medium), and "
                  "@Metadata mv counts; exact version claimed only "
                  "for unique high/medium evidence; class-set "
                  "fingerprints recorded for AAR matching but "
                  "never used alone to claim a version; player "
                  "evidence/classes split app androidx.media3 vs "
                  "bundled ExoPlayer2 before any exact claim "
                  "(ExoPlayerLib 2.x never pins Media3)",
        "verdict": "sbom_exact_where_pinned",
    }


# --------------------------------------------------------------------------
# Markdown + main
# --------------------------------------------------------------------------

def render_md(doc):
    sections = doc.get("sections") or {}
    unassigned = sections.get("unassigned66") or {}
    repro = unassigned.get("reproduction") or {}
    guess = unassigned.get("guess_summary") or {}
    sbom = sections.get("sbom_exact") or {}
    lines = [
        "# Cricfy RE round 5 -- slice C (66 unassigned + SBOM exact)",
        "",
        f"- APK gate: `{doc.get('apk_gate')}`",
        f"- Reproduction: total {repro.get('total_defpackage')}, "
        f"assigned after v3 {repro.get('assigned_total_after_v3')}, "
        f"still-unassigned {repro.get('still_unassigned')}, "
        f"low-candidates {repro.get('low_candidates')}, matches "
        f"round-4 headline: {repro.get('matches_round4_headline')}",
        f"- Guess summary: {guess}",
        f"- Honest floor: {unassigned.get('honest_floor')}",
        "",
        "## SBOM exact",
        "",
        "| dependency | present | exact version | confidence | "
        "classes | fingerprint |",
        "|---|---|---|---|---|---|",
    ]
    for row in sbom.get("table", []):
        fp = row.get("fingerprint") or {}
        label = row.get("label") or row["dependency"]
        lines.append(
            f"| {label} | {row['present']} | "
            f"{row['exact_version']} | {row['confidence']} | "
            f"{fp.get('class_count')} | "
            f"`{fp.get('class_set_hash_prefix16')}` |")
        bundled = row.get("bundled_exoplayer2") or {}
        if bundled:
            bfp = bundled.get("fingerprint") or {}
            lines.append(
                f"| {bundled.get('label')} | "
                f"{bundled.get('present')} | "
                f"{bundled.get('exact_version')} | "
                f"{bundled.get('confidence')} | "
                f"{bfp.get('class_count')} | "
                f"`{bfp.get('class_set_hash_prefix16')}` |")
    lines += [
        "",
        f"- Player split: {sbom.get('player_split')}",
        f"- Special verdicts: {sbom.get('special_verdicts')}",
        f"- Kotlin @Metadata mv: {sbom.get('kotlin_metadata_mv_counts')}",
        "",
        "## Boundary",
        "",
        "Shape only: string values never emitted (categories "
        "only); exact versions only where evidence pins them; "
        "class-set fingerprints are for future AAR matching and "
        "claim no version alone.",
        "",
        f"- Residual scan: `{doc.get('residual_scan')}`",
        f"- Section errors: {doc.get('section_errors')}",
        "",
    ]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", required=True,
                        help="hash-gated v7.5 APK")
    parser.add_argument("--jadx-dir", default="out/jadx")
    parser.add_argument("--out-dir", default="out")
    parser.add_argument("--deadline-seconds", type=int, default=900)
    args = parser.parse_args(argv)
    deadline = time.time() + max(30, min(args.deadline_seconds, 3600))

    apk_path = Path(args.apk)
    try:
        blob = apk_path.read_bytes()
    except OSError as exc:
        print(f"::error::cluster5: APK unreadable: {exc}",
              file=sys.stderr)
        return 2
    actual_sha = hashlib.sha256(blob).hexdigest()
    if len(blob) != APK_EXPECTED_SIZE \
            or actual_sha != APK_EXPECTED_SHA256:
        print(f"::error::cluster5: APK hash gate failed (size "
              f"{len(blob)} vs {APK_EXPECTED_SIZE}, sha256 prefix "
              f"{actual_sha[:16]})", file=sys.stderr)
        return 2

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    jadx_dir = Path(args.jadx_dir)

    dexes = []
    dex_summary = []
    with zipfile.ZipFile(apk_path) as zf:
        for info in sorted(zf.infolist(), key=lambda i: i.filename):
            if re.fullmatch(r"classes\d*\.dex", info.filename):
                dex = Dex(info.filename, zf.read(info.filename))
                dexes.append(dex)
                dex_summary.append({
                    "name": dex.name, "error": dex.error,
                    "strings": len(dex.strings),
                    "types": len(dex.types),
                    "methods": len(dex.methods),
                    "fields": len(dex.fields),
                    "class_defs": len(dex.classes),
                    # DEX default-package class_defs, canonicalised
                    # to jadx defpackage.* (was 0 before the mapping
                    # fix: raw DEX package is "").
                    "defpackage_class_defs": sum(
                        1 for c in dex.classes
                        if is_defpackage_package(c["package"])),
                    "default_package_class_defs": sum(
                        1 for c in dex.classes
                        if is_dex_default_package_fqcn(
                            dex_fqcn(c["fqcn"]))),
                })

    sections = {"dex_inventory": dex_summary}
    holder = {}

    def do_unassigned():
        out, context = unassigned_leg(apk_path, jadx_dir, dexes,
                                      deadline)
        holder["context"] = context
        return out

    run_section("unassigned66", do_unassigned, sections)
    run_section(
        "sbom_exact",
        lambda: sbom_leg(apk_path, jadx_dir, dexes,
                         holder.get("context"), deadline),
        sections)

    doc = {
        "tool": "cluster5.py",
        "round": 5,
        "slice": "C (66 unassigned + SBOM exact)",
        "apk_gate": "pass",
        "apk_size_bytes": len(blob),
        "apk_sha256_prefix16": actual_sha[:16],
        "boundary": "shape only; string categories, never values; "
                    "exact versions only where pinned",
        "sections": sections,
        "section_errors": sorted(
            name for name, sec in sections.items()
            if isinstance(sec, dict) and "error" in sec),
    }
    doc = redact4.redact_obj(doc)
    # Four-part version strings look like IPv4 to the redactor;
    # restore validated version fields (round-4 pattern).
    raw_sbom = sections.get("sbom_exact") or {}
    doc_sbom = doc.get("sections", {}).get("sbom_exact") or {}
    for raw_row, doc_row in zip(raw_sbom.get("table", []),
                                doc_sbom.get("table", [])):
        for field in ("exact_version", "version_candidates",
                      "best_evidence_versions"):
            value = raw_row.get(field)
            values = value if isinstance(value, list) else [value]
            if all(v is None or VERSION_RE.match(str(v))
                   for v in values):
                doc_row[field] = value
        for raw_ev, doc_ev in zip(raw_row.get("evidence", []),
                                  doc_row.get("evidence", [])):
            if VERSION_RE.match(str(raw_ev.get("version") or "")):
                doc_ev["version"] = raw_ev["version"]
        raw_bundled = raw_row.get("bundled_exoplayer2") or {}
        doc_bundled = doc_row.get("bundled_exoplayer2") or {}
        for field in ("exact_version", "version_candidates",
                      "best_evidence_versions"):
            value = raw_bundled.get(field)
            values = value if isinstance(value, list) else [value]
            if doc_bundled and all(
                    v is None or VERSION_RE.match(str(v))
                    for v in values):
                doc_bundled[field] = value
        for raw_ev, doc_ev in zip(raw_bundled.get("evidence", []),
                                  doc_bundled.get("evidence", [])):
            if VERSION_RE.match(str(raw_ev.get("version") or "")):
                doc_ev["version"] = raw_ev["version"]
    raw_split = raw_sbom.get("player_split") or {}
    doc_split = doc_sbom.get("player_split") or {}
    for family in ("app_media3", "bundled_exoplayer2"):
        raw_version = (raw_split.get(family) or {}).get(
            "exact_version")
        if family in doc_split and (
                raw_version is None
                or VERSION_RE.match(str(raw_version))):
            doc_split[family]["exact_version"] = raw_version
    if isinstance(raw_sbom.get("exact_versions"), dict) \
            and all(VERSION_RE.match(str(v))
                    for v in raw_sbom["exact_versions"].values()):
        doc_sbom["exact_versions"] = raw_sbom["exact_versions"]
    doc["residual_scan"] = redact4.residual_scan(doc)
    json_text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    md_text = render_md(doc)
    final_scan = redact4.residual_scan(json_text + md_text)
    if final_scan != doc["residual_scan"]:
        doc["residual_scan"] = final_scan
        json_text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
        md_text = render_md(doc)
    (out_dir / "cluster5.json").write_text(json_text, encoding="utf-8")
    (out_dir / "cluster5.md").write_text(md_text, encoding="utf-8")
    unassigned = sections.get("unassigned66") or {}
    print(f"cluster5: wrote {out_dir / 'cluster5.json'} + "
          f"{out_dir / 'cluster5.md'} "
          f"(still_unassigned={unassigned.get('still_unassigned_count')}, "
          f"sbom_exact={len((sections.get('sbom_exact') or {}).get('exact_versions') or {})}, "
          f"residual_total={doc['residual_scan'].get('total')}, "
          f"section_errors={doc['section_errors']})", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
