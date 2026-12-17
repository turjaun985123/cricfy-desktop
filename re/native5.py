#!/usr/bin/env python3
"""Deep RE round 5 (native emulation shape), slice C. CI only.

Synthetic-input emulation of the disguised verifier in
libdatastore_profile.so (arm64-v8a), plus a capstone CFG/function-call
census that runs whether or not emulation is feasible.

What this script does, in order:

  1. Hash gate: the APK must match the pinned size + SHA-256 exactly.
     This is the ONLY nonzero exit; every other failure is recorded
     as evidence and the script still exits 0.
  2. Extract lib/arm64-v8a/libdatastore_profile.so from the gated APK
     (in memory only; never written to the out dir/artifact).
  3. Re-derive every offset in-script from ELF structure: program
     headers, sections, .dynsym (with st_value), .dynamic, RELA
     relocations (incl. .rela.plt order for PLT stub naming), .rodata
     strings, and a JNINativeMethod table scan over non-executable
     segments (the round-4 Ghidra approach, re-implemented on raw
     bytes). No function offset is hardcoded; the round-3/4 knowns
     (JNI d()->byte[], e()->int, f(byte[],String,String,int)->boolean,
     22 arm64 functions, internal SHA-256, 5 libc imports) are treated
     as expectations to check observation against, never as inputs.
  4. Capstone disassembly census (symbolic summary): recursive
     function discovery from JNI entries / JNI_OnLoad / .init_array /
     BL targets, per-function instruction/branch/call shape, ADRP
     xref classification (string category, SHA-256 K/IV table, GOT
     import, writable global), JNIEnv vtable-slot load candidates,
     and a scored SHA-256-core candidate ranking. This leg is the
     fallback verdict when Unicorn is unavailable or emulation is
     infeasible, and it runs regardless.
  5. Unicorn emulation with SYNTHETIC inputs only, behind a fake
     JNIEnv/JavaVM implemented in Python: lifecycle is
     .init_array -> JNI_OnLoad (RegisterNatives capture cross-checks
     the static table scan) -> one registered entry per fresh
     instance. Recorded shape only: input/output LENGTH contract,
     boolean/int return shape for a fixed small synthetic matrix,
     JNI-slot and internal-call phase sequence, global-write counts,
     instruction counts, and determinism (same synthetic input in a
     fresh instance -> same output length/shape; output bytes are
     compared in memory and never emitted, hashed, or fed back into
     another entry). No adaptive search: the input matrix is fixed
     in advance and no input is generated to satisfy any check.

BOUNDARY: shape only. No bypass, patch, or key/expected-value
extraction. d() output bytes never leave memory (length + equality
booleans only) and are never passed to f(). No real app data exists
in CI and none is used. Every output byte passes re/redact4.py
redaction plus a residual scan; digests are truncated to 16 hex
chars before output so they survive the >=32-hex redaction rule as
evidence prefixes, not as usable values.

Pinned emulation dependencies (coordinator adds to the workflow;
recorded in the output JSON):
    unicorn==2.0.1.post1
    capstone==5.0.3
Both are optional at runtime: missing capstone degrades to the
ELF/table/string census; missing unicorn degrades to the symbolic
summary verdict. Robust timeouts throughout: an overall deadline,
a per-run instruction cap, and a per-run wall-clock cap inside
emu_start. Stdlib + optional unicorn/capstone. No local runs: CI
is the judge.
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

try:
    import redact4
except Exception:  # pragma: no cover - redact4 ships beside this file
    redact4 = None

APK_EXPECTED_SIZE = 20168036
APK_EXPECTED_SHA256 = (
    "43293f09dcd1a7090b9469305f90b46944fffaf440329c1b9e7876698b31b8ba")
PROFILE_LIB = "libdatastore_profile.so"
UNICORN_PIN = "unicorn==2.0.1.post1"
CAPSTONE_PIN = "capstone==5.0.3"
MAX_LIST = 200

# Round-3/4 knowns: expectations to check, never inputs.
EXPECTED_JNI = {
    "d": "()[B",
    "e": "()I",
    "f": "([BLjava/lang/String;Ljava/lang/String;I)Z",
}
EXPECTED_FUNCTION_COUNT_ARM64 = 22
EXPECTED_IMPORT_COUNT = 5

# Emulation address layout (all synthetic; load bias keeps the image
# away from the null page and from every scratch region).
BIAS = 0x40000000
HEAP_BASE = 0x50000000
HEAP_SIZE = 0x400000
OBJ_BASE = 0x54000000          # fake JNI object handles (never mapped)
ENV_BASE = 0x60000000          # JNIEnv + vtable, JavaVM + vtable
STUB_BASE = 0x70000000         # JNI-slot + import stubs (ret sled)
STUB_STRIDE = 16
SENTINEL = 0x71000000          # return-address sentinel (never mapped)
STACK_BASE = 0x72000000
STACK_SIZE = 0x100000

JNI_SIGNATURE_RE = re.compile(
    r"^\([A-Za-z0-9/;$\[\]]{0,200}\)[A-Za-z0-9/;$\[\]]{1,64}$")
METHOD_NAME_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]{0,63}$")
IDENT_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]{0,127}$")
LIB_NAME_RE = re.compile(r"^lib[\w.\-]+\.so(\.\d+)*$")
SECTION_NAME_RE = re.compile(r"^\.?[A-Za-z0-9_][A-Za-z0-9_.\-]{0,63}$")

# JNIEnv vtable indices (jni.h JNINativeInterface). Only indices this
# script implements or classifies are listed; the rest dispatch to a
# generic recorded stub.
JNI_SLOTS = {
    4: "GetVersion", 6: "FindClass", 13: "Throw", 14: "ThrowNew",
    15: "ExceptionOccurred", 16: "ExceptionDescribe",
    17: "ExceptionClear", 18: "FatalError", 19: "PushLocalFrame",
    20: "PopLocalFrame", 21: "NewGlobalRef", 22: "DeleteGlobalRef",
    23: "DeleteLocalRef", 24: "IsSameObject", 25: "NewLocalRef",
    26: "EnsureLocalCapacity", 27: "AllocObject", 28: "NewObject",
    31: "GetObjectClass", 32: "IsInstanceOf", 33: "GetMethodID",
    94: "GetFieldID", 113: "GetStaticMethodID",
    163: "NewString", 164: "GetStringLength", 165: "GetStringChars",
    166: "ReleaseStringChars", 167: "NewStringUTF",
    168: "GetStringUTFLength", 169: "GetStringUTFChars",
    170: "ReleaseStringUTFChars", 171: "GetArrayLength",
    172: "NewObjectArray", 173: "GetObjectArrayElement",
    176: "NewByteArray", 184: "GetByteArrayElements",
    192: "ReleaseByteArrayElements", 200: "GetByteArrayRegion",
    208: "SetByteArrayRegion", 215: "RegisterNatives",
    216: "UnregisterNatives", 217: "MonitorEnter",
    218: "MonitorExit", 219: "GetJavaVM", 220: "GetStringRegion",
    221: "GetStringUTFRegion", 222: "GetPrimitiveArrayCritical",
    223: "ReleasePrimitiveArrayCritical", 224: "GetStringCritical",
    225: "ReleaseStringCritical", 228: "ExceptionCheck",
    229: "NewDirectByteBuffer", 230: "GetDirectBufferAddress",
    231: "GetDirectBufferCapacity",
}
JNI_SLOT_PHASE = {}
for _name in ("GetStringUTFChars", "GetStringChars", "GetStringUTFLength",
              "GetStringLength", "GetByteArrayElements", "GetArrayLength",
              "GetPrimitiveArrayCritical", "GetByteArrayRegion",
              "GetStringUTFRegion", "GetStringRegion", "GetStringCritical",
              "GetDirectBufferAddress"):
    JNI_SLOT_PHASE[_name] = "input_acquisition"
for _name in ("NewByteArray", "NewStringUTF", "NewString",
              "SetByteArrayRegion", "ReleaseByteArrayElements",
              "ReleaseStringUTFChars", "ReleaseStringChars",
              "ReleasePrimitiveArrayCritical", "ReleaseStringCritical"):
    JNI_SLOT_PHASE[_name] = "result_encoding"
for _name in ("ExceptionCheck", "ExceptionOccurred", "ThrowNew",
              "ExceptionClear", "FatalError"):
    JNI_SLOT_PHASE[_name] = "error_path"
JNI_SLOT_PHASE["RegisterNatives"] = "registration"
JNI_SLOT_PHASE["FindClass"] = "registration"

STRING_CATEGORIES = {
    "jni_registration": ("registernatives", "findclass", "getmethodid",
                         "newstringutf", "getstringutfchars", "thrownew",
                         "jni_onload"),
    "hash_algorithms": ("sha-256", "sha256", "sha-1", "sha1", "sha-512",
                        "md5"),
    "cipher_algorithms": ("aes", "rsa", "chacha", "salsa", "hmac"),
    "anti_debug": ("ptrace", "tracerpid", "frida", "debugger", "xposed",
                   "zygisk"),
    "root_detection": ("magisk", "/system/bin/su", "rooted", "busybox"),
    "emulator_detection": ("emulator", "goldfish", "ranchu", "qemu"),
    "integrity_paths": ("classes.dex", "resources.arsc", ".apk",
                        "androidmanifest.xml", "meta-inf"),
    "package_identity": ("app.cricfy", "app/cricfy"),
    "proc_paths": ("/proc/", "/sys/"),
    "system_paths": ("/system/", "/data/data/", "/data/app/"),
    "urls": ("http://", "https://"),
    "format_strings": ("%",),
}


def digest_prefix(data):
    """16-hex evidence prefix; full digests never reach output."""
    return hashlib.sha256(data).hexdigest()[:16]


def redact_obj(obj):
    if redact4 is not None:
        return redact4.redact_obj(obj)
    return obj


def residual_scan(obj):
    if redact4 is not None:
        return redact4.residual_scan(obj)
    return {"total": -1, "note": "redact4 unavailable"}


def run_section(name, fn, sections):
    try:
        sections[name] = fn()
    except Exception:
        sections[name] = {"error": traceback.format_exc(limit=3)[-1500:]}
        print(f"native5: section {name} failed (recorded, not fatal)",
              file=sys.stderr, flush=True)


# --------------------------------------------------------------------------
# ELF64 parsing (arm64 target; bounded, never raises on malformed input)
# --------------------------------------------------------------------------

PT_LOAD, PT_DYNAMIC = 1, 2
PF_X, PF_W, PF_R = 1, 2, 4
SHT_SYMTAB, SHT_DYNAMIC, SHT_RELA, SHT_DYNSYM = 2, 6, 4, 11
DT_NULL, DT_NEEDED, DT_PLTRELSZ, DT_PLTGOT = 0, 1, 2, 3
DT_HASH, DT_STRTAB, DT_SYMTAB, DT_RELA, DT_RELASZ = 4, 5, 6, 7, 8
DT_RELAENT, DT_STRSZ, DT_SYMENT, DT_REL, DT_RELSZ = 9, 10, 11, 17, 18
DT_RELENT, DT_PLTREL, DT_JMPREL, DT_INIT_ARRAY = 19, 20, 23, 25
DT_INIT_ARRAYSZ, DT_GNU_HASH, DT_SONAME = 27, 0x6FFFFEF5, 14
R_AARCH64_ABS64, R_AARCH64_GLOB_DAT = 257, 1025
R_AARCH64_JUMP_SLOT, R_AARCH64_RELATIVE = 1026, 1027


def _cstr(tab, idx, cap=512):
    if not tab or not isinstance(idx, int) or idx < 0 or idx >= len(tab):
        return ""
    end = tab.find(b"\x00", idx, min(len(tab), idx + cap))
    if end < 0:
        end = min(len(tab), idx + cap)
    return tab[idx:end].decode("utf-8", errors="replace")


def parse_elf(data):
    """ELF64 little-endian view: segments, sections, dynsym (with
    st_value), dynamic tags, relocations, init_array, strings.
    Returns a dict; 'error' set instead of raising."""
    elf = {"size_bytes": len(data), "sha256_prefix": digest_prefix(data),
           "is_elf": data[:4] == b"\x7fELF", "notes": []}
    if not elf["is_elf"] or len(data) < 64:
        elf["error"] = "not an ELF file / truncated"
        return elf
    if data[4] != 2 or data[5] != 1:
        elf["error"] = (f"expected ELF64 little-endian, got "
                        f"EI_CLASS={data[4]} EI_DATA={data[5]}")
        return elf
    try:
        (e_type, e_machine, _ver, e_entry, e_phoff, e_shoff, _flags,
         _ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
         e_shstrndx) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    except struct.error as exc:
        elf["error"] = f"truncated ELF header: {exc}"
        return elf
    elf["header"] = {"type": e_type, "machine": e_machine,
                     "machine_name": {183: "AArch64", 40: "ARM"}.get(
                         e_machine, f"e_machine={e_machine}"),
                     "entry_offset": e_entry}
    if e_machine != 183:
        elf["notes"].append("e_machine is not AArch64; arm64 legs "
                            "will degrade")

    segments = []
    if e_phoff and e_phentsize >= 56:
        for i in range(min(e_phnum, 256)):
            off = e_phoff + i * e_phentsize
            if off + 56 > len(data):
                break
            (p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz,
             p_memsz, p_align) = struct.unpack_from("<IIQQQQQQ", data, off)
            segments.append({"type": p_type, "flags": p_flags,
                             "offset": p_offset, "vaddr": p_vaddr,
                             "filesz": p_filesz, "memsz": p_memsz,
                             "align": p_align})
    elf["segments"] = segments
    elf["load_segments"] = [s for s in segments if s["type"] == PT_LOAD]

    def vaddr_to_offset(vaddr):
        for seg in elf["load_segments"]:
            if seg["vaddr"] <= vaddr < seg["vaddr"] + seg["filesz"]:
                return seg["offset"] + (vaddr - seg["vaddr"])
        return None

    elf["_vaddr_to_offset"] = vaddr_to_offset

    def read_at_vaddr(vaddr, size):
        off = vaddr_to_offset(vaddr)
        if off is None or off + size > len(data):
            return None
        return data[off:off + size]

    elf["_read_at_vaddr"] = read_at_vaddr

    sections = []
    if e_shoff and e_shentsize >= 64:
        def raw_section(index):
            off = e_shoff + index * e_shentsize
            if off + 64 > len(data):
                return None
            vals = struct.unpack_from("<IIQQQQIIQQ", data, off)
            return {"name_off": vals[0], "type_id": vals[1],
                    "flags": vals[2], "addr": vals[3], "offset": vals[4],
                    "size": vals[5], "link": vals[6], "info": vals[7],
                    "entsize": vals[9]}
        first = raw_section(0)
        if first is not None:
            shnum = e_shnum or first["size"]
            shstrndx = first["link"] if e_shstrndx == 0xFFFF else e_shstrndx
            raw = [raw_section(i) for i in range(min(shnum, 4096))]
            raw = [s for s in raw if s is not None]
            shstrtab = b""
            if 0 <= shstrndx < len(raw):
                s = raw[shstrndx]
                shstrtab = data[s["offset"]:s["offset"] + s["size"]]
            for sec in raw:
                name = _cstr(shstrtab, sec["name_off"], cap=128)
                sec["name"] = name if SECTION_NAME_RE.match(name or "") \
                    else ("" if not name else "{nonstandard-section-name}")
                sections.append(sec)
    elf["sections"] = sections
    elf["section_by_name"] = {s["name"]: s for s in sections if s["name"]}

    # Dynamic tags (via PT_DYNAMIC; section fallback).
    dynamic = {}
    dyn_seg = next((s for s in segments if s["type"] == PT_DYNAMIC), None)
    dyn_off = dyn_size = None
    if dyn_seg is not None:
        dyn_off, dyn_size = dyn_seg["offset"], dyn_seg["filesz"]
    elif ".dynamic" in elf["section_by_name"]:
        sec = elf["section_by_name"][".dynamic"]
        dyn_off, dyn_size = sec["offset"], sec["size"]
    needed_offsets = []
    if dyn_off is not None:
        for i in range(min(dyn_size // 16, 4096)):
            off = dyn_off + i * 16
            if off + 16 > len(data):
                break
            tag, val = struct.unpack_from("<qQ", data, off)
            if tag == DT_NULL:
                break
            if tag == DT_NEEDED:
                needed_offsets.append(val)
            else:
                dynamic.setdefault(tag, val)
    elf["dynamic_tags"] = {str(k): v for k, v in sorted(dynamic.items())}

    strtab = b""
    if DT_STRTAB in dynamic:
        strsz = dynamic.get(DT_STRSZ, 0)
        blob = read_at_vaddr(dynamic[DT_STRTAB], min(strsz, 4 << 20)) \
            if strsz else None
        if blob:
            strtab = blob
    if not strtab and ".dynstr" in elf["section_by_name"]:
        sec = elf["section_by_name"][".dynstr"]
        strtab = data[sec["offset"]:sec["offset"] + sec["size"]]
    elf["_dynstr"] = strtab
    elf["needed_libraries"] = [
        (lambda n: n if LIB_NAME_RE.match(n or "")
         else "{nonstandard-needed-name}")(_cstr(strtab, o, cap=128))
        for o in needed_offsets]
    soname = _cstr(strtab, dynamic.get(DT_SONAME, -1), cap=128) \
        if DT_SONAME in dynamic else None
    elf["soname"] = soname if soname and LIB_NAME_RE.match(soname) else None

    # .dynsym with st_value (round 4 dropped the value; emulation and
    # table verification need it). Count from section size, else from
    # DT_HASH nchain / DT_GNU_HASH bucket walk (bounded).
    symbols = []
    symtab_sec = elf["section_by_name"].get(".dynsym")
    sym_count = None
    if symtab_sec is not None and symtab_sec["entsize"] >= 24:
        sym_count = symtab_sec["size"] // symtab_sec["entsize"]
        sym_off = symtab_sec["offset"]
        sym_entsize = symtab_sec["entsize"]
    elif DT_SYMTAB in dynamic:
        sym_off = vaddr_to_offset(dynamic[DT_SYMTAB])
        sym_entsize = dynamic.get(DT_SYMENT, 24) or 24
        if DT_HASH in dynamic:
            blob = read_at_vaddr(dynamic[DT_HASH], 8)
            if blob:
                sym_count = struct.unpack_from("<I", blob, 4)[0]
    else:
        sym_off, sym_entsize = None, 24
    if sym_off is not None and sym_count:
        for i in range(min(sym_count, 200000)):
            off = sym_off + i * sym_entsize
            if off + 24 > len(data):
                break
            st_name, st_info, _other, st_shndx, st_value, st_size = \
                struct.unpack_from("<IBBHQQ", data, off)
            name = _cstr(strtab, st_name)
            symbols.append({"index": i, "name": name,
                            "bind": st_info >> 4, "sym_type": st_info & 0xF,
                            "shndx": st_shndx, "value": st_value,
                            "size": st_size})
    elf["symbols"] = symbols
    elf["imports"] = [s for s in symbols
                      if s["shndx"] == 0 and s["name"]]
    elf["exports"] = [s for s in symbols
                      if s["shndx"] != 0 and s["name"]
                      and s["bind"] in (1, 2)]
    elf["import_names"] = sorted({s["name"].split("@", 1)[0]
                                  for s in elf["imports"]})
    elf["export_names"] = sorted({s["name"] for s in elf["exports"]})

    # Relocations: .rela.dyn + .rela.plt (order matters for PLT names).
    relocations = []
    for sec_name in (".rela.dyn", ".rela.plt", ".rel.dyn", ".rel.plt"):
        sec = elf["section_by_name"].get(sec_name)
        if sec is None:
            continue
        is_rela = "rela" in sec_name
        entsize = sec["entsize"] or (24 if is_rela else 16)
        if entsize < (24 if is_rela else 16):
            continue
        for i in range(min(sec["size"] // entsize, 200000)):
            off = sec["offset"] + i * entsize
            if is_rela:
                if off + 24 > len(data):
                    break
                r_offset, r_info, r_addend = struct.unpack_from(
                    "<QQq", data, off)
            else:
                if off + 16 > len(data):
                    break
                r_offset, r_info = struct.unpack_from("<QQ", data, off)
                r_addend = 0
            sym_idx = r_info >> 32
            relocations.append({
                "section": sec_name, "index_in_section": i,
                "offset": r_offset, "type": r_info & 0xFFFFFFFF,
                "sym_index": sym_idx,
                "sym_name": symbols[sym_idx]["name"]
                if 0 <= sym_idx < len(symbols) else None,
                "addend": r_addend})
    if not relocations and DT_RELA in dynamic:
        rela_off = vaddr_to_offset(dynamic[DT_RELA])
        rela_sz = dynamic.get(DT_RELASZ, 0)
        rela_ent = dynamic.get(DT_RELAENT, 24) or 24
        if rela_off is not None and rela_ent >= 24:
            for i in range(min(rela_sz // rela_ent, 200000)):
                off = rela_off + i * rela_ent
                if off + 24 > len(data):
                    break
                r_offset, r_info, r_addend = struct.unpack_from(
                    "<QQq", data, off)
                sym_idx = r_info >> 32
                relocations.append({
                    "section": "DT_RELA", "index_in_section": i,
                    "offset": r_offset, "type": r_info & 0xFFFFFFFF,
                    "sym_index": sym_idx,
                    "sym_name": symbols[sym_idx]["name"]
                    if 0 <= sym_idx < len(symbols) else None,
                    "addend": r_addend})
    elf["relocations"] = relocations
    # Resolved pointer view (bias 0): RELATIVE -> addend, ABS64 with a
    # defined symbol -> value+addend. Import slots stay unresolved
    # here; the emulator substitutes stub addresses.
    resolved = {}
    for rel in relocations:
        if rel["type"] == R_AARCH64_RELATIVE:
            resolved[rel["offset"]] = rel["addend"] & 0xFFFFFFFFFFFFFFFF
        elif rel["type"] == R_AARCH64_ABS64:
            sym = symbols[rel["sym_index"]] \
                if 0 <= rel["sym_index"] < len(symbols) else None
            if sym is not None and sym["shndx"] != 0:
                resolved[rel["offset"]] = (
                    sym["value"] + rel["addend"]) & 0xFFFFFFFFFFFFFFFF
    elf["_resolved_ptrs"] = resolved

    # .init_array entries (resolved through relocations when present).
    init_array = []
    ia_sec = elf["section_by_name"].get(".init_array")
    if ia_sec is not None:
        for i in range(min(ia_sec["size"] // 8, 1024)):
            vaddr = ia_sec["addr"] + i * 8
            ptr = resolved.get(vaddr)
            if ptr is None:
                blob = read_at_vaddr(vaddr, 8)
                ptr = struct.unpack("<Q", blob)[0] if blob else None
            if ptr:
                init_array.append(ptr)
    elf["init_array"] = init_array

    # PLT stub -> import name, via .rela.plt order (entry 0 is PLT0).
    plt = {}
    plt_sec = elf["section_by_name"].get(".plt")
    plt_relocs = [r for r in relocations if r["section"] == ".rela.plt"]
    if plt_sec is not None and plt_relocs:
        for i, rel in enumerate(plt_relocs):
            plt[plt_sec["addr"] + 16 * (i + 1)] = rel["sym_name"]
    elf["plt_stubs"] = plt
    return elf


def elf_public_summary(elf):
    """JSON-safe ELF shape (no raw bytes, no private callables)."""
    return {
        "size_bytes": elf.get("size_bytes"),
        "sha256_prefix16": elf.get("sha256_prefix"),
        "header": elf.get("header"),
        "notes": elf.get("notes"),
        "error": elf.get("error"),
        "load_segments": [
            {"vaddr": s["vaddr"], "offset": s["offset"],
             "filesz": s["filesz"], "memsz": s["memsz"],
             "flags": "".join(c for c, bit in (("r", PF_R), ("w", PF_W),
                                               ("x", PF_X))
                              if s["flags"] & bit)}
            for s in elf.get("load_segments", [])],
        "sections": [
            {"name": s["name"], "addr": s["addr"], "size": s["size"]}
            for s in elf.get("sections", [])[:MAX_LIST]],
        "needed_libraries": elf.get("needed_libraries"),
        "soname": elf.get("soname"),
        "import_count": len(elf.get("import_names", [])),
        "import_names": [n if IDENT_RE.match(n) else "{opaque-name}"
                         for n in elf.get("import_names", [])][:MAX_LIST],
        "export_count": len(elf.get("export_names", [])),
        "export_names": [n if IDENT_RE.match(n) else "{opaque-name}"
                         for n in elf.get("export_names", [])][:MAX_LIST],
        "jni_exports": sorted(
            n for n in elf.get("export_names", [])
            if n in ("JNI_OnLoad", "JNI_OnUnload")
            or n.startswith("Java_")),
        "relocation_count": len(elf.get("relocations", [])),
        "relocation_types": dict(collections.Counter(
            r["type"] for r in elf.get("relocations", [])).most_common()),
        "init_array_count": len(elf.get("init_array", [])),
        "plt_stub_count": len(elf.get("plt_stubs", {})),
    }


# --------------------------------------------------------------------------
# Strings, crypto constants, JNINativeMethod table (re-derived)
# --------------------------------------------------------------------------

def _words_le(hex_words):
    return b"".join(bytes.fromhex(w)[::-1] for w in hex_words)


# Published SHA-256 constants (FIPS 180-4); presence + offset only.
SHA256_K_LE = _words_le(["428a2f98", "71374491", "b5c0fbcf", "e9b5dba5"])
SHA256_IV_LE = _words_le(["6a09e667", "bb67ae85", "3c6ef372", "a54ff53a"])


def scan_strings_and_constants(data, elf):
    """Printable-string census by category + SHA-256 K/IV presence.
    String VALUES are emitted only for JNI signatures, expected method
    names, and library names; everything else is category + length."""
    strings = []          # (vaddr, text) for NUL-terminated candidates
    categories = collections.Counter()
    signatures = set()
    for match in re.finditer(rb"[\x20-\x7e]{4,}\x00", data):
        text = match.group(0)[:-1].decode("ascii", errors="replace")
        off = match.start()
        vaddr = None
        for seg in elf.get("load_segments", []):
            if seg["offset"] <= off < seg["offset"] + seg["filesz"]:
                vaddr = seg["vaddr"] + (off - seg["offset"])
                break
        strings.append((vaddr, text))
        lower = text.lower()
        for label, needles in STRING_CATEGORIES.items():
            if any(n in lower for n in needles):
                categories[label] += 1
        if JNI_SIGNATURE_RE.match(text):
            signatures.add(text)
    by_vaddr = {v: t for v, t in strings if v is not None}

    def find_constant(pattern):
        offsets = []
        start = 0
        while len(offsets) < 8:
            idx = data.find(pattern, start)
            if idx < 0:
                break
            vaddr = None
            for seg in elf.get("load_segments", []):
                if seg["offset"] <= idx < seg["offset"] + seg["filesz"]:
                    vaddr = seg["vaddr"] + (idx - seg["offset"])
                    break
            offsets.append({"file_offset": idx, "vaddr": vaddr})
            start = idx + 1
        return offsets

    k_hits = find_constant(SHA256_K_LE)
    iv_hits = find_constant(SHA256_IV_LE)
    summary = {
        "nul_terminated_printable_strings": len(strings),
        "categories": dict(categories.most_common()),
        "jni_signature_strings": sorted(signatures)[:MAX_LIST],
        "sha256_k_present_le": bool(k_hits),
        "sha256_k_locations": k_hits,
        "sha256_iv_present_le": bool(iv_hits),
        "sha256_iv_locations": iv_hits,
        "note": "string values emitted only for JNI signatures; "
                "all other strings are category counts",
    }
    return summary, by_vaddr


def scan_jni_table(data, elf, strings_by_vaddr):
    """JNINativeMethod table scan over non-executable load segments:
    triples of (name_ptr, signature_ptr, fn_ptr), pointers resolved
    through RELATIVE/ABS64 relocations first (the .data.rel.ro shape).
    A triple counts only when name+signature resolve to NUL-terminated
    strings of the right shape and fn lands in an executable segment.
    Consecutive triples (stride 24) form a table run."""
    exec_ranges = [(s["vaddr"], s["vaddr"] + s["memsz"])
                   for s in elf.get("load_segments", [])
                   if s["flags"] & PF_X]
    resolved = elf.get("_resolved_ptrs", {})

    def read_ptr(vaddr):
        if vaddr in resolved:
            return resolved[vaddr]
        blob = elf["_read_at_vaddr"](vaddr, 8)
        return struct.unpack("<Q", blob)[0] if blob else None

    def in_exec(vaddr):
        return any(lo <= vaddr < hi for lo, hi in exec_ranges)

    entries = []
    scanned = 0
    for seg in elf.get("load_segments", []):
        if seg["flags"] & PF_X:
            continue
        start, end = seg["vaddr"], seg["vaddr"] + seg["filesz"]
        vaddr = start
        while vaddr + 24 <= end and scanned < 2000000:
            scanned += 1
            name_ptr = read_ptr(vaddr)
            sig_ptr = read_ptr(vaddr + 8) if name_ptr else None
            fn_ptr = read_ptr(vaddr + 16) if sig_ptr else None
            if name_ptr and sig_ptr and fn_ptr:
                name = strings_by_vaddr.get(name_ptr)
                sig = strings_by_vaddr.get(sig_ptr)
                if (name and sig and METHOD_NAME_RE.match(name)
                        and JNI_SIGNATURE_RE.match(sig)
                        and in_exec(fn_ptr)):
                    entries.append({
                        "name": name, "signature": sig,
                        "entry_vaddr": vaddr, "fn_vaddr": fn_ptr,
                        "name_vaddr": name_ptr, "sig_vaddr": sig_ptr})
                    vaddr += 24
                    continue
            vaddr += 8
    entries.sort(key=lambda e: e["entry_vaddr"])
    # Group consecutive entries into table runs.
    runs = []
    for entry in entries:
        if runs and entry["entry_vaddr"] - runs[-1][-1]["entry_vaddr"] == 24:
            runs[-1].append(entry)
        else:
            runs.append([entry])
    expected_check = {}
    by_name = {}
    for entry in entries:
        by_name.setdefault(entry["name"], entry)
    for name, sig in sorted(EXPECTED_JNI.items()):
        found = by_name.get(name)
        expected_check[name] = {
            "expected_signature": sig,
            "found": bool(found),
            "observed_signature": found["signature"] if found else None,
            "verdict": ("match" if found and found["signature"] == sig
                        else "mismatch" if found else "not_found"),
        }
    return {
        "entries": entries[:MAX_LIST],
        "entry_count": len(entries),
        "table_runs": [{"start_vaddr": run[0]["entry_vaddr"],
                        "entry_count": len(run),
                        "names": [e["name"] for e in run]}
                       for run in runs],
        "offsets_scanned": scanned,
        "expected_jni_check": expected_check,
        "method": "stride-24 triple scan of non-executable segments; "
                  "pointers resolved via RELATIVE/ABS64 relocations; "
                  "name/signature must resolve to shaped strings and "
                  "fn must land in an executable segment",
    }


# --------------------------------------------------------------------------
# Capstone census: function discovery, CFG/call shape, xref classes
# --------------------------------------------------------------------------

def _decode_adrp(word, pc):
    """ADRP Rd, page -> (rd, page_vaddr) or None. Manual decode: the
    capstone immediate form for ADRP is not relied on."""
    if (word & 0x9F000000) != 0x90000000:
        return None
    immlo = (word >> 29) & 0x3
    immhi = (word >> 5) & 0x7FFFF
    imm21 = (immhi << 2) | immlo
    if imm21 & (1 << 20):
        imm21 -= 1 << 21
    return word & 0x1F, (pc & ~0xFFF) + (imm21 << 12)


def _decode_add_imm(word):
    """ADD (immediate, 64-bit) -> (rd, rn, imm) or None."""
    if (word & 0xFF000000) != 0x91000000:
        return None
    shift = 12 if (word >> 22) & 1 else 0
    imm = ((word >> 10) & 0xFFF) << shift
    return word & 0x1F, (word >> 5) & 0x1F, imm


def _decode_ldr_unsigned(word):
    """LDR (unsigned immediate) -> (rt, rn, byte_offset) or None."""
    if (word & 0x3B000000) != 0x39000000:
        return None
    size = (word >> 30) & 0x3
    imm12 = (word >> 10) & 0xFFF
    return word & 0x1F, (word >> 5) & 0x1F, imm12 << size


def _is_prologue(word):
    if (word & 0xFFC07FFF) == 0xA9807BFD:      # stp x29,x30,[sp,#-n]!
        return True
    if (word & 0xFF8003FF) == 0xD10003FF:      # sub sp, sp, #imm
        return True
    return False


def capstone_census(data, elf, jni_entries, strings_by_vaddr,
                    k_vaddrs, iv_vaddrs, deadline):
    """Recursive function discovery + per-function shape. Returns
    (summary, functions) where functions maps start vaddr -> record
    (internal use by the emulator for entry hooks / role labels)."""
    try:
        import capstone
        from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs
    except Exception as exc:
        return ({"status": "capstone_unavailable",
                 "error": repr(exc)[:300],
                 "pin": CAPSTONE_PIN}, {})
    version = getattr(capstone, "__version__", "unknown")
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.detail = False

    exec_ranges = [(s["vaddr"], s["vaddr"] + s["filesz"])
                   for s in elf.get("load_segments", [])
                   if s["flags"] & PF_X]
    writable_ranges = [(s["vaddr"], s["vaddr"] + s["memsz"])
                       for s in elf.get("load_segments", [])
                       if s["flags"] & PF_W]
    plt = elf.get("plt_stubs", {})
    got_import = {}
    for rel in elf.get("relocations", []):
        if rel["type"] in (R_AARCH64_JUMP_SLOT, R_AARCH64_GLOB_DAT) \
                and rel["sym_name"]:
            got_import[rel["offset"]] = rel["sym_name"]

    def in_exec(vaddr):
        return any(lo <= vaddr < hi for lo, hi in exec_ranges)

    def word_at(vaddr):
        blob = elf["_read_at_vaddr"](vaddr, 4)
        return struct.unpack("<I", blob)[0] if blob else None

    seeds = {}
    for entry in jni_entries:
        seeds[entry["fn_vaddr"]] = f"jni:{entry['name']}"
    for sym in elf.get("exports", []):
        if sym["sym_type"] == 2 and sym["value"] and in_exec(sym["value"]):
            seeds.setdefault(sym["value"], f"export:{sym['name']}")
    for ptr in elf.get("init_array", []):
        if in_exec(ptr):
            seeds.setdefault(ptr, "init_array")

    functions = {}
    worklist = sorted(seeds)
    queued = set(worklist)
    total_insns = 0
    while worklist and time.time() < deadline:
        start = worklist.pop(0)
        if start in functions or not in_exec(start):
            continue
        file_off = elf["_vaddr_to_offset"](start)
        if file_off is None:
            continue
        blob = data[file_off:file_off + 0x8000]
        if not blob:
            continue
        rec = {
            "start_vaddr": start, "seed": seeds.get(start, "bl_target"),
            "instruction_count": 0, "conditional_branches": 0,
            "unconditional_branches": 0, "returns": 0,
            "indirect_calls": 0, "direct_callees": [],
            "plt_callees": [], "tail_call_candidates": [],
            "cmp_test_count": 0, "eor_count": 0, "and_count": 0,
            "ror_extr_count": 0, "shift_count": 0, "add_count": 0,
            "imm64_compare_or_add": 0, "jni_slot_load_candidates": {},
            "xref_classes": collections.Counter(),
            "xref_imports": set(), "arg_regs_read_early": set(),
            "end_vaddr": start, "truncated": False,
        }
        adrp_page = {}     # reg -> page vaddr (sequential approximation)
        callees = set()
        plt_callees = set()
        tail_candidates = set()
        seen_ret = False
        for insn in md.disasm(blob, start):
            if total_insns > 400000:
                rec["truncated"] = True
                break
            total_insns += 1
            rec["instruction_count"] += 1
            rec["end_vaddr"] = insn.address + 4
            word = struct.unpack("<I", insn.bytes[:4].ljust(4, b"\x00"))[0]
            mnemonic = insn.mnemonic
            if rec["instruction_count"] <= 24:
                for reg in re.findall(r"\b[wx]([0-7])\b", insn.op_str):
                    rec["arg_regs_read_early"].add(int(reg))
            adrp = _decode_adrp(word, insn.address)
            if adrp is not None:
                adrp_page[adrp[0]] = adrp[1]
                continue
            add = _decode_add_imm(word)
            if add is not None and add[1] in adrp_page:
                target = adrp_page[add[1]] + add[2]
                _classify_xref(rec, target, strings_by_vaddr, k_vaddrs,
                               iv_vaddrs, got_import, writable_ranges)
                if add[0] != add[1]:
                    adrp_page.pop(add[0], None)
            ldr = _decode_ldr_unsigned(word)
            if ldr is not None:
                rt, rn, offset = ldr
                if rn in adrp_page:
                    target = adrp_page[rn] + offset
                    _classify_xref(rec, target, strings_by_vaddr,
                                   k_vaddrs, iv_vaddrs, got_import,
                                   writable_ranges)
                # JNIEnv vtable-slot load shape: ldr xN, [xM, #slot*8]
                # with a known slot index. Candidate only: any struct
                # field load shares the shape.
                if offset % 8 == 0 and (offset // 8) in JNI_SLOTS \
                        and offset >= 32:
                    slot_name = JNI_SLOTS[offset // 8]
                    slots = rec["jni_slot_load_candidates"]
                    slots[slot_name] = slots.get(slot_name, 0) + 1
                adrp_page.pop(rt, None)
            if mnemonic in ("udf", "brk"):
                # Padding / literal-pool boundary: stop the body here
                # rather than interpreting data as instructions.
                break
            if mnemonic == "bl":
                try:
                    target = int(insn.op_str.strip().lstrip("#"), 0)
                except ValueError:
                    target = None
                if target is not None:
                    if target in plt:
                        plt_callees.add(plt[target])
                    elif in_exec(target):
                        callees.add(target)
                        if target not in functions \
                                and target not in queued:
                            queued.add(target)
                            seeds.setdefault(target, "bl_target")
                            worklist.append(target)
                    else:
                        rec["xref_classes"]["bl_outside_image"] += 1
            elif mnemonic in ("blr", "braa", "brab", "blraa", "blrab"):
                rec["indirect_calls"] += 1
            elif mnemonic == "b":
                rec["unconditional_branches"] += 1
                try:
                    target = int(insn.op_str.strip().lstrip("#"), 0)
                except ValueError:
                    target = None
                if target is not None and in_exec(target) \
                        and target not in plt \
                        and not (start <= target < start + 0x8000
                                 and target <= insn.address):
                    # Forward/outward branch: possible tail call when
                    # the target looks like a function entry.
                    tail_word = word_at(target)
                    if tail_word is not None and _is_prologue(tail_word) \
                            and target != start:
                        tail_candidates.add(target)
                        if target not in functions \
                                and target not in queued:
                            queued.add(target)
                            seeds.setdefault(target, "tail_call")
                            worklist.append(target)
            elif mnemonic.startswith("b.") or mnemonic in (
                    "cbz", "cbnz", "tbz", "tbnz"):
                rec["conditional_branches"] += 1
            elif mnemonic in ("ret", "retaa", "retab"):
                rec["returns"] += 1
                seen_ret = True
                # Stop at the first ret whose successor is padding, a
                # known seed, or another prologue: the common shape
                # for these small functions. Otherwise keep scanning
                # (ret inside a branchy body) up to the size cap.
                nxt = insn.address + 4
                nxt_word = word_at(nxt)
                if nxt in seeds or nxt_word is None \
                        or nxt_word in (0x00000000, 0xD503201F) \
                        or (nxt_word & 0xFFFFF01F) == 0xD4200000 \
                        or _is_prologue(nxt_word):
                    break
            elif mnemonic in ("cmp", "cmn", "tst", "subs", "ands"):
                rec["cmp_test_count"] += 1
                if re.search(r"#0x40\b|#64\b", insn.op_str):
                    rec["imm64_compare_or_add"] += 1
            elif mnemonic == "eor":
                rec["eor_count"] += 1
            elif mnemonic in ("and", "bic", "orr", "orn", "eon"):
                rec["and_count"] += 1
            elif mnemonic in ("ror", "extr"):
                rec["ror_extr_count"] += 1
            elif mnemonic in ("lsl", "lsr", "asr"):
                rec["shift_count"] += 1
            elif mnemonic in ("add", "adds"):
                rec["add_count"] += 1
                if re.search(r"#0x40\b|#64\b", insn.op_str):
                    rec["imm64_compare_or_add"] += 1
            if rec["instruction_count"] >= 8192:
                rec["truncated"] = True
                break
        rec["size_bytes_approx"] = rec["end_vaddr"] - start
        rec["direct_callees"] = sorted(callees)
        rec["plt_callees"] = sorted(
            c for c in plt_callees if c and IDENT_RE.match(c))
        rec["tail_call_candidates"] = sorted(tail_candidates)
        rec["xref_classes"] = dict(rec["xref_classes"].most_common())
        rec["xref_imports"] = sorted(
            n for n in rec["xref_imports"] if IDENT_RE.match(n))
        rec["arg_regs_read_early"] = sorted(rec["arg_regs_read_early"])
        rec["saw_return"] = seen_ret
        functions[start] = rec

    # Role scoring (inference, labelled): SHA-256 core candidate,
    # compare candidate, JNI entry, registration.
    jni_fn = {e["fn_vaddr"]: e["name"] for e in jni_entries}
    for start, rec in functions.items():
        roles = []
        if start in jni_fn:
            roles.append({"role": "jni_entry", "confidence": "high",
                          "basis": f"JNINativeMethod table: {jni_fn[start]}"})
        if rec["seed"].startswith("export:JNI_OnLoad"):
            roles.append({"role": "registration", "confidence": "high",
                          "basis": "JNI_OnLoad export"})
        hash_score = 0
        basis = []
        if rec["xref_classes"].get("sha256_k_table"):
            hash_score += 4
            basis.append("ADRP xref to SHA-256 K constants")
        if rec["xref_classes"].get("sha256_iv_table"):
            hash_score += 2
            basis.append("ADRP xref to SHA-256 IV constants")
        if rec["ror_extr_count"] >= 4:
            hash_score += 2
            basis.append("ror/extr density (rotation shape)")
        if rec["eor_count"] >= 4 and rec["and_count"] >= 4:
            hash_score += 2
            basis.append("eor/and density (round-function shape)")
        if rec["imm64_compare_or_add"]:
            hash_score += 1
            basis.append("immediate-64 compare/add (64-round shape)")
        if hash_score >= 4:
            roles.append({
                "role": "hash_core_candidate",
                "confidence": "medium" if hash_score >= 6 else "low",
                "basis": "; ".join(basis), "score": hash_score})
        if any(c in ("memcmp", "CRYPTO_memcmp", "bcmp")
               for c in rec["plt_callees"] + rec["xref_imports"]):
            roles.append({"role": "compare_candidate",
                          "confidence": "medium",
                          "basis": "memcmp-family PLT/GOT callee"})
        if rec["jni_slot_load_candidates"]:
            roles.append({
                "role": "jni_env_user_candidate", "confidence": "low",
                "basis": "vtable-offset load candidates: " + ", ".join(
                    sorted(rec["jni_slot_load_candidates"]))})
        rec["roles"] = roles or [{"role": "utility_or_unknown",
                                  "confidence": "low",
                                  "basis": "no strong shape signal"}]
        rec["hash_core_score"] = hash_score

    edges = {start: [c for c in rec["direct_callees"] if c in functions]
             for start, rec in functions.items()}
    summary = {
        "status": "ok",
        "capstone_version": version,
        "capstone_pin": CAPSTONE_PIN,
        "function_count_discovered": len(functions),
        "expected_function_count_round4": EXPECTED_FUNCTION_COUNT_ARM64,
        "function_count_verdict": (
            "match" if len(functions) == EXPECTED_FUNCTION_COUNT_ARM64
            else "differs (discovery is heuristic: tail calls, "
                 "PLT/thunk and shared-body shapes move the count)"),
        "total_instructions_scanned": total_insns,
        "call_graph": {
            "nodes": len(functions),
            "internal_edges": sum(len(v) for v in edges.values()),
            "plt_edge_count": sum(len(r["plt_callees"])
                                  for r in functions.values()),
            "indirect_call_sites": sum(r["indirect_calls"]
                                       for r in functions.values()),
        },
        "functions": [
            {k: rec[k] for k in (
                "start_vaddr", "seed", "size_bytes_approx",
                "instruction_count", "conditional_branches",
                "unconditional_branches", "returns", "indirect_calls",
                "direct_callees", "plt_callees", "tail_call_candidates",
                "cmp_test_count", "eor_count", "and_count",
                "ror_extr_count", "imm64_compare_or_add",
                "jni_slot_load_candidates", "xref_classes",
                "xref_imports", "arg_regs_read_early", "roles",
                "hash_core_score", "truncated")}
            for _start, rec in sorted(functions.items())][:MAX_LIST],
        "hash_core_candidates": [
            {"start_vaddr": start, "score": rec["hash_core_score"],
             "size_bytes_approx": rec["size_bytes_approx"],
             "seed": rec["seed"]}
            for start, rec in sorted(
                functions.items(),
                key=lambda kv: -kv[1]["hash_core_score"])
            if rec["hash_core_score"] >= 4],
        "method": "recursive discovery from JNI table / exports / "
                  ".init_array / BL targets / prologue-shaped tail "
                  "calls; sequential ADRP tracking (approximate "
                  "across branches); vtable-slot loads are "
                  "candidates, not proof",
    }
    return summary, functions


def _classify_xref(rec, target, strings_by_vaddr, k_vaddrs, iv_vaddrs,
                   got_import, writable_ranges):
    if target in k_vaddrs or any(
            k <= target < k + 256 for k in k_vaddrs):
        rec["xref_classes"]["sha256_k_table"] += 1
    elif target in iv_vaddrs or any(
            k <= target < k + 32 for k in iv_vaddrs):
        rec["xref_classes"]["sha256_iv_table"] += 1
    elif target in got_import:
        rec["xref_classes"]["got_import_slot"] += 1
        rec["xref_imports"].add(got_import[target])
    elif target in strings_by_vaddr:
        text = strings_by_vaddr[target]
        lower = text.lower()
        label = "string_other"
        for category, needles in STRING_CATEGORIES.items():
            if any(n in lower for n in needles):
                label = f"string_{category}"
                break
        if JNI_SIGNATURE_RE.match(text):
            label = "string_jni_signature"
        rec["xref_classes"][label] += 1
    elif any(lo <= target < hi for lo, hi in writable_ranges):
        rec["xref_classes"]["writable_global"] += 1
    else:
        rec["xref_classes"]["other_data"] += 1


# --------------------------------------------------------------------------
# Unicorn synthetic-input emulation behind a fake JNIEnv
# --------------------------------------------------------------------------

class _Harness:
    """One fresh emulated instance: image + relocations + fake JNI.

    Synthetic inputs only. Output bytes stay in the object registry /
    heap of this instance; callers record lengths and equality
    booleans, never contents."""

    def __init__(self, data, elf, jni_entries, functions,
                 instruction_cap, run_timeout_ms):
        from unicorn import (UC_ARCH_ARM64, UC_HOOK_CODE,
                             UC_HOOK_MEM_WRITE, UC_MODE_ARM, UC_PROT_ALL,
                             Uc)
        from unicorn.arm64_const import (UC_ARM64_REG_LR,
                                         UC_ARM64_REG_PC,
                                         UC_ARM64_REG_SP,
                                         UC_ARM64_REG_X0)
        self._reg_x0 = UC_ARM64_REG_X0
        self._reg_sp = UC_ARM64_REG_SP
        self._reg_lr = UC_ARM64_REG_LR
        self._reg_pc = UC_ARM64_REG_PC
        self.elf = elf
        self.data = data
        self.jni_entries = jni_entries
        self.functions = functions or {}
        self.instruction_cap = instruction_cap
        self.run_timeout_us = run_timeout_ms * 1000
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.objects = {}            # addr -> {kind, data, ...}
        self.next_obj = OBJ_BASE
        self.heap_bump = HEAP_BASE
        self.events = []             # phase/call shape sequence
        self.jni_slot_counts = collections.Counter()
        self.import_counts = collections.Counter()
        self.unhandled_jni_slots = collections.Counter()
        self.unhandled_imports = collections.Counter()
        self.registered = []         # captured RegisterNatives entries
        self.global_write_addrs = set()
        self.invalid_mem = []
        self.aborted = None
        self.exception_pending = False
        self.import_names = sorted(set(elf.get("import_names", [])))
        self.import_stub = {}
        self._map_image(UC_PROT_ALL)
        self._write_stubs_and_env(UC_PROT_ALL)
        self.uc.hook_add(UC_HOOK_CODE, self._on_stub,
                         begin=STUB_BASE, end=STUB_BASE + 0x3000)
        for start in self.functions:
            self.uc.hook_add(UC_HOOK_CODE, self._on_function_entry,
                             begin=BIAS + start, end=BIAS + start + 4)
        for seg in elf.get("load_segments", []):
            if seg["flags"] & PF_W:
                self.uc.hook_add(
                    UC_HOOK_MEM_WRITE, self._on_global_write,
                    begin=BIAS + seg["vaddr"],
                    end=BIAS + seg["vaddr"] + seg["memsz"])
        try:
            from unicorn import UC_HOOK_MEM_INVALID
            self.uc.hook_add(UC_HOOK_MEM_INVALID, self._on_invalid_mem)
        except Exception:
            pass

    # -- image setup ---------------------------------------------------
    def _map_image(self, prot_all):
        # Merge page-aligned load ranges (segments may share a page).
        ranges = []
        for seg in self.elf.get("load_segments", []):
            lo = (seg["vaddr"] + BIAS) & ~0xFFF
            hi = (seg["vaddr"] + seg["memsz"] + BIAS + 0xFFF) & ~0xFFF
            if hi > lo:
                ranges.append((lo, hi))
        ranges.sort()
        merged = []
        for lo, hi in ranges:
            if merged and lo <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
            else:
                merged.append((lo, hi))
        for lo, hi in merged:
            self.uc.mem_map(lo, hi - lo, prot_all)
        for seg in self.elf.get("load_segments", []):
            blob = self.data[seg["offset"]:seg["offset"] + seg["filesz"]]
            if blob:
                self.uc.mem_write(BIAS + seg["vaddr"], blob)
        # Relocations: RELATIVE/ABS64 to biased targets; import slots
        # to per-import stub addresses.
        symbols = self.elf.get("symbols", [])
        for rel in self.elf.get("relocations", []):
            target = None
            if rel["type"] == R_AARCH64_RELATIVE:
                target = BIAS + (rel["addend"] & 0xFFFFFFFFFFFFFFFF)
            elif rel["type"] == R_AARCH64_ABS64:
                sym = symbols[rel["sym_index"]] \
                    if 0 <= rel["sym_index"] < len(symbols) else None
                if sym is not None and sym["shndx"] != 0:
                    target = BIAS + sym["value"] + rel["addend"]
                elif rel["sym_name"]:
                    target = self._import_stub_addr(rel["sym_name"])
            elif rel["type"] in (R_AARCH64_GLOB_DAT,
                                 R_AARCH64_JUMP_SLOT) \
                    and rel["sym_name"]:
                target = self._import_stub_addr(rel["sym_name"])
            if target is not None:
                try:
                    self.uc.mem_write(BIAS + rel["offset"],
                                      struct.pack("<Q", target
                                                  & 0xFFFFFFFFFFFFFFFF))
                except Exception:
                    pass

    def _import_stub_addr(self, name):
        if name not in self.import_stub:
            idx = len(self.import_stub)
            self.import_stub[name] = STUB_BASE + 0x2000 + idx * STUB_STRIDE
        return self.import_stub[name]

    def _write_stubs_and_env(self, prot_all):
        self.uc.mem_map(STUB_BASE, 0x3000, prot_all)
        ret = b"\xc0\x03\x5f\xd6"          # ret
        sled = (ret + b"\x1f\x20\x03\xd5" * 3) * (0x3000 // 16)
        self.uc.mem_write(STUB_BASE, sled[:0x3000])
        self.uc.mem_map(ENV_BASE, 0x4000, prot_all)
        self.uc.mem_map(HEAP_BASE, HEAP_SIZE, prot_all)
        self.uc.mem_map(STACK_BASE, STACK_SIZE, prot_all)
        # JNIEnv: env_ptr -> vtable; vtable[slot] -> slot stub.
        self.env_ptr = ENV_BASE
        self.vtable_ptr = ENV_BASE + 0x1000
        self.vm_ptr = ENV_BASE + 0x2000
        self.vm_vtable_ptr = ENV_BASE + 0x3000
        self.uc.mem_write(self.env_ptr, struct.pack("<Q", self.vtable_ptr))
        for slot in range(256):
            self.uc.mem_write(self.vtable_ptr + slot * 8,
                              struct.pack("<Q", STUB_BASE
                                          + slot * STUB_STRIDE))
        self.uc.mem_write(self.vm_ptr,
                          struct.pack("<Q", self.vm_vtable_ptr))
        for slot in range(16):
            self.uc.mem_write(self.vm_vtable_ptr + slot * 8,
                              struct.pack("<Q", STUB_BASE + 0x1000
                                          + slot * STUB_STRIDE))
        # Pre-create import stubs so the stub map is stable.
        for name in self.import_names:
            self._import_stub_addr(name)
        self.stub_import_by_addr = {addr: name for name, addr
                                    in self.import_stub.items()}

    # -- helpers ---------------------------------------------------------
    def alloc(self, size, fill=b"\x00"):
        size = max(16, (size + 15) & ~15)
        addr = self.heap_bump
        if addr + size > HEAP_BASE + HEAP_SIZE:
            return 0
        self.heap_bump += size
        if fill != b"\x00":
            self.uc.mem_write(addr, fill * size)
        return addr

    def new_obj(self, kind, data=None, **extra):
        addr = self.next_obj
        self.next_obj += 16
        record = {"kind": kind, "data": data}
        record.update(extra)
        self.objects[addr] = record
        return addr

    def read_cstr(self, addr, cap=512):
        if not addr:
            return ""
        try:
            blob = bytes(self.uc.mem_read(addr, cap))
        except Exception:
            return ""
        end = blob.find(b"\x00")
        if end >= 0:
            blob = blob[:end]
        return blob.decode("utf-8", errors="replace")

    def args(self, count=8):
        return [self.uc.reg_read(self._reg_x0 + i) for i in range(count)]

    def finish(self, value):
        self.uc.reg_write(self._reg_x0, value & 0xFFFFFFFFFFFFFFFF)
        self.uc.reg_write(self._reg_pc, self.uc.reg_read(self._reg_lr))

    def call(self, vaddr, arg_values):
        """Call image function at vaddr (unbiased) with x0.. args.
        Returns (status, x0). Status: returned / cap_or_timeout /
        fault / aborted."""
        from unicorn import UcError
        for i in range(29):     # deterministic register start state
            self.uc.reg_write(self._reg_x0 + i, 0)
        for i, value in enumerate(arg_values[:8]):
            self.uc.reg_write(self._reg_x0 + i,
                              value & 0xFFFFFFFFFFFFFFFF)
        self.uc.reg_write(self._reg_sp,
                          STACK_BASE + STACK_SIZE - 0x100)
        self.uc.reg_write(self._reg_lr, SENTINEL)
        status = "returned"
        try:
            self.uc.emu_start(BIAS + vaddr, SENTINEL,
                              timeout=self.run_timeout_us,
                              count=self.instruction_cap)
        except UcError as exc:
            status = f"fault:{exc}"
        pc = self.uc.reg_read(self._reg_pc)
        if self.aborted:
            status = f"aborted:{self.aborted}"
        elif status == "returned" and pc != SENTINEL:
            status = "cap_or_timeout"
        return status, self.uc.reg_read(self._reg_x0)

    # -- hooks -----------------------------------------------------------
    def _on_function_entry(self, uc, address, size, user_data):
        start = address - BIAS
        rec = self.functions.get(start) or {}
        label = rec.get("seed") or f"fn@{start:#x}"
        roles = [r["role"] for r in rec.get("roles", [])]
        if "hash_core_candidate" in roles:
            label = "hash_core_candidate"
        elif "compare_candidate" in roles:
            label = "compare_candidate"
        self.events.append(f"call:{label}")

    def _on_global_write(self, uc, access, address, size, value,
                         user_data):
        if len(self.global_write_addrs) < 100000:
            self.global_write_addrs.add(address - BIAS)

    def _on_invalid_mem(self, uc, access, address, size, value,
                        user_data):
        if len(self.invalid_mem) < 20:
            self.invalid_mem.append(
                {"access": int(access), "size": int(size),
                 "address_class": (
                     "null_page" if address < 0x10000 else
                     "image" if BIAS <= address < BIAS + 0x1000000 else
                     "scratch" if HEAP_BASE <= address < STACK_BASE
                     + STACK_SIZE else "other")})
        return False

    def _on_stub(self, uc, address, size, user_data):
        if address < STUB_BASE + 0x1000:
            slot = (address - STUB_BASE) // STUB_STRIDE
            self._dispatch_jni(slot)
        elif address < STUB_BASE + 0x2000:
            slot = (address - STUB_BASE - 0x1000) // STUB_STRIDE
            self._dispatch_vm(slot)
        else:
            name = self.stub_import_by_addr.get(address)
            if name is None:
                self.finish(0)
            else:
                self._dispatch_import(name)

    # -- JavaVM ------------------------------------------------------------
    def _dispatch_vm(self, slot):
        args = self.args()
        self.events.append(f"javavm_slot:{slot}")
        if slot in (4, 6, 7):        # Attach/GetEnv: write env ptr out
            if args[1]:
                try:
                    self.uc.mem_write(args[1],
                                      struct.pack("<Q", self.env_ptr))
                except Exception:
                    pass
            self.finish(0)
        else:
            self.finish(0)

    # -- JNIEnv ------------------------------------------------------------
    def _dispatch_jni(self, slot):
        name = JNI_SLOTS.get(slot, f"slot_{slot}")
        self.jni_slot_counts[name] += 1
        phase = JNI_SLOT_PHASE.get(name)
        self.events.append(f"jni:{phase or name}")
        args = self.args()
        obj = self.objects.get(args[1]) if len(args) > 1 else None
        try:
            value = self._jni_impl(slot, name, args, obj)
        except Exception:
            self.unhandled_jni_slots[name] += 1
            value = 0
        self.finish(value if value is not None else 0)

    def _jni_impl(self, slot, name, args, obj):
        if name == "GetVersion":
            return 0x00010006
        if name == "FindClass":
            descriptor = self.read_cstr(args[1], cap=256)
            if descriptor.startswith("app/cricfy"):
                category = "app_package"
            elif descriptor.startswith("androidx/datastore"):
                category = "datastore_package"
            elif descriptor.startswith("java/"):
                category = "java"
            elif descriptor.startswith("android/"):
                category = "android"
            else:
                category = f"other_len_{len(descriptor)}"
            self.events.append(f"findclass:{category}")
            return self.new_obj("class", category)
        if name == "RegisterNatives":
            table, count = args[2], min(args[3], 64)
            for i in range(count):
                blob = bytes(self.uc.mem_read(table + i * 24, 24))
                name_ptr, sig_ptr, fn_ptr = struct.unpack("<QQQ", blob)
                method = self.read_cstr(name_ptr, cap=96)
                sig = self.read_cstr(sig_ptr, cap=256)
                self.registered.append({
                    "name": method if METHOD_NAME_RE.match(method or "")
                    else "{opaque-name}",
                    "signature": sig if JNI_SIGNATURE_RE.match(sig or "")
                    else "{opaque-signature}",
                    "fn_offset": fn_ptr - BIAS
                    if BIAS <= fn_ptr < BIAS + 0x1000000 else None,
                })
            return 0
        if name == "GetJavaVM":
            if args[1]:
                self.uc.mem_write(args[1], struct.pack("<Q", self.vm_ptr))
            return 0
        if name in ("GetMethodID", "GetStaticMethodID", "GetFieldID"):
            # Name/signature lengths only; values are shape, and the
            # signature itself is recorded only when it is a shaped
            # JNI signature.
            sig = self.read_cstr(args[3], cap=256)
            self.events.append(
                f"{name.lower()}:sig_len_{len(sig)}")
            return self.new_obj("id", None)
        if name == "ExceptionCheck":
            return 1 if self.exception_pending else 0
        if name == "ExceptionOccurred":
            return self.new_obj("exception", None) \
                if self.exception_pending else 0
        if name in ("ThrowNew", "Throw", "FatalError"):
            self.exception_pending = True
            return 0
        if name == "ExceptionClear":
            self.exception_pending = False
            return 0
        if name in ("NewGlobalRef", "NewLocalRef"):
            return args[1]
        if name in ("DeleteGlobalRef", "DeleteLocalRef",
                    "MonitorEnter", "MonitorExit", "PushLocalFrame",
                    "PopLocalFrame", "EnsureLocalCapacity",
                    "ExceptionDescribe", "UnregisterNatives"):
            return 0
        if name == "IsSameObject":
            return 1 if args[1] == args[2] else 0
        if name == "GetObjectClass":
            return self.new_obj("class", "object_class")
        if name == "AllocObject":
            return self.new_obj("object", bytearray())
        if name == "NewObject":
            return self.new_obj("object", bytearray())
        if name == "NewByteArray":
            length = args[1] & 0xFFFFFFFF
            if length > 0x100000:
                self.exception_pending = True
                return 0
            self.events.append(f"new_byte_array:len_{length}")
            return self.new_obj("byte_array", bytearray(length))
        if name == "GetArrayLength":
            if obj is None or obj["data"] is None:
                return 0
            return len(obj["data"])
        if name in ("GetByteArrayElements", "GetPrimitiveArrayCritical"):
            if obj is None or obj["data"] is None:
                return 0
            data = bytes(obj["data"])
            ptr = self.alloc(max(len(data), 1))
            if data:
                self.uc.mem_write(ptr, data)
            obj.setdefault("element_ptrs", {})[ptr] = len(data)
            return ptr
        if name in ("ReleaseByteArrayElements",
                    "ReleasePrimitiveArrayCritical"):
            if obj is not None and obj["data"] is not None \
                    and args[3] != 2:      # mode 2 = JNI_ABORT
                length = len(obj["data"])
                if length:
                    blob = bytes(self.uc.mem_read(args[2], length))
                    obj["data"][:] = blob
            return 0
        if name == "GetByteArrayRegion":
            if obj is None or obj["data"] is None:
                return 0
            start, length, buf = args[2], args[3], args[4]
            chunk = bytes(obj["data"][start:start + length])
            if chunk:
                self.uc.mem_write(buf, chunk)
            return 0
        if name == "SetByteArrayRegion":
            if obj is None or obj["data"] is None:
                return 0
            start, length, buf = args[2], args[3], args[4]
            self.events.append(f"set_byte_array_region:len_{length}")
            if length:
                blob = bytes(self.uc.mem_read(buf, length))
                end = min(start + length, len(obj["data"]))
                if end > start:
                    obj["data"][start:end] = blob[:end - start]
            return 0
        if name in ("GetStringUTFLength", "GetStringLength"):
            if obj is None or obj["data"] is None:
                return 0
            text = obj["data"]
            if name == "GetStringUTFLength":
                return len(text.encode("utf-8", errors="replace"))
            return len(text.encode("utf-16-le", errors="replace")) // 2
        if name in ("GetStringUTFChars",):
            if obj is None or obj["data"] is None:
                return 0
            blob = obj["data"].encode("utf-8", errors="replace") + b"\x00"
            ptr = self.alloc(len(blob))
            self.uc.mem_write(ptr, blob)
            return ptr
        if name in ("GetStringChars", "GetStringCritical"):
            if obj is None or obj["data"] is None:
                return 0
            blob = obj["data"].encode("utf-16-le",
                                      errors="replace") + b"\x00\x00"
            ptr = self.alloc(len(blob))
            self.uc.mem_write(ptr, blob)
            return ptr
        if name in ("ReleaseStringUTFChars", "ReleaseStringChars",
                    "ReleaseStringCritical"):
            return 0
        if name in ("GetStringUTFRegion", "GetStringRegion"):
            if obj is None or obj["data"] is None:
                return 0
            start, length, buf = args[2], args[3], args[4]
            text = obj["data"][start:start + length]
            blob = text.encode(
                "utf-8" if name == "GetStringUTFRegion" else "utf-16-le",
                errors="replace")
            if blob:
                self.uc.mem_write(buf, blob)
            return 0
        if name == "NewStringUTF":
            text = self.read_cstr(args[1], cap=4096)
            self.events.append(f"new_string_utf:len_{len(text)}")
            return self.new_obj("string", text)
        if name == "NewString":
            length = min(args[2], 4096)
            blob = bytes(self.uc.mem_read(args[1], length * 2)) \
                if length else b""
            text = blob.decode("utf-16-le", errors="replace")
            self.events.append(f"new_string:len_{len(text)}")
            return self.new_obj("string", text)
        if name == "NewObjectArray":
            return self.new_obj("object_array",
                                [0] * min(args[1], 4096))
        if name == "GetObjectArrayElement":
            if obj is not None and isinstance(obj["data"], list) \
                    and args[2] < len(obj["data"]):
                return obj["data"][args[2]]
            return 0
        if name == "NewDirectByteBuffer":
            length = min(args[2], 0x100000)
            return self.new_obj("direct_buffer", bytearray(length),
                                heap_ptr=args[1])
        if name == "GetDirectBufferAddress":
            if obj is not None:
                return obj.get("heap_ptr", 0)
            return 0
        if name == "GetDirectBufferCapacity":
            if obj is not None and obj["data"] is not None:
                return len(obj["data"])
            return 0
        # Call*Method / Get*Field / Set*Field families and anything
        # else: recorded shape, neutral return. Logic depending on a
        # real return value will diverge; that divergence is itself
        # recorded via status/phase shape, never hidden.
        self.unhandled_jni_slots[name] += 1
        return 0

    # -- libc imports --------------------------------------------------------
    def _dispatch_import(self, name):
        self.import_counts[name] += 1
        self.events.append(f"import:{name}")
        args = self.args()
        try:
            value = self._import_impl(name, args)
        except Exception:
            self.unhandled_imports[name] += 1
            value = 0
        if self.aborted:
            self.uc.emu_stop()
            return
        self.finish(value if value is not None else 0)

    def _import_impl(self, name, args):
        cap = 0x100000
        if name in ("memcpy", "memmove", "__memcpy_chk"):
            length = min(args[2], cap)
            if length:
                blob = bytes(self.uc.mem_read(args[1], length))
                self.uc.mem_write(args[0], blob)
            return args[0]
        if name in ("memset", "__memset_chk"):
            length = min(args[2], cap)
            if length:
                self.uc.mem_write(args[0],
                                  bytes([args[1] & 0xFF]) * length)
            return args[0]
        if name in ("memcmp", "bcmp", "CRYPTO_memcmp"):
            length = min(args[2], cap)
            left = bytes(self.uc.mem_read(args[0], length)) if length \
                else b""
            right = bytes(self.uc.mem_read(args[1], length)) if length \
                else b""
            return (left > right) - (left < right)
        if name == "memchr":
            length = min(args[2], cap)
            blob = bytes(self.uc.mem_read(args[0], length)) if length \
                else b""
            idx = blob.find(bytes([args[1] & 0xFF]))
            return args[0] + idx if idx >= 0 else 0
        if name in ("strlen", "__strlen_chk"):
            return len(self.read_cstr(args[0], cap=cap))
        if name == "strnlen":
            return min(len(self.read_cstr(args[0], cap=cap)),
                       args[1])
        if name in ("strcmp", "strncmp"):
            left = self.read_cstr(args[0])
            right = self.read_cstr(args[1])
            if name == "strncmp":
                left, right = left[:args[2]], right[:args[2]]
            return (left > right) - (left < right)
        if name in ("strcpy", "strncpy", "strcat"):
            text = self.read_cstr(args[1], cap=4096)
            blob = text.encode("utf-8", errors="replace") + b"\x00"
            if name == "strncpy":
                blob = blob[:args[2]]
            dest = args[0]
            if name == "strcat":
                dest += len(self.read_cstr(args[0], cap=4096))
            if blob:
                self.uc.mem_write(dest, blob)
            return args[0]
        if name in ("malloc", "aligned_alloc", "memalign"):
            size = args[0] if name == "malloc" else args[1]
            return self.alloc(min(size, cap))
        if name == "calloc":
            return self.alloc(min(args[0] * args[1], cap))
        if name == "realloc":
            size = min(args[1], cap)
            ptr = self.alloc(size)
            if args[0] and size:
                blob = bytes(self.uc.mem_read(args[0], size))
                self.uc.mem_write(ptr, blob)
            return ptr
        if name == "free":
            return 0
        if name in ("abort", "exit", "_exit", "__stack_chk_fail",
                    "__assert_fail"):
            self.aborted = name
            return 0
        if name in ("time",):
            return 1700000000        # fixed synthetic clock
        if name in ("clock_gettime", "gettimeofday"):
            if args[1] if name == "clock_gettime" else args[0]:
                ptr = args[1] if name == "clock_gettime" else args[0]
                self.uc.mem_write(ptr, struct.pack("<qq", 1700000000, 0))
            return 0
        if name in ("getrandom", "arc4random_buf", "RAND_bytes",
                    "getentropy"):
            ptr = args[0]
            length = min(args[1], cap)
            pattern = bytes((i * 31 + 7) & 0xFF for i in range(length))
            if pattern:
                self.uc.mem_write(ptr, pattern)
            return length if name == "getrandom" else 0
        if name in ("rand", "random"):
            return 42                # fixed synthetic value
        if name == "getauxval":
            return 0
        if name == "sysconf":
            return 4096
        if name in ("mmap", "mmap64"):
            return self.alloc(min(args[1], cap))
        if name in ("snprintf", "vsnprintf", "__snprintf_chk"):
            if args[0] and args[1]:
                self.uc.mem_write(args[0], b"\x00")
            return 0
        if name in ("__cxa_atexit", "__cxa_finalize", "pthread_once",
                    "pthread_mutex_lock", "pthread_mutex_unlock",
                    "pthread_create", "pthread_join", "mprotect",
                    "munmap", "close", "__android_log_print",
                    "__android_log_write", "__android_log_vprint",
                    "srand", "dlclose"):
            return 0
        if name == "dlopen":
            return self.alloc(64)
        self.unhandled_imports[name] += 1
        return 0


def _compressed_phases(events, cap=80):
    out = []
    for event in events:
        if not out or out[-1] != event:
            out.append(event)
    return out[:cap]


def _synthetic_bytes(length):
    return bytes((i * 7 + 1) & 0xFF for i in range(length))


def _synthetic_string(length):
    return ("synthetic-input-" * 8)[:length]


def _run_instance(data, elf, jni_entries, functions, entry_name,
                  make_args, instruction_cap, run_timeout_ms,
                  second_call=False):
    """Fresh instance: init_array -> JNI_OnLoad -> entry (x2 when
    second_call). Returns a shape record; '_output_bytes' is internal
    (equality checks by the caller) and stripped before output."""
    harness = _Harness(data, elf, jni_entries, functions,
                       instruction_cap, run_timeout_ms)
    record = {"entry": entry_name, "lifecycle": {}}
    init_statuses = []
    for ptr in elf.get("init_array", []):
        status, _x0 = harness.call(ptr, [0, 0, 0])
        init_statuses.append(status)
    record["lifecycle"]["init_array_statuses"] = init_statuses
    onload = next((s for s in elf.get("exports", [])
                   if s["name"] == "JNI_OnLoad" and s["value"]), None)
    if onload is not None:
        status, x0 = harness.call(onload["value"],
                                  [harness.vm_ptr, 0])
        record["lifecycle"]["jni_onload"] = {
            "status": status,
            "return_value": x0 if x0 <= 0x100000 else "large",
            "registered_captured": list(harness.registered),
        }
    else:
        record["lifecycle"]["jni_onload"] = {"status": "no_export"}
    entry = next((e for e in jni_entries if e["name"] == entry_name),
                 None)
    if entry is None:
        record["status"] = "entry_not_in_table"
        return record
    calls = []
    for call_index in range(2 if second_call else 1):
        arg_values, input_shape = make_args(harness)
        events_before = len(harness.events)
        globals_before = len(harness.global_write_addrs)
        status, x0 = harness.call(entry["fn_vaddr"], arg_values)
        call = {
            "call_index": call_index,
            "input_shape": input_shape,
            "status": status,
            "return_raw_small": x0 if x0 <= 0x100000 else "large",
            "phase_sequence": _compressed_phases(
                harness.events[events_before:]),
            "new_global_write_addrs": (
                len(harness.global_write_addrs) - globals_before),
        }
        if entry_name == "d":
            obj = harness.objects.get(x0)
            if obj is not None and obj["data"] is not None:
                call["output_kind"] = obj["kind"]
                call["output_length"] = len(obj["data"])
                call["_output_bytes"] = bytes(obj["data"])
            else:
                call["output_kind"] = "null_or_unknown_handle"
                call["output_length"] = None
        elif entry_name == "e":
            signed = x0 & 0xFFFFFFFF
            if signed >= 0x80000000:
                signed -= 0x100000000
            call["return_int"] = signed if abs(signed) <= 1000000 \
                else "large_magnitude"
        elif entry_name == "f":
            call["return_boolean"] = bool(x0 & 0xFF)
        calls.append(call)
    record["calls"] = calls
    record["jni_slot_counts"] = dict(harness.jni_slot_counts.most_common())
    record["import_counts"] = dict(harness.import_counts.most_common())
    record["unhandled_jni_slots"] = dict(
        harness.unhandled_jni_slots.most_common())
    record["unhandled_imports"] = dict(
        harness.unhandled_imports.most_common())
    record["global_write_distinct_addrs_total"] = len(
        harness.global_write_addrs)
    record["invalid_mem"] = harness.invalid_mem
    record["exception_pending_at_end"] = harness.exception_pending
    return record


def emulation_leg(data, elf, jni_table, functions, capstone_summary,
                  instruction_cap, run_timeout_ms, deadline):
    try:
        import unicorn
    except Exception as exc:
        return {
            "status": "unicorn_unavailable",
            "error": repr(exc)[:300],
            "pin": UNICORN_PIN,
            "verdict": "symbolic_only",
            "note": "capstone CFG census above is the fallback "
                    "evidence; install the pinned unicorn in the "
                    "workflow to enable synthetic emulation",
        }
    version = getattr(unicorn, "__version__", "unknown")
    jni_entries = jni_table.get("entries", [])
    out = {
        "status": "ok",
        "unicorn_version": version,
        "unicorn_pin": UNICORN_PIN,
        "capstone_pin": CAPSTONE_PIN,
        "instruction_cap_per_call": instruction_cap,
        "run_timeout_ms_per_call": run_timeout_ms,
        "input_policy": "fixed synthetic matrix only; no adaptive "
                        "search; d() output never emitted, hashed, "
                        "or fed into f(); no real app data",
        "runs": {},
    }
    if not jni_entries:
        out["status"] = "no_jni_table_entries"
        out["verdict"] = "emulation_infeasible_no_table"
        return out

    def args_d(harness):
        return [harness.env_ptr, harness.new_obj("object", bytearray())], \
            {"inputs": []}

    def args_e(harness):
        return [harness.env_ptr, harness.new_obj("object", bytearray())], \
            {"inputs": []}

    def make_args_f(byte_len, str1_len, str2_len, int_value,
                    null_bytes=False, null_string=False):
        def make(harness):
            byte_obj = 0 if null_bytes else harness.new_obj(
                "byte_array", bytearray(_synthetic_bytes(byte_len)))
            str1 = 0 if null_string else harness.new_obj(
                "string", _synthetic_string(str1_len))
            str2 = harness.new_obj("string",
                                   _synthetic_string(str2_len))
            shape = {"byte_array_length": None if null_bytes else byte_len,
                     "string1_length": None if null_string else str1_len,
                     "string2_length": str2_len,
                     "int_value": int_value}
            return [harness.env_ptr,
                    harness.new_obj("object", bytearray()),
                    byte_obj, str1, str2,
                    int_value & 0xFFFFFFFFFFFFFFFF], shape
        return make

    runs = out["runs"]
    if time.time() < deadline:
        runs["d_fresh_1"] = _run_instance(
            data, elf, jni_entries, functions, "d", args_d,
            instruction_cap, run_timeout_ms, second_call=True)
        runs["d_fresh_2"] = _run_instance(
            data, elf, jni_entries, functions, "d", args_d,
            instruction_cap, run_timeout_ms)
        runs["e_fresh_1"] = _run_instance(
            data, elf, jni_entries, functions, "e", args_e,
            instruction_cap, run_timeout_ms, second_call=True)
        runs["e_fresh_2"] = _run_instance(
            data, elf, jni_entries, functions, "e", args_e,
            instruction_cap, run_timeout_ms)
    f_cases = [
        (0, 0, 0, 0), (1, 1, 1, 0), (16, 15, 15, 0), (32, 15, 15, 0),
        (32, 15, 15, 1), (32, 15, 15, -1), (33, 15, 15, 0),
        (64, 32, 32, 2), (32, 0, 0, 0), (32, 15, 15, 54),
    ]
    f_runs = []
    for index, (blen, s1, s2, ival) in enumerate(f_cases):
        if time.time() >= deadline:
            break
        f_runs.append(_run_instance(
            data, elf, jni_entries, functions, "f",
            make_args_f(blen, s1, s2, ival),
            instruction_cap, run_timeout_ms,
            second_call=(index == 3)))
    if time.time() < deadline:
        f_runs.append(_run_instance(
            data, elf, jni_entries, functions, "f",
            make_args_f(32, 15, 15, 0, null_bytes=True),
            instruction_cap, run_timeout_ms))
        f_runs.append(_run_instance(
            data, elf, jni_entries, functions, "f",
            make_args_f(32, 15, 15, 0, null_string=True),
            instruction_cap, run_timeout_ms))
        # Determinism repeat of the central case in a fresh instance.
        f_runs.append(_run_instance(
            data, elf, jni_entries, functions, "f",
            make_args_f(32, 15, 15, 0),
            instruction_cap, run_timeout_ms))
    runs["f_matrix"] = f_runs

    # Determinism + length contract (bytes compared in memory only).
    def first_call(run):
        calls = (run or {}).get("calls") or []
        return calls[0] if calls else {}

    d1, d2 = first_call(runs.get("d_fresh_1")), first_call(
        runs.get("d_fresh_2"))
    d_second = ((runs.get("d_fresh_1") or {}).get("calls") or [None, None])
    d_second = d_second[1] if len(d_second) > 1 else {}
    e1, e2 = first_call(runs.get("e_fresh_1")), first_call(
        runs.get("e_fresh_2"))
    f_central = [first_call(r) for r in f_runs
                 if (first_call(r).get("input_shape") or {}).get(
                     "byte_array_length") == 32
                 and (first_call(r).get("input_shape") or {}).get(
                     "int_value") == 0
                 and (first_call(r).get("input_shape") or {}).get(
                     "string1_length") == 15]
    out["length_contract"] = {
        "d_output_lengths_observed": sorted({
            c.get("output_length") for c in (d1, d2, d_second or {})
            if c.get("output_length") is not None}),
        "d_output_kind": d1.get("output_kind"),
        "e_return_values_observed": sorted({
            str(c.get("return_int")) for c in (e1, e2)
            if c.get("return_int") is not None}),
        "f_matrix": [
            {"input_shape": first_call(r).get("input_shape"),
             "status": first_call(r).get("status"),
             "return_boolean": first_call(r).get("return_boolean")}
            for r in f_runs],
        "note": "lengths/booleans for synthetic inputs only; the "
                "contract for real inputs is not established",
    }
    out["determinism"] = {
        "d_fresh_instances_output_equal": (
            d1.get("_output_bytes") is not None
            and d1.get("_output_bytes") == d2.get("_output_bytes")),
        "d_same_instance_second_call_equal": (
            d1.get("_output_bytes") is not None
            and (d_second or {}).get("_output_bytes")
            == d1.get("_output_bytes")),
        "d_output_lengths_equal": (
            d1.get("output_length") is not None
            and d1.get("output_length") == d2.get("output_length")),
        "e_fresh_instances_equal": (
            e1.get("return_int") is not None
            and e1.get("return_int") == e2.get("return_int")),
        "f_central_case_repeats": len(f_central),
        "f_central_case_booleans_equal": (
            len({c.get("return_boolean") for c in f_central}) == 1
            if f_central else None),
        "f_central_case_phase_sequences_equal": (
            len({tuple(c.get("phase_sequence") or [])
                 for c in f_central}) == 1 if f_central else None),
        "note": "equality of synthetic-run outputs compared in "
                "memory; output contents never emitted",
    }
    # State-machine shape: aggregate phase transitions per entry.
    transitions = collections.Counter()
    entry_phases = {}
    for label, run in (("d", runs.get("d_fresh_1")),
                       ("e", runs.get("e_fresh_1"))):
        seq = first_call(run).get("phase_sequence") or []
        entry_phases[label] = seq
        for src, dst in zip(seq, seq[1:]):
            transitions[f"{src} -> {dst}"] += 1
    if f_runs:
        seq = first_call(f_runs[3]).get("phase_sequence") \
            if len(f_runs) > 3 else []
        entry_phases["f_central_case"] = seq
        for src, dst in zip(seq, seq[1:]):
            transitions[f"{src} -> {dst}"] += 1
    out["state_machine_shape"] = {
        "entry_phase_sequences": entry_phases,
        "transition_counts": dict(transitions.most_common(60)),
        "persistent_state_signal": {
            "d_second_call_equal": out["determinism"][
                "d_same_instance_second_call_equal"],
            "global_write_addrs_d_run": (runs.get("d_fresh_1") or {}).get(
                "global_write_distinct_addrs_total"),
            "interpretation": "equal second-call output in one "
                              "instance is consistent with a pure "
                              "producer (or idempotent state); "
                              "global writes include GOT/relocation "
                              "and any cached state, so persistence "
                              "is not proven either way",
        },
        "caveat": "phases are observed JNI/import/internal-call "
                  "events under synthetic inputs behind a fake "
                  "JNIEnv; unhandled JNI slots return neutral "
                  "values, so paths depending on real Java objects "
                  "diverge from on-device behaviour",
    }

    # Direct hash-core ABI hypotheses (bounded, documented, synthetic).
    out["hash_core_direct"] = _hash_core_direct(
        data, elf, jni_entries, functions, capstone_summary,
        instruction_cap, run_timeout_ms, deadline)

    completed = sum(
        1 for run in [runs.get("d_fresh_1"), runs.get("e_fresh_1")]
        + f_runs
        if first_call(run).get("status") == "returned")
    total = 2 + len(f_runs)
    out["completion"] = {"entry_calls_returned": completed,
                         "entry_calls_attempted": total}
    out["verdict"] = (
        "emulation_shape_established" if completed == total and total
        else "emulation_partial" if completed
        else "emulation_infeasible")
    out["blockers"] = [
        "fake JNIEnv: Call*Method/Get*Field and other unhandled "
        "slots return neutral values (counts recorded per run); "
        "any path depending on real Java return values diverges",
        "string encoding at the boundary is observed only through "
        "which getter slots fire under synthetic ASCII strings; "
        "modified-UTF-8 vs UTF-16 for non-ASCII real inputs is "
        "not established",
        "compared/expected value source remains undetermined and "
        "is not extracted; synthetic boolean outcomes do not "
        "reveal it",
        "timing, threading, and Android linker/init order beyond "
        ".init_array + JNI_OnLoad are not modelled",
    ]
    return out


def _hash_core_direct(data, elf, jni_entries, functions,
                      capstone_summary, instruction_cap,
                      run_timeout_ms, deadline):
    """Bounded ABI hypotheses for the top hash-core candidate.
    Synthetic buffers with canaries; outputs compared in memory to
    the public SHA-256 of a synthetic input (boolean only)."""
    candidates = (capstone_summary or {}).get("hash_core_candidates") \
        or []
    if not candidates:
        return {"status": "no_candidate",
                "verdict": "core_not_located_statically"}
    top = candidates[0]
    start = top["start_vaddr"]
    rec = (functions or {}).get(start) or {}
    arity_hint = (max(rec.get("arg_regs_read_early") or [0]) + 1)
    attempts = []

    def fresh_harness():
        harness = _Harness(data, elf, jni_entries, functions,
                           instruction_cap, run_timeout_ms)
        for ptr in elf.get("init_array", []):
            harness.call(ptr, [0, 0, 0])
        return harness

    iv = bytes.fromhex(
        "6a09e667bb67ae853c6ef372a54ff53a"
        "510e527f9b05688c1f83d9ab5be0cd19")
    canary = b"\xa5" * 480

    def changed_bucket(before, after):
        changed = sum(1 for a, b in zip(before, after) if a != b)
        if changed == 0:
            return "0"
        if changed <= 8:
            return "1-8"
        if changed <= 32:
            return "9-32"
        if changed <= 128:
            return "33-128"
        return ">128"

    # Hypothesis A: compression(state32, block64).
    if arity_hint >= 2 and time.time() < deadline:
        results = []
        for _repeat in range(2):
            harness = fresh_harness()
            state = harness.alloc(512)
            block = harness.alloc(512)
            harness.uc.mem_write(state, iv + canary)
            harness.uc.mem_write(
                block, _synthetic_bytes(64) + canary[:448])
            status, _x0 = harness.call(start, [state, block])
            after = bytes(harness.uc.mem_read(state, 512))
            results.append((status, after))
        attempts.append({
            "hypothesis": "compression(state_ptr, block_ptr)",
            "statuses": [r[0] for r in results],
            "state_changed_bucket": changed_bucket(
                iv + canary, results[0][1]),
            "canary_beyond_32_changed": results[0][1][32:] != canary,
            "deterministic": results[0][1] == results[1][1],
        })
    # Hypotheses B/C: one-shot hash with a public synthetic input.
    expected = hashlib.sha256(b"abc").digest()
    for label, order in (("oneshot(out_ptr, data_ptr, len)", "out_first"),
                         ("oneshot(data_ptr, len, out_ptr)", "data_first")):
        if arity_hint < 3 or time.time() >= deadline:
            continue
        harness = fresh_harness()
        out_buf = harness.alloc(512)
        data_buf = harness.alloc(512)
        harness.uc.mem_write(out_buf, b"\x00" * 32 + canary)
        harness.uc.mem_write(data_buf, b"abc" + canary[:509])
        if order == "out_first":
            arg_values = [out_buf, data_buf, 3]
        else:
            arg_values = [data_buf, 3, out_buf]
        status, _x0 = harness.call(start, arg_values)
        after = bytes(harness.uc.mem_read(out_buf, 512))
        attempts.append({
            "hypothesis": label,
            "statuses": [status],
            "output_matches_standard_sha256_of_synthetic": (
                after[:32] == expected),
            "output_changed_bucket": changed_bucket(
                b"\x00" * 32 + canary, after),
            "canary_beyond_32_changed": after[32:] != canary,
        })
    matched = any(a.get("output_matches_standard_sha256_of_synthetic")
                  for a in attempts)
    return {
        "status": "attempted",
        "candidate_start_vaddr": start,
        "candidate_score": top.get("score"),
        "arity_hint_from_early_arg_regs": arity_hint,
        "attempts": attempts,
        "verdict": ("standard_sha256_oneshot_confirmed_synthetic"
                    if matched else
                    "core_abi_not_established (f()-path emulation "
                    "above still exercises the core in situ; a "
                    "wrong-ABI fault here is shape evidence, not "
                    "a script failure)"),
        "note": "fixed documented hypotheses only; no search over "
                "inputs, offsets, or ABIs beyond these",
    }


def _strip_internal(obj):
    if isinstance(obj, dict):
        return {k: _strip_internal(v) for k, v in obj.items()
                if not (isinstance(k, str) and k.startswith("_"))}
    if isinstance(obj, list):
        return [_strip_internal(v) for v in obj]
    return obj


def render_md(doc):
    sections = doc.get("sections") or {}
    elf = sections.get("elf") or {}
    table = sections.get("jni_table") or {}
    census = sections.get("capstone_census") or {}
    emu = sections.get("emulation") or {}
    lines = [
        "# Cricfy RE round 5 -- slice C native emulation shape",
        "",
        f"- APK gate: `{doc.get('apk_gate')}`",
        f"- Library: `lib/arm64-v8a/{PROFILE_LIB}` "
        f"({elf.get('size_bytes')} bytes, sha256 prefix "
        f"`{elf.get('sha256_prefix16')}`)",
        f"- Imports ({elf.get('import_count')}): "
        f"{', '.join(elf.get('import_names') or [])}",
        f"- JNI table entries re-derived: {table.get('entry_count')} "
        f"(runs: {table.get('table_runs')})",
        f"- Expected JNI check: {table.get('expected_jni_check')}",
        f"- Capstone census: {census.get('status')}, functions "
        f"{census.get('function_count_discovered')} "
        f"({census.get('function_count_verdict')}), hash-core "
        f"candidates {census.get('hash_core_candidates')}",
        f"- Emulation: {emu.get('status')}, verdict "
        f"`{emu.get('verdict')}`, completion {emu.get('completion')}",
        f"- Pins: {UNICORN_PIN}, {CAPSTONE_PIN} "
        f"(observed unicorn {emu.get('unicorn_version')}, capstone "
        f"{census.get('capstone_version')})",
        "",
        "## Length contract (synthetic inputs only)",
        "",
        f"```json\n{json.dumps(emu.get('length_contract'), indent=2)}\n```",
        "",
        "## Determinism",
        "",
        f"```json\n{json.dumps(emu.get('determinism'), indent=2)}\n```",
        "",
        "## State-machine shape (observed phases)",
        "",
        f"```json\n{json.dumps(emu.get('state_machine_shape'), indent=2)}\n```",
        "",
        "## Hash core (direct ABI hypotheses)",
        "",
        f"```json\n{json.dumps(emu.get('hash_core_direct'), indent=2)}\n```",
        "",
        "## Boundary",
        "",
        "Shape only: no bypass/patch/key extraction. d() output "
        "bytes never emitted or fed into f(); fixed synthetic "
        "matrix, no adaptive search; fake-JNIEnv divergence "
        "recorded per run in the JSON.",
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
    parser.add_argument("--out-dir", default="out")
    parser.add_argument("--abi", default="arm64-v8a")
    parser.add_argument("--instruction-cap", type=int, default=500000)
    parser.add_argument("--run-timeout-ms", type=int, default=5000)
    parser.add_argument("--deadline-seconds", type=int, default=600)
    args = parser.parse_args(argv)
    deadline = time.time() + max(30, min(args.deadline_seconds, 3600))
    instruction_cap = max(10000, min(args.instruction_cap, 5000000))
    run_timeout_ms = max(100, min(args.run_timeout_ms, 60000))

    apk_path = Path(args.apk)
    # Hash gate: the only nonzero exit.
    try:
        blob = apk_path.read_bytes()
    except OSError as exc:
        print(f"::error::native5: APK unreadable: {exc}",
              file=sys.stderr)
        return 2
    actual_sha = hashlib.sha256(blob).hexdigest()
    if len(blob) != APK_EXPECTED_SIZE \
            or actual_sha != APK_EXPECTED_SHA256:
        print(f"::error::native5: APK hash gate failed "
              f"(size {len(blob)} vs {APK_EXPECTED_SIZE}, sha256 "
              f"prefix {actual_sha[:16]})", file=sys.stderr)
        return 2

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    sections = {}
    holder = {}

    def do_extract():
        inventory = []
        target = None
        with zipfile.ZipFile(apk_path) as zf:
            for info in sorted(zf.infolist(),
                               key=lambda i: i.filename):
                name = info.filename
                if name.startswith("lib/") and name.endswith(".so"):
                    parts = name.split("/")
                    abi = parts[1] if len(parts) > 2 else "(unknown)"
                    inventory.append({"abi": abi, "basename": parts[-1],
                                      "size_bytes": info.file_size})
                    if abi == args.abi and parts[-1] == PROFILE_LIB:
                        target = zf.read(name)
        holder["so_bytes"] = target
        return {"libraries": inventory,
                "target": f"lib/{args.abi}/{PROFILE_LIB}",
                "target_present": target is not None,
                "target_size_bytes": len(target) if target else None}

    run_section("inventory", do_extract, sections)
    so_bytes = holder.get("so_bytes")
    if so_bytes is None:
        doc = {"tool": "native5.py", "round": 5, "slice": "C (native)",
               "apk_gate": "pass",
               "sections": sections,
               "verdict": "target_library_missing"}
        doc = redact_obj(_strip_internal(doc))
        doc["residual_scan"] = residual_scan(doc)
        (out_dir / "native5.json").write_text(
            json.dumps(doc, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8")
        (out_dir / "native5.md").write_text(render_md(doc),
                                            encoding="utf-8")
        print("native5: target library missing (recorded)")
        return 0

    elf = parse_elf(so_bytes)
    holder["elf"] = elf
    sections["elf"] = elf_public_summary(elf)

    def do_strings():
        summary, by_vaddr = scan_strings_and_constants(so_bytes, elf)
        holder["strings_by_vaddr"] = by_vaddr
        holder["k_vaddrs"] = [h["vaddr"] for h in
                              summary["sha256_k_locations"]
                              if h["vaddr"] is not None]
        holder["iv_vaddrs"] = [h["vaddr"] for h in
                               summary["sha256_iv_locations"]
                               if h["vaddr"] is not None]
        return summary

    run_section("strings_constants", do_strings, sections)

    def do_table():
        table = scan_jni_table(so_bytes, elf,
                               holder.get("strings_by_vaddr") or {})
        holder["jni_table"] = table
        return table

    run_section("jni_table", do_table, sections)

    def do_census():
        summary, functions = capstone_census(
            so_bytes, elf,
            (holder.get("jni_table") or {}).get("entries", []),
            holder.get("strings_by_vaddr") or {},
            holder.get("k_vaddrs") or [], holder.get("iv_vaddrs") or [],
            deadline)
        holder["functions"] = functions
        holder["capstone_summary"] = summary
        return summary

    run_section("capstone_census", do_census, sections)

    def do_emulation():
        return emulation_leg(
            so_bytes, elf, holder.get("jni_table") or {},
            holder.get("functions") or {},
            holder.get("capstone_summary") or {},
            instruction_cap, run_timeout_ms, deadline)

    run_section("emulation", do_emulation, sections)

    def do_expected():
        checks = []
        census = holder.get("capstone_summary") or {}
        checks.append({
            "check": "arm64 function count",
            "expected_round4": EXPECTED_FUNCTION_COUNT_ARM64,
            "observed": census.get("function_count_discovered"),
            "verdict": census.get("function_count_verdict")})
        checks.append({
            "check": "import count",
            "expected_round4": EXPECTED_IMPORT_COUNT,
            "observed": len(elf.get("import_names", [])),
            "verdict": ("match" if len(elf.get("import_names", []))
                        == EXPECTED_IMPORT_COUNT else "differs")})
        checks.append({
            "check": "stack canary import",
            "expected_round4": False,
            "observed": "__stack_chk_fail" in elf.get("import_names", []),
            "verdict": ("match" if "__stack_chk_fail"
                        not in elf.get("import_names", []) else "differs")})
        emu = sections.get("emulation") or {}
        onload = ((emu.get("runs") or {}).get("d_fresh_1") or {}) \
            .get("lifecycle", {}).get("jni_onload", {})
        captured = {(e.get("name"), e.get("signature"))
                    for e in onload.get("registered_captured") or []}
        static_entries = {(e["name"], e["signature"]) for e in
                          (holder.get("jni_table") or {}).get(
                              "entries", [])}
        checks.append({
            "check": "RegisterNatives capture vs static table scan",
            "expected_round4": "same name/signature set",
            "observed": {"captured": sorted(captured),
                         "static": sorted(static_entries)},
            "verdict": ("match" if captured and captured == static_entries
                        else "differs_or_not_captured")})
        return {"checks": checks}

    run_section("expected_checks", do_expected, sections)

    emu = sections.get("emulation") or {}
    census = sections.get("capstone_census") or {}
    if emu.get("verdict") == "emulation_shape_established":
        verdict = "emulation_shape_established"
    elif emu.get("verdict") == "emulation_partial":
        verdict = "emulation_partial_symbolic_complete" \
            if census.get("status") == "ok" else "emulation_partial"
    elif census.get("status") == "ok":
        verdict = "symbolic_only"
    else:
        verdict = "elf_table_census_only"
    doc = {
        "tool": "native5.py",
        "round": 5,
        "slice": "C (native emulation + symbolic census)",
        "apk_gate": "pass",
        "apk_size_bytes": len(blob),
        "apk_sha256_prefix16": actual_sha[:16],
        "boundary": "shape only; synthetic inputs; no bypass/patch/"
                    "key extraction; d() output length+equality only",
        "pins": {"unicorn": UNICORN_PIN, "capstone": CAPSTONE_PIN},
        "sections": sections,
        "section_errors": sorted(
            name for name, sec in sections.items()
            if isinstance(sec, dict) and "error" in sec
            and name != "elf"),
        "verdict": verdict,
    }
    doc = redact_obj(_strip_internal(doc))
    doc["residual_scan"] = residual_scan(doc)
    json_text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    md_text = render_md(doc)
    final_scan = residual_scan(json_text + md_text)
    if final_scan != doc["residual_scan"]:
        doc["residual_scan"] = final_scan
        json_text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
        md_text = render_md(doc)
    (out_dir / "native5.json").write_text(json_text, encoding="utf-8")
    (out_dir / "native5.md").write_text(md_text, encoding="utf-8")
    print(f"native5: wrote {out_dir / 'native5.json'} + "
          f"{out_dir / 'native5.md'} (verdict={verdict}, "
          f"residual_total={doc['residual_scan'].get('total')}, "
          f"section_errors={doc['section_errors']})", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
