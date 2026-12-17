#!/usr/bin/env python3
"""Deep RE round 3 (native / Ghidra) for the Cricfy TV APK. CI only.

Consumes the APK zip (and, when available, an extracted Ghidra install)
and writes derived, redacted evidence only:

  <out-dir>/deep3-native.json   sections below, machine readable
  <out-dir>/deep3-native.md     human summary of the same

Sections:
  1. inventory    every lib/<abi>/*.so in the APK (all ABIs listed);
                  arm64-v8a + armeabi-v7a copies are extracted to a
                  temporary work dir for analysis and never written
                  to the artifact/out dir.
  2. elf_census   per extracted library: ELF header/program headers/
                  sections, dynamic symbols split into export/import
                  categories, DT_NEEDED/SONAME, hardening shape
                  (RELRO/NX/canary/fortify), printable-string
                  categories + allowlisted safe labels, crypto
                  constant byte-pattern presence labels, and JNI
                  surface (JNI_OnLoad/Java_* exports, JNI signature
                  strings, RegisterNatives references).
  3. ghidra       headless Ghidra census (re/ghidra_census.py) for
                  arm64 + arm32 libdatastore_profile.so and arm64
                  libdatastore_shared_counter.so: function census,
                  JNINativeMethod table recovery, hash self-check
                  flow shape, string-xref and import-call censuses.
                  Absence/failure is recorded honestly; the ELF
                  census is emitted regardless.

Ghidra pin (coordinator decision): Ghidra 11.4.2
(ghidra_11.4.2_PUBLIC_20250826.zip, SHA-256
795a02076af16257bd6f3f4736c4fc152ce9ff1f95df35cd47e2adc086e037a6,
JDK 21; the workflow downloads + hash-verifies it and already sets
Temurin 21). 11.4.2 is pinned instead of 12.2 because its Jython
scripting + plain analyzeHeadless path is the reliable one; 12.x
moves scripting to PyGhidra, whose bootstrap (separate Python
runtime provisioning inside the headless launcher) is an avoidable
failure mode in CI. ghidra_census.py is therefore written in Jython
(Python 2) syntax.

Round-2 fix: deep.py elf_detail read the 64-bit e_shoff at offset
0x20, which is e_phoff in ELF64 (e_shoff is at 0x28; 0x20 is correct
only for ELF32), so 64-bit section parsing walked program-header
bytes as section headers and died with IndexError/struct.error on
out-of-range offsets. This parser reads each class at its correct
offsets and bounds-checks every header, table, string and entry;
truncation is recorded, never raised.

HARD BOUNDARY: structure/flow only. No bypass/patch detail, no keys,
tokens or URL values. JNI method names/signatures are structure and
may be emitted. Other strings are categories/counts plus allowlisted
safe labels only. Crypto constants are algorithm-presence labels
(pattern length + file offsets), never key material. A final
redaction sweep (copied from re/deep.py) runs over every output byte.

Robustness: each section is isolated; a failing section records its
error and the rest still write. Exit 0 whenever outputs could be
written -- only the workflow's APK hash gate is fatal.

Stdlib only.
"""

import argparse
import collections
import hashlib
import json
import math
import os
import re
import struct
import subprocess
import sys
import tempfile
import traceback
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

ANALYZE_ABIS = ("arm64-v8a", "armeabi-v7a")
GHIDRA_TARGETS = (
    ("arm64-v8a", "libdatastore_profile.so"),
    ("armeabi-v7a", "libdatastore_profile.so"),
    ("arm64-v8a", "libdatastore_shared_counter.so"),
)
MAX_SECTIONS = 4096
MAX_PROGRAM_HEADERS = 1024
MAX_SYMBOLS = 200000
MAX_DYNAMIC_ENTRIES = 4096
MAX_LIST = 200

# --------------------------------------------------------------------------
# Redaction (minimal standalone copy from re/deep.py)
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
# Bounded ELF parsing. Every read goes through can_read/unpack_at; a
# malformed or truncated table records a note instead of raising.
# --------------------------------------------------------------------------

ELF_MACHINES = {3: "x86", 40: "ARM", 62: "x86_64", 183: "AArch64", 243: "RISC-V"}
ELF_TYPES = {0: "ET_NONE", 1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}
SECTION_TYPES = {
    0: "SHT_NULL", 1: "SHT_PROGBITS", 2: "SHT_SYMTAB", 3: "SHT_STRTAB",
    4: "SHT_RELA", 5: "SHT_HASH", 6: "SHT_DYNAMIC", 7: "SHT_NOTE",
    8: "SHT_NOBITS", 9: "SHT_REL", 11: "SHT_DYNSYM", 14: "SHT_INIT_ARRAY",
    15: "SHT_FINI_ARRAY", 16: "SHT_PREINIT_ARRAY", 17: "SHT_GROUP",
    18: "SHT_SYMTAB_SHNDX", 0x6FFFFFF6: "SHT_GNU_HASH",
    0x6FFFFFF7: "SHT_GNU_LIBLIST", 0x6FFFFFFD: "SHT_GNU_verdef",
    0x6FFFFFFE: "SHT_GNU_verneed", 0x6FFFFFFF: "SHT_GNU_versym",
    0x70000001: "SHT_ARM_EXIDX", 0x70000002: "SHT_ARM_PREEMPTMAP",
    0x70000003: "SHT_ARM_ATTRIBUTES",
}
SEGMENT_TYPES = {
    0: "PT_NULL", 1: "PT_LOAD", 2: "PT_DYNAMIC", 3: "PT_INTERP",
    4: "PT_NOTE", 6: "PT_PHDR", 7: "PT_TLS", 0x6474E550: "PT_GNU_EH_FRAME",
    0x6474E551: "PT_GNU_STACK", 0x6474E552: "PT_GNU_RELRO",
    0x6474E553: "PT_GNU_PROPERTY", 0x70000001: "PT_ARM_EXIDX",
}
DYNAMIC_TAGS = {
    0: "DT_NULL", 1: "DT_NEEDED", 2: "DT_PLTRELSZ", 3: "DT_PLTGOT",
    4: "DT_HASH", 5: "DT_STRTAB", 6: "DT_SYMTAB", 7: "DT_RELA",
    8: "DT_RELASZ", 9: "DT_RELAENT", 10: "DT_STRSZ", 11: "DT_SYMENT",
    12: "DT_INIT", 13: "DT_FINI", 14: "DT_SONAME", 15: "DT_RPATH",
    16: "DT_SYMBOLIC", 17: "DT_REL", 18: "DT_RELSZ", 19: "DT_RELENT",
    20: "DT_PLTREL", 21: "DT_DEBUG", 22: "DT_TEXTREL", 23: "DT_JMPREL",
    24: "DT_BIND_NOW", 25: "DT_INIT_ARRAY", 26: "DT_FINI_ARRAY",
    27: "DT_INIT_ARRAYSZ", 28: "DT_FINI_ARRAYSZ", 29: "DT_RUNPATH",
    30: "DT_FLAGS", 32: "DT_PREINIT_ARRAY", 33: "DT_PREINIT_ARRAYSZ",
    0x6FFFFFFB: "DT_FLAGS_1", 0x6FFFFDF8: "DT_GNU_HASH",
    0x6FFFFFF0: "DT_VERSYM", 0x6FFFFFFC: "DT_VERDEF",
    0x6FFFFFFD: "DT_VERDEFNUM", 0x6FFFFFFE: "DT_VERNEED",
    0x6FFFFFFF: "DT_VERNEEDNUM", 0x6FFFFFFA: "DT_RELACOUNT",
    0x6FFFFFF9: "DT_RELCOUNT",
}
SECTION_NAME_RE = re.compile(r"^\.?[A-Za-z0-9_][A-Za-z0-9_.\-]{0,63}$")
IDENT_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]{0,127}$")
LIB_NAME_RE = re.compile(r"^lib[\w.\-]+\.so(\.\d+)*$")


def can_read(data, off, size):
    return (isinstance(off, int) and isinstance(size, int)
            and 0 <= off and 0 <= size and off + size <= len(data))


def unpack_at(fmt, data, off):
    """struct.unpack_from with bounds check; None when out of range."""
    try:
        size = struct.calcsize(fmt)
    except struct.error:
        return None
    if not can_read(data, off, size):
        return None
    try:
        return struct.unpack_from(fmt, data, off)
    except (struct.error, IndexError, OverflowError):
        return None


def cstr(tab, idx, cap=512):
    """NUL-terminated string from a strtab slice; '' when out of range.
    A missing terminator yields the capped tail, never a negative slice."""
    if not tab or not isinstance(idx, int) or idx < 0 or idx >= len(tab):
        return ""
    end = tab.find(b"\x00", idx, min(len(tab), idx + cap))
    if end < 0:
        end = min(len(tab), idx + cap)
    return tab[idx:end].decode("utf-8", errors="replace")


def table_slice(data, off, size):
    if not can_read(data, off, size):
        return b""
    return data[off:off + size]


def shannon_entropy(data):
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


class Elf:
    """Parsed ELF view: header fields + section/program header dicts.
    Construction never raises on malformed input; problems land in
    self.notes and the affected tables come back empty/short."""

    def __init__(self, data):
        self.data = data
        self.notes = []
        self.is_elf = data[:4] == b"\x7fELF"
        self.bits = None
        self.endian = "<"
        self.header = {}
        self.sections = []
        self.segments = []
        if not self.is_elf:
            self.notes.append("not an ELF file")
            return
        if len(data) < 16:
            self.notes.append("truncated e_ident")
            return
        ei_class, ei_data, ei_version, ei_osabi = data[4], data[5], data[6], data[7]
        if ei_class not in (1, 2):
            self.notes.append(f"unknown EI_CLASS={ei_class}")
            return
        if ei_data not in (1, 2):
            self.notes.append(f"unknown EI_DATA={ei_data}")
            return
        self.bits = 64 if ei_class == 2 else 32
        self.endian = "<" if ei_data == 1 else ">"
        e = self.endian
        if self.bits == 64:
            # ELF64: type/machine/version/entry/phoff/shoff/flags then
            # ehsize/phentsize/phnum/shentsize/shnum/shstrndx.
            # e_shoff is at 0x28 (round 2 read 0x20 = e_phoff: the bug).
            vals = unpack_at(e + "HHIQQQIHHHHHH", data, 16)
            sh_fmt, sh_min = e + "IIQQQQIIQQ", 64
            ph_fmt, ph_min = e + "IIQQQQQQ", 56
        else:
            vals = unpack_at(e + "HHIIIIIHHHHHH", data, 16)
            sh_fmt, sh_min = e + "IIIIIIIIII", 40
            ph_fmt, ph_min = e + "IIIIIIII", 32
        if vals is None:
            self.notes.append("truncated ELF header")
            return
        (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags,
         e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
         e_shstrndx) = vals
        self.header = {
            "bits": self.bits,
            "endianness": "little" if ei_data == 1 else "big",
            "ei_version": ei_version,
            "ei_osabi": ei_osabi,
            "type": ELF_TYPES.get(e_type, f"e_type={e_type}"),
            "machine": ELF_MACHINES.get(e_machine, f"e_machine={e_machine}"),
            "e_version": e_version,
            "entry_offset": e_entry,
            "flags": e_flags,
            "ehsize": e_ehsize,
        }
        self._parse_sections(e_shoff, e_shentsize, e_shnum, e_shstrndx,
                             sh_fmt, sh_min)
        self._parse_segments(e_phoff, e_phentsize, e_phnum, ph_fmt, ph_min)

    def _raw_section(self, shoff, entsize, index, sh_fmt, sh_min):
        if entsize < sh_min:
            return None
        vals = unpack_at(sh_fmt, self.data, shoff + index * entsize)
        if vals is None:
            return None
        if self.bits == 64:
            name, typ, flags, addr, off, size, link, info, align, entsz = vals
        else:
            name, typ, flags, addr, off, size, link, info, align, entsz = vals
        return {"name_off": name, "type_id": typ, "flags": flags,
                "addr": addr, "offset": off, "size": size, "link": link,
                "info": info, "align": align, "entsize": entsz}

    def _parse_sections(self, shoff, shentsize, shnum, shstrndx, sh_fmt, sh_min):
        if not shoff:
            self.notes.append("no section header table (e_shoff=0)")
            return
        entsize = shentsize or sh_min
        if entsize < sh_min:
            self.notes.append(f"e_shentsize={shentsize} below minimum {sh_min}")
            return
        # Extended numbering: real counts live in section header 0.
        first = self._raw_section(shoff, entsize, 0, sh_fmt, sh_min)
        if first is None:
            self.notes.append("section header 0 out of bounds")
            return
        if shnum == 0:
            shnum = first["size"]
        if shstrndx == 0xFFFF:  # SHN_XINDEX
            shstrndx = first["link"]
        if shnum > MAX_SECTIONS:
            self.notes.append(f"e_shnum={shnum} capped at {MAX_SECTIONS}")
            shnum = MAX_SECTIONS
        raw = []
        truncated = 0
        for i in range(shnum):
            sec = self._raw_section(shoff, entsize, i, sh_fmt, sh_min)
            if sec is None:
                truncated += 1
                continue
            raw.append(sec)
        if truncated:
            self.notes.append(f"{truncated} section headers out of bounds")
        shstrtab = b""
        if 0 <= shstrndx < len(raw):
            s = raw[shstrndx]
            shstrtab = table_slice(self.data, s["offset"], s["size"])
            if not shstrtab and s["size"]:
                self.notes.append("shstrtab out of bounds")
        elif shstrndx not in (0,):
            self.notes.append(f"e_shstrndx={shstrndx} out of range")
        for sec in raw:
            name = cstr(shstrtab, sec["name_off"], cap=128)
            sec["name"] = name if SECTION_NAME_RE.match(name or "") else (
                "" if not name else "{nonstandard-section-name}")
            sec["type"] = SECTION_TYPES.get(sec["type_id"],
                                            f"sh_type=0x{sec['type_id']:x}")
            sec["flag_letters"] = "".join(
                letter for bit, letter in ((0x1, "W"), (0x2, "A"), (0x4, "X"),
                                           (0x10, "M"), (0x20, "S"),
                                           (0x40, "I"), (0x80, "L"),
                                           (0x200, "G"), (0x400, "T"))
                if sec["flags"] & bit)
            sec["file_backed"] = bool(
                sec["type_id"] != 8  # not SHT_NOBITS
                and can_read(self.data, sec["offset"], sec["size"]))
            self.sections.append(sec)
        self.header["section_count"] = len(self.sections)

    def _parse_segments(self, phoff, phentsize, phnum, ph_fmt, ph_min):
        if not phoff or not phnum:
            if phnum:
                self.notes.append("e_phnum set but e_phoff=0")
            self.header["segment_count"] = 0
            return
        entsize = phentsize or ph_min
        if entsize < ph_min:
            self.notes.append(f"e_phentsize={phentsize} below minimum {ph_min}")
            return
        if phnum > MAX_PROGRAM_HEADERS:
            self.notes.append(
                f"e_phnum={phnum} capped at {MAX_PROGRAM_HEADERS}")
            phnum = MAX_PROGRAM_HEADERS
        truncated = 0
        for i in range(phnum):
            vals = unpack_at(ph_fmt, self.data, phoff + i * entsize)
            if vals is None:
                truncated += 1
                continue
            if self.bits == 64:
                typ, flags, off, vaddr, _paddr, filesz, memsz, align = vals
            else:
                typ, off, vaddr, _paddr, filesz, memsz, flags, align = vals
            self.segments.append({
                "type_id": typ,
                "type": SEGMENT_TYPES.get(typ, f"p_type=0x{typ:x}"),
                "flags": flags,
                "flag_letters": "".join(
                    letter for bit, letter in ((4, "R"), (2, "W"), (1, "X"))
                    if flags & bit),
                "offset": off, "vaddr": vaddr, "filesz": filesz,
                "memsz": memsz, "align": align,
            })
        if truncated:
            self.notes.append(f"{truncated} program headers out of bounds")
        self.header["segment_count"] = len(self.segments)

    def linked_strtab(self, sec):
        link = sec.get("link")
        if not isinstance(link, int) or not (0 <= link < len(self.sections)):
            return b""
        s = self.sections[link]
        return table_slice(self.data, s["offset"], s["size"])

    def symbols(self, sec):
        """Yield symbol dicts from a DYNSYM/SYMTAB section, bounded."""
        out = []
        entsize = sec.get("entsize") or 0
        min_entsize = 24 if self.bits == 64 else 16
        if entsize < min_entsize or not sec.get("size"):
            return out
        count = min(sec["size"] // entsize, MAX_SYMBOLS)
        strtab = self.linked_strtab(sec)
        e = self.endian
        for j in range(count):
            off = sec["offset"] + j * entsize
            if self.bits == 64:
                vals = unpack_at(e + "IBBHQQ", self.data, off)
                if vals is None:
                    continue
                st_name, st_info, st_other, st_shndx, st_value, st_size = vals
            else:
                vals = unpack_at(e + "IIIBBH", self.data, off)
                if vals is None:
                    continue
                st_name, st_value, st_size, st_info, st_other, st_shndx = vals
            name = cstr(strtab, st_name)
            if not name:
                continue
            out.append({
                "name": name, "bind": st_info >> 4, "sym_type": st_info & 0xF,
                "other": st_other, "shndx": st_shndx,
                "value": st_value, "size": st_size,
            })
        return out

    def dynamic_entries(self, sec):
        out = []
        entsize = sec.get("entsize") or (16 if self.bits == 64 else 8)
        min_entsize = 16 if self.bits == 64 else 8
        if entsize < min_entsize or not sec.get("size"):
            return out
        count = min(sec["size"] // entsize, MAX_DYNAMIC_ENTRIES)
        fmt = self.endian + ("qQ" if self.bits == 64 else "iI")
        for j in range(count):
            vals = unpack_at(fmt, self.data, sec["offset"] + j * entsize)
            if vals is None:
                continue
            tag, val = vals
            out.append((tag, val))
            if tag == 0:  # DT_NULL terminates
                break
        return out


# --------------------------------------------------------------------------
# Symbol / string categorisation. Categories + allowlisted labels only;
# arbitrary target strings are never copied out.
# --------------------------------------------------------------------------

IMPORT_CATEGORIES = {
    "file_io": {
        "open", "open64", "openat", "openat64", "close", "read", "pread",
        "pread64", "write", "pwrite", "lseek", "lseek64", "fopen", "fclose",
        "fread", "fwrite", "fseek", "ftell", "stat", "fstat", "lstat",
        "stat64", "fstat64", "access", "faccessat", "readlink", "opendir",
        "readdir", "closedir", "getdents64", "sendfile", "copy_file_range",
        "__open_2", "__open64_2", "__openat_2",
    },
    "memory_mapping": {
        "mmap", "mmap64", "munmap", "mprotect", "madvise", "mlock",
        "mincore", "brk", "sbrk", "malloc", "calloc", "realloc", "free",
        "memalign", "posix_memalign", "aligned_alloc",
    },
    "crypto_digest": {
        "SHA1", "SHA1_Init", "SHA1_Update", "SHA1_Final", "SHA224",
        "SHA256", "SHA256_Init", "SHA256_Update", "SHA256_Final", "SHA384",
        "SHA512", "SHA512_Init", "SHA512_Update", "SHA512_Final", "MD5",
        "MD5_Init", "MD5_Update", "MD5_Final", "EVP_Digest",
        "EVP_DigestInit_ex", "EVP_DigestUpdate", "EVP_DigestFinal_ex",
        "EVP_MD_CTX_new", "EVP_sha256", "EVP_sha1", "EVP_md5", "HMAC",
        "AES_encrypt", "AES_decrypt", "AES_set_encrypt_key",
        "AES_set_decrypt_key", "EVP_CipherInit_ex", "EVP_EncryptUpdate",
        "EVP_DecryptUpdate", "RAND_bytes", "getentropy", "arc4random",
        "arc4random_buf", "CRYPTO_memcmp", "timingsafe_bcmp",
    },
    "jni": {
        "JNI_OnLoad", "JNI_OnUnload", "JNI_GetCreatedJavaVMs",
        "JNI_CreateJavaVM",
    },
    "process_anti_debug": {
        "ptrace", "kill", "tgkill", "getpid", "getppid", "getuid",
        "geteuid", "prctl", "seccomp", "fork", "vfork", "clone", "execve",
        "system", "popen", "waitpid", "raise", "abort", "exit", "_exit",
        "_Exit", "getauxval", "personality",
    },
    "dynamic_loading": {
        "dlopen", "dlsym", "dlclose", "dlerror", "dladdr", "dl_iterate_phdr",
    },
    "network": {
        "socket", "connect", "bind", "listen", "accept", "send", "recv",
        "sendto", "recvfrom", "sendmsg", "recvmsg", "setsockopt",
        "getsockopt", "getaddrinfo", "gethostbyname", "inet_pton",
        "inet_ntop", "htons", "ntohs", "htonl", "ntohl", "shutdown",
        "getifaddrs",
    },
    "threading": {
        "pthread_create", "pthread_join", "pthread_mutex_lock",
        "pthread_mutex_unlock", "pthread_mutex_init", "pthread_key_create",
        "pthread_getspecific", "pthread_setspecific", "pthread_once",
        "pthread_self", "pthread_detach", "sem_init", "sem_wait",
        "sem_post",
    },
    "android_platform": {
        "__android_log_print", "__android_log_write", "__android_log_vprint",
        "AAssetManager_open", "AAssetManager_fromJava", "AAsset_read",
        "AAsset_getLength", "AAsset_close", "ALooper_prepare",
        "ANativeWindow_lock", "android_getCpuFamily",
        "android_getCpuFeatures", "__system_property_get",
        "__system_property_find", "__system_property_read",
    },
    "string_memory": {
        "memcpy", "memmove", "memset", "memcmp", "memchr", "strlen",
        "strnlen", "strcmp", "strncmp", "strcpy", "strncpy", "strcat",
        "strchr", "strstr", "strdup", "strndup", "snprintf", "vsnprintf",
        "sprintf", "printf", "fprintf", "sscanf", "atoi", "atol", "strtol",
        "strtoul", "strtoll", "memcpy_chk", "__memcpy_chk", "__memset_chk",
        "__strcpy_chk", "__strlen_chk", "__snprintf_chk",
    },
    "time_random": {
        "time", "clock_gettime", "gettimeofday", "clock", "nanosleep",
        "usleep", "sleep", "rand", "srand", "random", "getrandom",
    },
    "hardening_runtime": {
        "__stack_chk_fail", "__stack_chk_guard", "__cxa_finalize",
        "__cxa_atexit", "__cxa_throw", "__cxa_begin_catch",
        "__cxa_end_catch", "_Unwind_Resume", "__gxx_personality_v0",
        "__fortify_fail", "__assert_fail",
    },
}
IMPORT_CATEGORY_OF = {}
for _cat, _names in IMPORT_CATEGORIES.items():
    for _name in _names:
        IMPORT_CATEGORY_OF.setdefault(_name, _cat)


def import_category(name):
    base = name.split("@", 1)[0]
    if base in IMPORT_CATEGORY_OF:
        return IMPORT_CATEGORY_OF[base]
    if base.endswith("_chk") and base.startswith("__"):
        return "fortify_checked"
    if base.startswith(("SHA", "MD5", "EVP_", "AES_", "HMAC", "RSA_",
                        "EC_", "BN_", "X509", "SSL_", "TLS")):
        return "crypto_digest"
    if base.startswith(("pthread_", "sem_")):
        return "threading"
    if base.startswith(("__android", "AAsset", "ANative", "android_")):
        return "android_platform"
    if base.startswith("_Z"):
        return "cxx_mangled"
    if base.startswith("__"):
        return "libc_internal"
    return "other"


def symbol_label(name):
    """Emit a symbol name only when it is identifier-shaped (structure);
    anything else is counted, not copied."""
    base = name.split("@", 1)[0]
    if IDENT_RE.match(base):
        return base[:128]
    if base.startswith("_Z") and re.fullmatch(r"[A-Za-z0-9_$]{1,160}", base):
        return base[:160]
    return None


STRING_CATEGORIES = {
    "jni_registration": ("registernatives", "findclass", "getmethodid",
                         "getstaticmethodid", "getfieldid", "newstringutf",
                         "getstringutfchars", "thrownew", "jni_onload"),
    "hash_algorithms": ("sha-256", "sha256", "sha-1", "sha1", "sha-512",
                        "sha512", "md5"),
    "cipher_algorithms": ("aes", "rsa", "chacha", "salsa", "des", "blowfish",
                          "hmac"),
    "anti_debug": ("ptrace", "tracerpid", "frida", "gdb", "debugger",
                   "xposed", "substrate", "zygisk", "lsposed"),
    "root_detection": ("magisk", "supersu", "/system/bin/su", "rooted",
                       "busybox", "kingroot"),
    "emulator_detection": ("emulator", "goldfish", "ranchu", "genymotion",
                           "qemu", "vbox", "nox"),
    "integrity_paths": ("classes.dex", "resources.arsc", ".apk",
                        "androidmanifest.xml", "meta-inf"),
    "package_identity": ("app.cricfy",),
    "proc_paths": ("/proc/", "/sys/"),
    "system_paths": ("/system/", "/data/data/", "/data/app/"),
    "urls": ("http://", "https://"),
    "format_strings": ("%",),
    "android_log_tags": ("android.util.log", "__android_log"),
}
ALLOWLIST_STRING_RE = re.compile(
    r"^(lib[\w.\-]+\.so(\.\d+)*|classes\d*\.dex|resources\.arsc|"
    r"AndroidManifest\.xml|app\.cricfy[\w.]*|Java_[\w$]+|JNI_OnLoad|"
    r"JNI_OnUnload|[\w.]+\.so)$")
# JNI type signatures are structure: "(Ljava/lang/String;I)Z" and friends.
JNI_SIGNATURE_RE = re.compile(
    r"^\([A-Za-z0-9/;$\[\]]{0,200}\)[A-Za-z0-9/;$\[\]]{1,64}$")
JNI_DESCRIPTOR_RE = re.compile(
    r"^L(?:app/cricfy|androidx/datastore|java/lang|android/os)/[\w/$]{1,120};$")


def extract_strings(data):
    ascii_strings = [m.group(0).decode("ascii", errors="replace")
                     for m in re.finditer(rb"[\x20-\x7e]{4,}", data)]
    utf16 = []
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", data):
        try:
            utf16.append(m.group(0).decode("utf-16-le"))
        except UnicodeDecodeError:
            continue
    return ascii_strings, utf16


def string_census(data):
    ascii_strings, utf16_strings = extract_strings(data)
    strings = ascii_strings + utf16_strings
    categories = {}
    for label, needles in STRING_CATEGORIES.items():
        hits = sum(1 for s in strings
                   if any(n in s.lower() for n in needles))
        if hits:
            categories[label] = {"count": hits}
    allowlisted = sorted({s for s in strings if ALLOWLIST_STRING_RE.match(s)})
    signatures = sorted({s for s in strings if JNI_SIGNATURE_RE.match(s)})
    descriptors = sorted({s for s in strings if JNI_DESCRIPTOR_RE.match(s)})
    return {
        "printable_ascii_strings": len(ascii_strings),
        "utf16le_strings": len(utf16_strings),
        "categories": categories,
        "allowlisted_strings": allowlisted[:80],
        "jni_signature_strings": signatures[:MAX_LIST],
        "jni_signature_string_count": len(signatures),
        "jni_class_descriptors_allowlisted": descriptors[:80],
        "note": "non-allowlisted native strings are counted by category "
                "only, never copied out; JNI signatures/descriptors are "
                "structure",
    }


def _words_be(hex_words):
    return b"".join(bytes.fromhex(w) for w in hex_words)


def _words_le(hex_words):
    return b"".join(bytes.fromhex(w)[::-1] for w in hex_words)


# Algorithm-presence patterns: published constants, matched as byte
# sequences. Only the label, pattern length and file offsets are
# emitted -- never surrounding bytes, never key material.
CRYPTO_PATTERNS = [
    ("aes_sbox_prefix",
     bytes([0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5,
            0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76])),
    ("aes_inv_sbox_prefix",
     bytes([0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38,
            0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB])),
    ("tea_delta_le", bytes.fromhex("b979379e")),
    ("tea_delta_be", bytes.fromhex("9e3779b9")),
    ("sha256_k_prefix_be",
     _words_be(["428a2f98", "71374491", "b5c0fbcf", "e9b5dba5"])),
    ("sha256_k_prefix_le",
     _words_le(["428a2f98", "71374491", "b5c0fbcf", "e9b5dba5"])),
    ("sha512_k_prefix_be",
     _words_be(["428a2f98d728ae22", "7137449123ef65cd"])),
    ("sha1_iv_be",
     _words_be(["67452301", "efcdab89", "98badcfe", "10325476"])),
    ("md5_t_prefix_be",
     _words_be(["d76aa478", "e8c7b756", "242070db", "c1bdceee"])),
    ("md5_t_prefix_le",
     _words_le(["d76aa478", "e8c7b756", "242070db", "c1bdceee"])),
    ("crc32_table_prefix_be",
     _words_be(["00000000", "77073096", "ee0e612c", "990951ba"])),
    ("crc32_table_prefix_le",
     _words_le(["00000000", "77073096", "ee0e612c", "990951ba"])),
    ("chacha_sigma", b"expand 32-byte k"),
    ("salsa_sigma", b"expand 16-byte k"),
]


def crypto_constant_scan(data):
    results = {}
    for label, pattern in CRYPTO_PATTERNS:
        offsets = []
        start = 0
        while len(offsets) < 8:
            idx = data.find(pattern, start)
            if idx < 0:
                break
            offsets.append(idx)
            start = idx + 1
        if offsets:
            results[label] = {
                "present": True,
                "pattern_bytes": len(pattern),
                "hit_count_capped_at_8": len(offsets),
                "file_offsets": offsets,
            }
    return {
        "patterns_checked": [label for label, _ in CRYPTO_PATTERNS],
        "present": results,
        "note": "algorithm-presence labels only; short patterns "
                "(tea_delta_*, 4 bytes) can occur by chance and are "
                "weak evidence on their own",
    }


def elf_census(data):
    elf = Elf(data)
    census = {
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "entropy_bits_per_byte": round(shannon_entropy(data), 4),
        "is_elf": elf.is_elf,
        "parse_notes": elf.notes,
    }
    if not elf.is_elf or not elf.header:
        return census
    census["header"] = elf.header
    census["sections"] = [
        {k: sec[k] for k in ("name", "type", "flag_letters", "addr",
                             "offset", "size", "entsize", "link", "info",
                             "file_backed")}
        for sec in elf.sections[:MAX_LIST]
    ]
    census["section_count"] = len(elf.sections)
    census["segments"] = [
        {k: seg[k] for k in ("type", "flag_letters", "offset", "vaddr",
                             "filesz", "memsz", "align")}
        for seg in elf.segments[:64]
    ]
    census["segment_count"] = len(elf.segments)

    exports, imports = [], []
    symtab_count = 0
    relocation_sections = []
    needed, soname, dynamic_tags = [], None, collections.Counter()
    has_textrel = has_bind_now = False
    for sec in elf.sections:
        if sec["type_id"] in (4, 9):  # SHT_RELA / SHT_REL
            entsize = sec["entsize"] or (24 if elf.bits == 64 else 8)
            relocation_sections.append({
                "section": sec["name"], "type": sec["type"],
                "entry_count": sec["size"] // entsize if entsize else 0,
            })
        if sec["type_id"] == 2:  # SHT_SYMTAB (usually stripped)
            symtab_count += len(elf.symbols(sec))
        if sec["type_id"] == 11:  # SHT_DYNSYM
            for sym in elf.symbols(sec):
                if sym["shndx"] == 0:
                    imports.append(sym)
                elif sym["bind"] in (1, 2) and sym["sym_type"] in (1, 2, 6):
                    exports.append(sym)
        elif sec["type_id"] == 6:  # SHT_DYNAMIC
            strtab = elf.linked_strtab(sec)
            for tag, val in elf.dynamic_entries(sec):
                label = DYNAMIC_TAGS.get(
                    tag & 0xFFFFFFFF if tag >= 0 else tag,
                    f"dt_tag=0x{tag & 0xFFFFFFFFFFFFFFFF:x}")
                dynamic_tags[label] += 1
                if tag == 1:  # DT_NEEDED
                    name = cstr(strtab, val, cap=128)
                    needed.append(name if LIB_NAME_RE.match(name or "")
                                  else "{nonstandard-needed-name}")
                elif tag == 14:  # DT_SONAME
                    name = cstr(strtab, val, cap=128)
                    soname = name if LIB_NAME_RE.match(name or "") else (
                        "{nonstandard-soname}" if name else None)
                elif tag == 22:
                    has_textrel = True
                elif tag == 24:
                    has_bind_now = True
    census["relocation_sections"] = relocation_sections
    census["symtab_symbol_count"] = symtab_count
    census["needed_libraries"] = needed
    census["soname"] = soname
    census["dynamic_tags"] = dict(sorted(dynamic_tags.items()))

    export_names = sorted({s["name"] for s in exports})
    export_labels = [symbol_label(n) for n in export_names]
    jni_exports = sorted({n for n in export_names
                          if n == "JNI_OnLoad" or n == "JNI_OnUnload"
                          or n.startswith("Java_")})
    census["exports"] = {
        "count": len(export_names),
        "jni_exports": jni_exports,
        "names": sorted({l for l in export_labels if l})[:MAX_LIST],
        "non_identifier_shaped_count": sum(1 for l in export_labels if not l),
        "cxx_mangled_count": sum(1 for n in export_names
                                 if n.startswith("_Z")),
        "function_count": sum(1 for s in exports if s["sym_type"] == 2),
        "object_count": sum(1 for s in exports if s["sym_type"] == 1),
        "total_defined_size": sum(s["size"] for s in exports),
    }

    import_names = sorted({s["name"].split("@", 1)[0] for s in imports})
    by_category = collections.defaultdict(list)
    for name in import_names:
        label = symbol_label(name)
        by_category[import_category(name)].append(label or "{opaque-name}")
    census["imports"] = {
        "count": len(import_names),
        "by_category": {
            cat: {"count": len(names), "names": sorted(set(names))[:80]}
            for cat, names in sorted(by_category.items())
        },
    }

    seg_types = {seg["type"] for seg in elf.segments}
    gnu_stack = next((s for s in elf.segments
                      if s["type"] == "PT_GNU_STACK"), None)
    census["hardening"] = {
        "pie_or_shared": elf.header.get("type") == "ET_DYN",
        "gnu_relro_segment": "PT_GNU_RELRO" in seg_types,
        "bind_now": has_bind_now or "DT_BIND_NOW" in dynamic_tags,
        "full_relro_shape": ("PT_GNU_RELRO" in seg_types
                             and (has_bind_now
                                  or "DT_BIND_NOW" in dynamic_tags)),
        "nx_stack": (None if gnu_stack is None
                     else not (gnu_stack["flags"] & 1)),
        "textrel": has_textrel,
        "stack_canary_import": "__stack_chk_fail" in import_names,
        "fortify_checked_import_count": sum(
            1 for n in import_names
            if n.startswith("__") and n.endswith("_chk")),
    }

    strings = string_census(data)
    census["strings"] = strings
    census["crypto_constants"] = crypto_constant_scan(data)
    census["jni_surface"] = {
        "jni_onload_exported": "JNI_OnLoad" in export_names,
        "jni_onunload_exported": "JNI_OnUnload" in export_names,
        "static_java_exports": [n for n in jni_exports
                                if n.startswith("Java_")],
        "export_shape": (
            "JNI_OnLoad-only (dynamic registration shape)"
            if jni_exports == ["JNI_OnLoad"] else
            "static Java_* exports present" if any(
                n.startswith("Java_") for n in jni_exports) else
            "no JNI exports"),
        "signature_string_count": strings["jni_signature_string_count"],
        "registernatives_string_category_count":
            strings["categories"].get("jni_registration", {}).get("count", 0),
        "note": "RegisterNatives is normally reached through the "
                "JNIEnv vtable, so absence of the string proves "
                "nothing; the Ghidra section looks for the vtable "
                "call shape and JNINativeMethod tables",
    }
    return census


# --------------------------------------------------------------------------
# APK inventory + extraction (temp dir only, never the artifact)
# --------------------------------------------------------------------------

def inventory_and_extract(apk_path, work_dir):
    """List every lib/<abi>/*.so; extract ANALYZE_ABIS copies into
    work_dir under sanitised names. Returns (inventory, extracted)
    where extracted maps (abi, basename) -> Path."""
    inventory = []
    extracted = {}
    with zipfile.ZipFile(apk_path) as zf:
        for info in sorted(zf.infolist(), key=lambda i: i.filename):
            name = info.filename
            if not (name.startswith("lib/") and name.endswith(".so")):
                continue
            parts = name.split("/")
            abi = parts[1] if len(parts) > 2 else "(unknown)"
            basename = parts[-1]
            entry = {
                "name": name, "abi": abi, "basename": basename,
                "size": info.file_size, "compressed_size": info.compress_size,
                "analyzed": abi in ANALYZE_ABIS,
            }
            if abi in ANALYZE_ABIS:
                data = zf.read(name)
                entry["sha256"] = hashlib.sha256(data).hexdigest()
                safe = re.sub(r"[^A-Za-z0-9_.\-]", "_", f"{abi}__{basename}")
                dest = Path(work_dir) / safe
                dest.write_bytes(data)
                extracted[(abi, basename)] = dest
            inventory.append(entry)
    by_basename = collections.defaultdict(list)
    for entry in inventory:
        by_basename[entry["basename"]].append(entry)
    identification = {}
    for base, entries in sorted(by_basename.items()):
        if base == "libdatastore_shared_counter.so":
            ident = "AndroidX DataStore native shared counter (round-2 identification)"
        elif base == "libdatastore_profile.so":
            ident = ("app-owned library under a DataStore-like name "
                     "(round-2 identification)")
        else:
            ident = "unidentified"
        identification[base] = {
            "identification": ident,
            "abis": sorted({e["abi"] for e in entries}),
            "sizes_by_abi": {e["abi"]: e["size"] for e in entries},
        }
    return {
        "libraries": inventory,
        "library_count": len(inventory),
        "abis_present": sorted({e["abi"] for e in inventory}),
        "analyzed_abis": list(ANALYZE_ABIS),
        "identification": identification,
        "note": "extracted .so copies live in a temporary work dir "
                "only and are never written to the out dir/artifact",
    }, extracted


# --------------------------------------------------------------------------
# Ghidra headless runner
# --------------------------------------------------------------------------

def find_analyze_headless(ghidra_dir):
    if not ghidra_dir:
        return None, "no --ghidra-dir given"
    root = Path(ghidra_dir)
    if not root.is_dir():
        return None, f"--ghidra-dir {ghidra_dir} is not a directory"
    for candidate in (root / "support" / "analyzeHeadless",
                      root / "support" / "analyzeHeadless.bat"):
        if candidate.is_file():
            return candidate, None
    return None, f"support/analyzeHeadless not found under {ghidra_dir}"


def run_ghidra_target(launcher, so_path, abi, basename, work_dir,
                      java_home, timeout):
    label = f"{abi}/{basename}"
    proj_dir = Path(work_dir) / ("ghidra_proj_" + re.sub(
        r"[^A-Za-z0-9_.\-]", "_", label))
    proj_dir.mkdir(parents=True, exist_ok=True)
    out_json = Path(work_dir) / ("ghidra_census_" + re.sub(
        r"[^A-Za-z0-9_.\-]", "_", label) + ".json")
    script_dir = Path(__file__).resolve().parent
    cmd = [
        str(launcher), str(proj_dir), "cricfy_native_census",
        "-import", str(so_path),
        "-scriptPath", str(script_dir),
        "-postScript", "ghidra_census.py", str(out_json),
        "-deleteProject",
    ]
    env = dict(os.environ)
    if java_home:
        env["JAVA_HOME"] = str(java_home)
    record = {
        "target": label,
        "command_shape": ("analyzeHeadless <projdir> <projname> -import "
                          "<so> -scriptPath re -postScript "
                          "ghidra_census.py <out.json> -deleteProject"),
        "timeout_seconds": timeout,
    }
    try:
        proc = subprocess.run(
            cmd, env=env, timeout=timeout, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, errors="replace")
        record["returncode"] = proc.returncode
        log = proc.stdout or ""
    except subprocess.TimeoutExpired as exc:
        record["status"] = "timeout"
        raw = exc.stdout or ""
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", errors="replace")
        record["log_tail_redacted"] = [
            redact_text(line)[:300] for line in raw.splitlines()[-40:]]
        return record
    except OSError as exc:
        record["status"] = "launch_failed"
        record["error"] = redact_text(repr(exc))[:500]
        return record
    record["log_tail_redacted"] = [
        redact_text(line)[:300] for line in log.splitlines()[-40:]]
    # analyzeHeadless can exit 0 despite a script error; the census
    # JSON existing and parsing is the success criterion.
    if not out_json.is_file():
        record["status"] = "no_census_output"
        return record
    try:
        census = json.loads(out_json.read_text(encoding="utf-8",
                                               errors="replace"))
    except (OSError, ValueError) as exc:
        record["status"] = "census_unparseable"
        record["error"] = redact_text(repr(exc))[:500]
        return record
    if not isinstance(census, dict):
        record["status"] = "census_unparseable"
        record["error"] = "census JSON is not an object"
        return record
    record["status"] = "ok"
    record["census"] = census
    return record


def ghidra_section(extracted, ghidra_dir, java_home, timeout, work_dir):
    section = {
        "pinned_version": "11.4.2 (ghidra_11.4.2_PUBLIC_20250826.zip)",
        "pinned_sha256": ("795a02076af16257bd6f3f4736c4fc152ce9ff1f"
                          "95df35cd47e2adc086e037a6"),
        "targets": [f"{abi}/{base}" for abi, base in GHIDRA_TARGETS],
        "results": [],
    }
    launcher, problem = find_analyze_headless(ghidra_dir)
    if launcher is None:
        section["status"] = "not_run"
        section["reason"] = problem
        return section
    section["launcher"] = "support/analyzeHeadless"
    for abi, basename in GHIDRA_TARGETS:
        so_path = extracted.get((abi, basename))
        if so_path is None or not Path(so_path).is_file():
            section["results"].append({
                "target": f"{abi}/{basename}",
                "status": "target_missing_from_apk",
            })
            continue
        try:
            section["results"].append(run_ghidra_target(
                launcher, so_path, abi, basename, work_dir, java_home,
                timeout))
        except Exception as exc:  # one target must not kill the rest
            section["results"].append({
                "target": f"{abi}/{basename}",
                "status": "runner_error",
                "error": redact_text(repr(exc))[:500],
            })
    ok = sum(1 for r in section["results"] if r.get("status") == "ok")
    section["status"] = "ok" if ok == len(GHIDRA_TARGETS) else (
        "partial" if ok else "failed")
    return section


# --------------------------------------------------------------------------
# Markdown summary
# --------------------------------------------------------------------------

def render_md(deep):
    lines = ["# Cricfy native census (round 3)", ""]
    sections = deep.get("sections", {})

    def section(name):
        value = sections.get(name)
        return value if isinstance(value, dict) else {}

    inv = section("inventory")
    lines.append("## Inventory")
    if inv.get("error"):
        lines.append(f"- error: {inv['error']}")
    else:
        lines.append(f"- libraries: {inv.get('library_count')}, "
                     f"ABIs: {', '.join(inv.get('abis_present', []))}")
        for base, ident in sorted(inv.get("identification", {}).items()):
            lines.append(f"- {base}: {ident.get('identification')} "
                         f"sizes {ident.get('sizes_by_abi')}")
    lines.append("")

    lines.append("## ELF census")
    elf = section("elf_census")
    if elf.get("error"):
        lines.append(f"- error: {elf['error']}")
    for label, census in sorted(elf.get("libraries", {}).items()):
        if census.get("error"):
            lines.append(f"- {label}: error {census['error']}")
            continue
        header = census.get("header", {})
        exports = census.get("exports", {})
        imports = census.get("imports", {})
        jni = census.get("jni_surface", {})
        crypto = sorted(census.get("crypto_constants", {})
                        .get("present", {}))
        cats = {cat: rec.get("count") for cat, rec in
                imports.get("by_category", {}).items()}
        lines.append(
            f"- {label}: {header.get('bits')}-bit "
            f"{header.get('machine')} {header.get('type')}, "
            f"size {census.get('size')}, "
            f"sections {census.get('section_count')}, "
            f"exports {exports.get('count')} "
            f"(JNI {exports.get('jni_exports')}), "
            f"imports {imports.get('count')} {cats}, "
            f"needed {census.get('needed_libraries')}, "
            f"JNI shape: {jni.get('export_shape')}, "
            f"signature strings {jni.get('signature_string_count')}, "
            f"crypto constants {crypto}, "
            f"hardening {census.get('hardening')}")
        if census.get("parse_notes"):
            lines.append(f"  - parse notes: {census['parse_notes']}")
    lines.append("")

    lines.append("## Ghidra census")
    ghidra = section("ghidra")
    lines.append(f"- status: {ghidra.get('status')}"
                 + (f" ({ghidra.get('reason')})" if ghidra.get("reason")
                    else "")
                 + f", pinned {ghidra.get('pinned_version')}")
    for result in ghidra.get("results", []):
        lines.append(f"- {result.get('target')}: {result.get('status')}"
                     + (f" rc={result.get('returncode')}"
                        if "returncode" in result else ""))
        census = result.get("census") or {}
        funcs = census.get("functions", {})
        if funcs:
            lines.append(f"  - functions: total {funcs.get('total')}, "
                         f"named {funcs.get('named')}, "
                         f"FUN_ {funcs.get('unnamed_fun')}, "
                         f"external {funcs.get('external')}")
        jni = census.get("jni_registration", {})
        if jni:
            entries = jni.get("native_method_entries", [])
            lines.append(f"  - JNINativeMethod entries recovered: "
                         f"{len(entries)}; RegisterNatives vtable-call "
                         f"candidates: "
                         f"{len(jni.get('registernatives_call_candidates', []))}")
            for entry in entries[:40]:
                lines.append(f"    - {entry.get('name')} "
                             f"{entry.get('signature')} "
                             f"fn_offset={entry.get('fn_offset')} "
                             f"confidence={entry.get('confidence')}")
        flow = census.get("hash_flow", {})
        if flow:
            lines.append(f"  - hash flow shape: file+digest callers "
                         f"{flow.get('file_and_digest_caller_count')}, "
                         f"file-only {flow.get('file_only_caller_count')}, "
                         f"digest-only "
                         f"{flow.get('digest_only_caller_count')}")
        if census.get("errors"):
            lines.append(f"  - script section errors: {census['errors']}")
    lines.append("")
    lines.append("Structure/flow only. No bypass detail, keys, tokens "
                 "or URL values. Unverified until CI.")
    return redact_text("\n".join(lines)) + "\n"


# --------------------------------------------------------------------------
# Main: failure-isolated sections, redacted outputs
# --------------------------------------------------------------------------

def run_section(name, fn, sections):
    try:
        sections[name] = fn()
    except Exception as exc:
        sections[name] = {
            "error": redact_text(repr(exc))[:1000],
            "traceback_tail": redact_text(
                "".join(traceback.format_exception(
                    type(exc), exc, exc.__traceback__))[-2000:]),
        }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", required=True, help="path to the APK zip")
    parser.add_argument("--out-dir", default="out",
                        help="directory for deep3-native.json/.md")
    parser.add_argument("--ghidra-dir", default=None,
                        help="extracted Ghidra root containing "
                             "support/analyzeHeadless (11.4.2 pin)")
    parser.add_argument("--java-home", default=None,
                        help="JAVA_HOME for the Ghidra launcher (JDK 21)")
    parser.add_argument("--timeout", type=int, default=600,
                        help="per-library Ghidra timeout, seconds")
    args = parser.parse_args(argv)

    sections = {}
    with tempfile.TemporaryDirectory(prefix="cricfy-native-") as tmp:
        work_dir = Path(tmp)
        holder = {}

        def do_inventory():
            inventory, extracted = inventory_and_extract(args.apk, work_dir)
            holder["extracted"] = extracted
            return inventory

        run_section("inventory", do_inventory, sections)
        extracted = holder.get("extracted", {})

        def do_elf():
            libraries = {}
            for (abi, basename), path in sorted(extracted.items()):
                label = f"{abi}/{basename}"
                try:
                    libraries[label] = elf_census(Path(path).read_bytes())
                except Exception as exc:
                    libraries[label] = {
                        "error": redact_text(repr(exc))[:1000]}
            return {"libraries": libraries,
                    "analyzed": sorted(libraries)}

        run_section("elf_census", do_elf, sections)
        run_section(
            "ghidra",
            lambda: ghidra_section(extracted, args.ghidra_dir,
                                   args.java_home, args.timeout, work_dir),
            sections)

    deep = redact_obj({
        "tool": "deep3_native.py",
        "round": 3,
        "boundary": "structure/flow only; no bypass/patch detail, "
                    "keys, tokens or URL values",
        "sections": sections,
    })
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "deep3-native.json").write_text(
        json.dumps(deep, indent=2, ensure_ascii=False, sort_keys=True)
        + "\n", encoding="utf-8")
    (out_dir / "deep3-native.md").write_text(render_md(deep),
                                             encoding="utf-8")
    print(f"wrote {out_dir / 'deep3-native.json'} and "
          f"{out_dir / 'deep3-native.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
