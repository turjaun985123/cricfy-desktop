#!/usr/bin/env python3
"""Deep RE round 4 (native full / Ghidra decompile-all), slice C. CI only.

Consumes the APK zip (and, when available, an extracted Ghidra
install) and writes derived evidence only:

  <out-dir>/deep4-native.json   machine-readable summary (no pseudocode)
  <out-dir>/deep4-native.md     human summary of the same (no pseudocode)
  <out-dir>/native4/<abi>__<lib>.jsonl   redacted per-function census
                                         incl. capped pseudocode
  <out-dir>/native4/<abi>__<lib>.txt     same census, human readable

Targets: libdatastore_profile.so for arm64-v8a + armeabi-v7a
(+ x86_64 when present in the APK) and libdatastore_shared_counter.so
for arm64-v8a. Each target runs analyzeHeadless with
re/ghidra_decompile_all.py (decompile ALL functions, imports/exports,
RegisterNatives xrefs, .rodata string census, crypto-constant
presence booleans). On top of the raw census this script derives:

  * cross-ABI diff for the profile library (function counts/sizes,
    call-graph shape, string sets, JNI table, imports, crypto);
  * verifier state-machine reconstruction SHAPE from pseudocode
    evidence (states/transitions are labelled inference from static
    signals, never observed runtime behaviour);
  * synthetic-input emulation feasibility assessment (input/output
    shape from JNI signatures + what pseudocode alone cannot settle;
    a benign public SHA-256 self-test vector check of the reference
    constants is included). No bypass is implemented, no key or
    expected value is recovered, no synthetic input is generated to
    satisfy any check.

Known from round 3 (checked against observation, never assumed):
libdatastore_profile.so is a disguised verifier (JNI d()->byte[],
e()->int, f(byte[],String,String,int)->boolean; 22 functions arm64;
internal SHA-256; 5 libc imports; no stack canary);
libdatastore_shared_counter.so is genuine AndroidX (41 functions).

Ghidra pin: 11.4.2 (ghidra_11.4.2_PUBLIC_20250826.zip, SHA-256
795a02076af16257bd6f3f4736c4fc152ce9ff1f95df35cd47e2adc086e037a6,
JDK 21; the workflow downloads + hash-verifies it and sets Temurin
21). 11.4.2's Jython scripting + plain analyzeHeadless path is the
reliable one; ghidra_decompile_all.py is Jython (Python 2) syntax.

BOUNDARY: structure/flow/state-machine shape only. NO bypass, patch
or key extraction. Pseudocode census files are derived evidence for
the CI artifact (small library); the JSON/MD summary and any report
carry shape only. Every output byte passes a redaction sweep:
URLs reduced to scheme://host/<first-segment-pattern>, JWTs,
token/key assignments, long hex constants that look like keys
(including 64-hex inside pseudocode; file SHA-256 digests and the
public SHA-256 test vector are kept in the summary only), opaque
quoted strings, byte-array literals and runs of >=8 32-bit hex
constant words (constant tables; SHA-256 K presence is reported as
a boolean instead) are redacted. Extracted .so copies live in a
temporary work dir only and never reach the out dir/artifact.

Robustness: each leg (per-library Ghidra run, cross-ABI diff,
state-machine inference, feasibility) is isolated; a failure is
recorded and the rest still write. Exit 0 whenever outputs could be
written; nonzero only when the APK file itself is missing.
Stdlib only. No local builds/tests/runs: CI is the judge.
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

PROFILE_LIB = "libdatastore_profile.so"
SHARED_COUNTER_LIB = "libdatastore_shared_counter.so"
# (abi, basename, required) -- x86_64 profile only when present.
TARGETS = (
    ("arm64-v8a", PROFILE_LIB, True),
    ("armeabi-v7a", PROFILE_LIB, True),
    ("x86_64", PROFILE_LIB, False),
    ("arm64-v8a", SHARED_COUNTER_LIB, True),
)
GHIDRA_PINNED_VERSION = "11.4.2 (ghidra_11.4.2_PUBLIC_20250826.zip)"
GHIDRA_PINNED_SHA256 = ("795a02076af16257bd6f3f4736c4fc152ce9ff1f"
                        "95df35cd47e2adc086e037a6")
MAX_LIST = 200

# Round-3 knowns, used only as expectations to check observation
# against (labelled as such in the output).
EXPECTED = {
    "profile_arm64_function_count": 22,
    "profile_arm64_import_count": 5,
    "profile_stack_canary": False,
    "shared_counter_arm64_function_count": 41,
    "jni_entries": {
        "d": "()[B",
        "e": "()I",
        "f": "([BLjava/lang/String;Ljava/lang/String;I)Z",
    },
}
# Public SHA-256 test vector (FIPS 180-4 example): SHA-256("abc").
SHA256_ABC_DIGEST = ("ba7816bf8f01cfea414140de5dae2223b00361a396177a"
                     "9cb410ff61f20015ad")


# --------------------------------------------------------------------------
# Redaction (adapted from re/deep3_native.py / re/deep.py; pseudocode
# gets the stricter keep_sha256=False sweep)
# --------------------------------------------------------------------------

URL_RE = re.compile(r"https?://[^\s\"'<>\)\]\}]+")
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
TOKENISH_RE = re.compile(
    r"(?i)\b(token|key|secret|password|passwd|auth|signature|sig|session|"
    r"cookie|bearer)\b\s*[:=]\s*[^\s\"',;]+")
LONG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{40,}\b")
LONG_0X_RE = re.compile(r"\b0[xX][0-9a-fA-F]{17,}\b")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b")
KEY_ASSIGN_RE = re.compile(
    r"(?i)\b(api[_-]?key|app[_-]?key|access[_-]?key|private[_-]?key|"
    r"client[_-]?secret|secret[_-]?key|key|iv|secret|token|password|salt|seed)"
    r"(\s*[:=]\s*)\"[^\"]*\"")
LONG_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")
# Negative lookbehind for backslash: redact_obj sweeps JSON text, where
# a pseudocode quote/escape appears as \" or \\xNN; matching there and
# substituting unescaped text would corrupt the JSON. Pseudocode is
# additionally redacted as plain text before dumping (see
# write_census_files), so nothing is lost by the guard.
QUOTED_OPAQUE_RE = re.compile(r'(?<!\\)"([A-Za-z0-9+/=_-]{32,})"')
BYTE_ARRAY_RE = re.compile(r"\{(\s*-?\d+\s*,){15,}\s*-?\d+\s*\}")
HEX_ESCAPE_RUN_RE = re.compile(r"(?<!\\)(?:\\x[0-9a-fA-F]{2}){16,}")
# Runs of >=8 32-bit-ish hex constant words: a constant table (could
# be an embedded digest/key schedule; public SHA-256 K presence is
# reported as a boolean by the crypto scan instead).
CONSTANT_TABLE_RE = re.compile(
    r"(?:0[xX][0-9a-fA-F]{6,8}[uUlL]*\s*,\s*){7,}"
    r"0[xX][0-9a-fA-F]{6,8}[uUlL]*")


def segment_pattern(seg):
    if not seg:
        return ""
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,15}", seg) \
            and not re.search(r"\d{4,}", seg):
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
    return has_digit and has_upper and has_lower \
        and (has_symbol or len(s) >= 56)


def redact_text(text, keep_sha256=True):
    if not isinstance(text, str):
        text = str(text)
    text = URL_RE.sub(lambda m: redact_url(m.group(0)), text)
    text = EMAIL_RE.sub("{redacted-email}", text)
    text = JWT_RE.sub("{redacted-jwt}", text)
    text = KEY_ASSIGN_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}\"{{redacted}}\"", text)
    text = TOKENISH_RE.sub(lambda m: f"{m.group(1)}={{redacted}}", text)

    def _hex(m):
        # Exactly-64 hex is a SHA-256 digest shape: kept in the
        # summary (file digests, public test vector), redacted in
        # pseudocode where it could be an expected value.
        if keep_sha256 and len(m.group(0)) == 64:
            return m.group(0)
        return "{redacted-hex}"

    text = LONG_HEX_RE.sub(_hex, text)
    text = LONG_0X_RE.sub("{redacted-hex}", text)
    text = LONG_B64_RE.sub(
        lambda m: "{redacted-base64}" if _looks_opaque(m.group(0))
        else m.group(0), text)

    def _quoted(m):
        inner = m.group(1)
        if keep_sha256 and len(inner) == 64 \
                and re.fullmatch(r"[0-9a-fA-F]{64}", inner):
            return m.group(0)
        mixed = (any(c.isdigit() for c in inner)
                 and any(c.isupper() for c in inner)
                 and any(c.islower() for c in inner))
        return '"{redacted-opaque}"' if mixed else m.group(0)

    text = QUOTED_OPAQUE_RE.sub(_quoted, text)

    def _bytes(m):
        vals = [int(v) for v in re.findall(r"-?\d+", m.group(0))]
        if vals and all(-128 <= v <= 255 for v in vals):
            return "{redacted-byte-array:%d}" % len(vals)
        return m.group(0)

    text = BYTE_ARRAY_RE.sub(_bytes, text)
    text = HEX_ESCAPE_RUN_RE.sub(
        lambda m: "{redacted-hex-escapes:%d}" % (len(m.group(0)) // 4),
        text)

    def _table(m):
        words = len(re.findall(r"0[xX][0-9a-fA-F]{6,8}", m.group(0)))
        return "{redacted-constant-table:%d-words}" % words

    return CONSTANT_TABLE_RE.sub(_table, text)


def redact_obj(obj, keep_sha256=True):
    return json.loads(redact_text(
        json.dumps(obj, ensure_ascii=False), keep_sha256=keep_sha256))


# --------------------------------------------------------------------------
# Compact bounded ELF parsing (patterns/offsets reused from
# re/deep3_native.py, incl. the ELF64 e_shoff=0x28 fix; round 4 only
# needs header/imports/exports/needed/strings-shape/crypto presence
# as a fallback + cross-check for the Ghidra census)
# --------------------------------------------------------------------------

ELF_MACHINES = {3: "x86", 40: "ARM", 62: "x86_64", 183: "AArch64",
                243: "RISC-V"}
ELF_TYPES = {0: "ET_NONE", 1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN",
             4: "ET_CORE"}
SECTION_NAME_RE = re.compile(r"^\.?[A-Za-z0-9_][A-Za-z0-9_.\-]{0,63}$")
IDENT_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]{0,127}$")
LIB_NAME_RE = re.compile(r"^lib[\w.\-]+\.so(\.\d+)*$")
ALLOWLIST_STRING_RE = re.compile(
    r"^(lib[\w.\-]+\.so(\.\d+)*|classes\d*\.dex|resources\.arsc|"
    r"AndroidManifest\.xml|app\.cricfy[\w.]*|Java_[\w$]+|JNI_OnLoad|"
    r"JNI_OnUnload|[\w.]+\.so)$")
JNI_SIGNATURE_RE = re.compile(
    r"^\([A-Za-z0-9/;$\[\]]{0,200}\)[A-Za-z0-9/;$\[\]]{1,64}$")
JNI_DESCRIPTOR_RE = re.compile(
    r"^L(?:app/cricfy|androidx/datastore|java/lang|android/os)/[\w/$]{1,120};$")

STRING_CATEGORIES = {
    "jni_registration": ("registernatives", "findclass", "getmethodid",
                         "getstaticmethodid", "getfieldid", "newstringutf",
                         "getstringutfchars", "thrownew", "jni_onload"),
    "hash_algorithms": ("sha-256", "sha256", "sha-1", "sha1", "sha-512",
                        "sha512", "md5"),
    "cipher_algorithms": ("aes", "rsa", "chacha", "salsa", "des",
                          "blowfish", "hmac"),
    "anti_debug": ("ptrace", "tracerpid", "frida", "gdb", "debugger",
                   "xposed", "substrate", "zygisk", "lsposed"),
    "root_detection": ("magisk", "supersu", "/system/bin/su", "rooted",
                       "busybox", "kingroot"),
    "emulator_detection": ("emulator", "goldfish", "ranchu",
                           "genymotion", "qemu", "vbox", "nox"),
    "integrity_paths": ("classes.dex", "resources.arsc", ".apk",
                        "androidmanifest.xml", "meta-inf"),
    "package_identity": ("app.cricfy",),
    "proc_paths": ("/proc/", "/sys/"),
    "system_paths": ("/system/", "/data/data/", "/data/app/"),
    "urls": ("http://", "https://"),
    "format_strings": ("%",),
    "android_log_tags": ("android.util.log", "__android_log"),
}

IMPORT_CATEGORIES = {
    "file_io": {"open", "open64", "openat", "openat64", "close", "read",
                "pread", "pread64", "write", "pwrite", "lseek", "lseek64",
                "fopen", "fclose", "fread", "fwrite", "fseek", "ftell",
                "stat", "fstat", "lstat", "access", "readlink", "opendir",
                "readdir", "closedir", "sendfile"},
    "memory_mapping": {"mmap", "mmap64", "munmap", "mprotect", "madvise",
                       "mlock", "malloc", "calloc", "realloc", "free",
                       "memalign", "posix_memalign", "aligned_alloc"},
    "crypto_digest": {"SHA1", "SHA1_Init", "SHA1_Update", "SHA1_Final",
                      "SHA224", "SHA256", "SHA256_Init", "SHA256_Update",
                      "SHA256_Final", "SHA384", "SHA512", "MD5",
                      "MD5_Init", "MD5_Update", "MD5_Final", "EVP_Digest",
                      "EVP_DigestInit_ex", "EVP_DigestUpdate",
                      "EVP_DigestFinal_ex", "EVP_sha256", "HMAC",
                      "AES_encrypt", "AES_decrypt", "RAND_bytes",
                      "getentropy", "arc4random", "arc4random_buf",
                      "CRYPTO_memcmp"},
    "process_anti_debug": {"ptrace", "kill", "tgkill", "getpid",
                           "getppid", "getuid", "geteuid", "prctl",
                           "fork", "vfork", "clone", "execve", "system",
                           "popen", "abort", "raise", "getauxval"},
    "dynamic_loading": {"dlopen", "dlsym", "dlclose", "dlerror",
                        "dladdr", "dl_iterate_phdr"},
    "network": {"socket", "connect", "bind", "listen", "accept", "send",
                "recv", "sendto", "recvfrom", "getaddrinfo",
                "gethostbyname"},
    "threading": {"pthread_create", "pthread_join", "pthread_mutex_lock",
                  "pthread_mutex_unlock", "pthread_once",
                  "pthread_self"},
    "android_platform": {"__android_log_print", "__android_log_write",
                         "__android_log_vprint",
                         "__system_property_get", "AAssetManager_open",
                         "AAsset_read"},
    "string_memory": {"memcpy", "memmove", "memset", "memcmp", "memchr",
                      "strlen", "strnlen", "strcmp", "strncmp", "strcpy",
                      "strncpy", "strchr", "strstr", "strdup", "snprintf",
                      "vsnprintf", "sprintf", "printf", "fprintf", "atoi",
                      "strtol", "strtoul"},
    "time_random": {"time", "clock_gettime", "gettimeofday", "clock",
                    "nanosleep", "usleep", "sleep", "rand", "srand",
                    "random", "getrandom"},
    "hardening_runtime": {"__stack_chk_fail", "__stack_chk_guard",
                          "__cxa_finalize", "__cxa_atexit", "__cxa_throw",
                          "_Unwind_Resume", "__assert_fail"},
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
    base = name.split("@", 1)[0]
    if IDENT_RE.match(base):
        return base[:128]
    if base.startswith("_Z") and re.fullmatch(r"[A-Za-z0-9_$]{1,160}",
                                             base):
        return base[:160]
    return None


def can_read(data, off, size):
    return (isinstance(off, int) and isinstance(size, int)
            and 0 <= off and 0 <= size and off + size <= len(data))


def unpack_at(fmt, data, off):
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


def _words_be(hex_words):
    return b"".join(bytes.fromhex(w) for w in hex_words)


def _words_le(hex_words):
    return b"".join(bytes.fromhex(w)[::-1] for w in hex_words)


# Published algorithm constants; presence labels + offsets only.
CRYPTO_PATTERNS = [
    ("sha256_k_prefix_be",
     _words_be(["428a2f98", "71374491", "b5c0fbcf", "e9b5dba5"])),
    ("sha256_k_prefix_le",
     _words_le(["428a2f98", "71374491", "b5c0fbcf", "e9b5dba5"])),
    ("sha256_iv_prefix_be",
     _words_be(["6a09e667", "bb67ae85", "3c6ef372", "a54ff53a"])),
    ("sha256_iv_prefix_le",
     _words_le(["6a09e667", "bb67ae85", "3c6ef372", "a54ff53a"])),
    ("aes_sbox_prefix",
     bytes([0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5,
            0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76])),
    ("aes_inv_sbox_prefix",
     bytes([0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38,
            0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB])),
    ("sha512_k_prefix_be",
     _words_be(["428a2f98d728ae22", "7137449123ef65cd"])),
    ("sha1_iv_prefix_be",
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


def crypto_presence(data):
    present = {}
    for label, pattern in CRYPTO_PATTERNS:
        offsets = []
        start = 0
        while len(offsets) < 8:
            idx = data.find(pattern, start)
            if idx < 0:
                break
            offsets.append(idx)
            start = idx + 1
        present[label] = bool(offsets)
        if offsets:
            present[label + "_file_offsets"] = offsets
    present["sha256_k_present"] = bool(
        present.get("sha256_k_prefix_be")
        or present.get("sha256_k_prefix_le"))
    present["sha256_iv_present"] = bool(
        present.get("sha256_iv_prefix_be")
        or present.get("sha256_iv_prefix_le"))
    present["aes_sbox_present"] = bool(present.get("aes_sbox_prefix"))
    return present


def string_shape(data):
    ascii_strings = [m.group(0).decode("ascii", errors="replace")
                     for m in re.finditer(rb"[\x20-\x7e]{4,}", data)]
    utf16 = []
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", data):
        try:
            utf16.append(m.group(0).decode("utf-16-le"))
        except UnicodeDecodeError:
            continue
    strings = ascii_strings + utf16
    categories = {}
    for label, needles in STRING_CATEGORIES.items():
        hits = sum(1 for s in strings
                   if any(n in s.lower() for n in needles))
        if hits:
            categories[label] = hits
    allowlisted = sorted({s for s in strings
                          if ALLOWLIST_STRING_RE.match(s)})
    signatures = sorted({s for s in strings
                         if JNI_SIGNATURE_RE.match(s)})
    descriptors = sorted({s for s in strings
                          if JNI_DESCRIPTOR_RE.match(s)})
    return {
        "printable_ascii_strings": len(ascii_strings),
        "utf16le_strings": len(utf16),
        "categories": categories,
        "allowlisted_strings": allowlisted[:80],
        "jni_signature_strings": signatures[:MAX_LIST],
        "jni_class_descriptors_allowlisted": descriptors[:80],
    }


def elf_summary(data):
    """Compact ELF view; never raises on malformed input."""
    summary = {
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "entropy_bits_per_byte": round(shannon_entropy(data), 4),
        "is_elf": data[:4] == b"\x7fELF",
        "parse_notes": [],
        "strings": string_shape(data),
        "crypto_presence": crypto_presence(data),
    }
    if not summary["is_elf"] or len(data) < 16:
        summary["parse_notes"].append("not an ELF file / truncated")
        return summary
    ei_class, ei_data = data[4], data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        summary["parse_notes"].append(
            f"unknown EI_CLASS={ei_class} EI_DATA={ei_data}")
        return summary
    bits = 64 if ei_class == 2 else 32
    endian = "<" if ei_data == 1 else ">"
    if bits == 64:
        # ELF64 e_shoff is at 0x28 (0x20 is e_phoff; round-2 bug).
        vals = unpack_at(endian + "HHIQQQIHHHHHH", data, 16)
        sh_fmt, sh_min = endian + "IIQQQQIIQQ", 64
    else:
        vals = unpack_at(endian + "HHIIIIIHHHHHH", data, 16)
        sh_fmt, sh_min = endian + "IIIIIIIIII", 40
    if vals is None:
        summary["parse_notes"].append("truncated ELF header")
        return summary
    (e_type, e_machine, _ver, _entry, _phoff, e_shoff, _flags,
     _ehsize, _phentsize, _phnum, e_shentsize, e_shnum,
     e_shstrndx) = vals
    summary["header"] = {
        "bits": bits,
        "endianness": "little" if ei_data == 1 else "big",
        "type": ELF_TYPES.get(e_type, f"e_type={e_type}"),
        "machine": ELF_MACHINES.get(e_machine, f"e_machine={e_machine}"),
    }
    sections = []
    if e_shoff and e_shentsize >= sh_min:
        def raw_section(index):
            v = unpack_at(sh_fmt, data, e_shoff + index * e_shentsize)
            if v is None:
                return None
            name, typ, flags, addr, off, size, link, info, _al, entsz = v
            return {"name_off": name, "type_id": typ, "flags": flags,
                    "addr": addr, "offset": off, "size": size,
                    "link": link, "info": info, "entsize": entsz}
        first = raw_section(0)
        if first is not None:
            shnum = e_shnum or first["size"]
            shstrndx = first["link"] if e_shstrndx == 0xFFFF \
                else e_shstrndx
            if shnum > 4096:
                summary["parse_notes"].append(
                    f"e_shnum={shnum} capped at 4096")
                shnum = 4096
            raw = [raw_section(i) for i in range(shnum)]
            raw = [s for s in raw if s is not None]
            shstrtab = b""
            if 0 <= shstrndx < len(raw):
                s = raw[shstrndx]
                shstrtab = table_slice(data, s["offset"], s["size"])
            for sec in raw:
                name = cstr(shstrtab, sec["name_off"], cap=128)
                sec["name"] = name if SECTION_NAME_RE.match(name or "") \
                    else ("" if not name
                          else "{nonstandard-section-name}")
                sections.append(sec)
    elif e_shoff:
        summary["parse_notes"].append("e_shentsize below minimum")
    else:
        summary["parse_notes"].append("no section header table")
    summary["sections"] = [
        {"name": s["name"], "type_id": s["type_id"], "size": s["size"],
         "offset": s["offset"], "addr": s["addr"]}
        for s in sections[:MAX_LIST]]
    summary["section_count"] = len(sections)

    def linked_strtab(sec):
        link = sec.get("link")
        if not isinstance(link, int) or not (0 <= link < len(sections)):
            return b""
        s = sections[link]
        return table_slice(data, s["offset"], s["size"])

    exports, imports, needed, soname = [], [], [], None
    for sec in sections:
        if sec["type_id"] == 11:  # SHT_DYNSYM
            entsize = sec["entsize"] or 0
            min_entsize = 24 if bits == 64 else 16
            if entsize < min_entsize or not sec["size"]:
                continue
            strtab = linked_strtab(sec)
            count = min(sec["size"] // entsize, 200000)
            for j in range(count):
                off = sec["offset"] + j * entsize
                if bits == 64:
                    v = unpack_at(endian + "IBBHQQ", data, off)
                    if v is None:
                        continue
                    st_name, st_info, _o, st_shndx, _val, st_size = v
                else:
                    v = unpack_at(endian + "IIIBBH", data, off)
                    if v is None:
                        continue
                    st_name, _val, st_size, st_info, _o, st_shndx = v
                name = cstr(strtab, st_name)
                if not name:
                    continue
                record = {"name": name, "bind": st_info >> 4,
                          "sym_type": st_info & 0xF, "size": st_size}
                if st_shndx == 0:
                    imports.append(record)
                elif record["bind"] in (1, 2) \
                        and record["sym_type"] in (1, 2, 6):
                    exports.append(record)
        elif sec["type_id"] == 6:  # SHT_DYNAMIC
            entsize = sec["entsize"] or (16 if bits == 64 else 8)
            if entsize < (16 if bits == 64 else 8) or not sec["size"]:
                continue
            strtab = linked_strtab(sec)
            fmt = endian + ("qQ" if bits == 64 else "iI")
            for j in range(min(sec["size"] // entsize, 4096)):
                v = unpack_at(fmt, data, sec["offset"] + j * entsize)
                if v is None:
                    continue
                tag, val = v
                if tag == 0:
                    break
                if tag == 1:  # DT_NEEDED
                    name = cstr(strtab, val, cap=128)
                    needed.append(
                        name if LIB_NAME_RE.match(name or "")
                        else "{nonstandard-needed-name}")
                elif tag == 14:  # DT_SONAME
                    name = cstr(strtab, val, cap=128)
                    soname = name if LIB_NAME_RE.match(name or "") else (
                        "{nonstandard-soname}" if name else None)
    export_names = sorted({s["name"] for s in exports})
    import_names = sorted({s["name"].split("@", 1)[0] for s in imports})
    by_category = collections.defaultdict(list)
    for name in import_names:
        by_category[import_category(name)].append(
            symbol_label(name) or "{opaque-name}")
    summary["needed_libraries"] = needed
    summary["soname"] = soname
    summary["exports"] = {
        "count": len(export_names),
        "names": sorted({symbol_label(n) for n in export_names
                         if symbol_label(n)})[:MAX_LIST],
        "jni_exports": sorted(
            n for n in export_names
            if n in ("JNI_OnLoad", "JNI_OnUnload")
            or n.startswith("Java_")),
        "function_count": sum(1 for s in exports if s["sym_type"] == 2),
    }
    summary["imports"] = {
        "count": len(import_names),
        "names": sorted({symbol_label(n) or "{opaque-name}"
                         for n in import_names})[:MAX_LIST],
        "by_category": {
            cat: {"count": len(names), "names": sorted(set(names))[:80]}
            for cat, names in sorted(by_category.items())},
        "stack_canary_import": "__stack_chk_fail" in import_names,
        "fortify_checked_import_count": sum(
            1 for n in import_names
            if n.startswith("__") and n.endswith("_chk")),
    }
    return summary


# --------------------------------------------------------------------------
# APK inventory + extraction (temp dir only, never the artifact)
# --------------------------------------------------------------------------

def inventory_and_extract(apk_path, work_dir):
    """List every lib/<abi>/*.so; extract target copies into work_dir
    under sanitised names. Returns (inventory, extracted) where
    extracted maps (abi, basename) -> Path."""
    target_keys = {(abi, base) for abi, base, _req in TARGETS}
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
                "size": info.file_size,
                "compressed_size": info.compress_size,
                "target": (abi, basename) in target_keys,
            }
            if entry["target"]:
                data = zf.read(name)
                entry["sha256"] = hashlib.sha256(data).hexdigest()
                safe = re.sub(r"[^A-Za-z0-9_.\-]", "_",
                              f"{abi}__{basename}")
                dest = Path(work_dir) / safe
                dest.write_bytes(data)
                extracted[(abi, basename)] = dest
            inventory.append(entry)
    targets = []
    for abi, basename, required in TARGETS:
        present = (abi, basename) in extracted
        targets.append({
            "abi": abi, "basename": basename, "required": required,
            "present_in_apk": present,
            "status": "present" if present else (
                "missing_required" if required else "absent_optional"),
        })
    return {
        "libraries": inventory,
        "library_count": len(inventory),
        "abis_present": sorted({e["abi"] for e in inventory}),
        "targets": targets,
        "note": "extracted .so copies live in a temporary work dir "
                "only and are never written to the out dir/artifact",
    }, extracted


# --------------------------------------------------------------------------
# Ghidra headless runner (shape reused from re/deep3_native.py)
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


def parse_jsonl(path):
    """Tolerant JSONL parse: partial output (launcher timeout) and
    malformed lines are recorded, never raised."""
    records = []
    malformed = 0
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return records, malformed
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            malformed += 1
            continue
        if isinstance(record, dict):
            records.append(record)
        else:
            malformed += 1
    return records, malformed


def run_ghidra_target(launcher, so_path, abi, basename, work_dir,
                      java_home, timeout, decompile_timeout, max_lines):
    label = f"{abi}/{basename}"
    safe = re.sub(r"[^A-Za-z0-9_.\-]", "_", label)
    proj_dir = Path(work_dir) / f"ghidra_proj_{safe}"
    proj_dir.mkdir(parents=True, exist_ok=True)
    out_jsonl = Path(work_dir) / f"ghidra_decompile_{safe}.jsonl"
    script_dir = Path(__file__).resolve().parent
    cmd = [
        str(launcher), str(proj_dir), "cricfy_native_decompile_all",
        "-import", str(so_path),
        "-scriptPath", str(script_dir),
        "-postScript", "ghidra_decompile_all.py", str(out_jsonl),
        str(decompile_timeout), str(max_lines),
        "-deleteProject",
    ]
    env = dict(os.environ)
    if java_home:
        env["JAVA_HOME"] = str(java_home)
    record = {
        "target": label,
        "command_shape": ("analyzeHeadless <projdir> <projname> -import "
                          "<so> -scriptPath re -postScript "
                          "ghidra_decompile_all.py <out.jsonl> "
                          "<decompile-timeout> <max-lines> "
                          "-deleteProject"),
        "timeout_seconds": timeout,
        "decompile_timeout_seconds": decompile_timeout,
        "max_pseudocode_lines": max_lines,
    }
    log = ""
    try:
        proc = subprocess.run(
            cmd, env=env, timeout=timeout, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, errors="replace")
        record["returncode"] = proc.returncode
        log = proc.stdout or ""
    except subprocess.TimeoutExpired as exc:
        record["status"] = "timeout_partial" \
            if out_jsonl.is_file() else "timeout_no_output"
        raw = exc.stdout or ""
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", errors="replace")
        log = raw
    except OSError as exc:
        record["status"] = "launch_failed"
        record["error"] = redact_text(repr(exc))[:500]
        record["records"] = []
        return record
    record["log_tail_redacted"] = [
        redact_text(line)[:300] for line in log.splitlines()[-40:]]
    # analyzeHeadless can exit 0 despite a script error, and can be
    # killed leaving partial JSONL: records present + a summary
    # record is the success criterion.
    if not out_jsonl.is_file():
        record.setdefault("status", "no_output")
        record["records"] = []
        return record
    records, malformed = parse_jsonl(out_jsonl)
    record["records"] = records
    record["malformed_jsonl_lines"] = malformed
    record["record_types"] = dict(sorted(
        collections.Counter(r.get("type", "?") for r in records).items()))
    has_summary = any(r.get("type") == "summary" for r in records)
    if record.get("status", "").startswith("timeout"):
        pass  # timeout_partial already recorded
    elif has_summary and records:
        record["status"] = "ok"
    elif records:
        record["status"] = "partial_no_summary"
    else:
        record["status"] = "empty_output"
    return record


def records_by_type(records):
    by_type = collections.defaultdict(list)
    for record in records or []:
        by_type[record.get("type", "?")].append(record)
    return by_type


def first_record(by_type, type_name):
    items = by_type.get(type_name) or []
    return items[0] if items else {}


# --------------------------------------------------------------------------
# Per-library census files (redacted pseudocode evidence for artifact)
# --------------------------------------------------------------------------

def census_file_stem(abi, basename):
    stem = basename[:-3] if basename.endswith(".so") else basename
    return re.sub(r"[^A-Za-z0-9_.\-]", "_", f"{abi}__{stem}")


def write_census_files(out_dir, abi, basename, ghidra_record):
    """Write redacted JSONL + TXT census for one target under
    <out-dir>/native4/. Always writes both files (a failure record
    when the Ghidra leg produced nothing) so the artifact shape is
    stable. Returns file metadata for the summary."""
    native_dir = Path(out_dir) / "native4"
    native_dir.mkdir(parents=True, exist_ok=True)
    stem = census_file_stem(abi, basename)
    jsonl_path = native_dir / f"{stem}.jsonl"
    txt_path = native_dir / f"{stem}.txt"
    records = (ghidra_record or {}).get("records") or []
    status = (ghidra_record or {}).get("status", "not_run")
    if not records:
        records = [{
            "type": "census_failure",
            "target": f"{abi}/{basename}",
            "status": status,
            "error": (ghidra_record or {}).get("error"),
            "note": "Ghidra leg produced no census records; see "
                    "deep4-native.json ghidra section for log tail",
        }]
    # Pseudocode is redacted as plain text (stricter sweep, incl.
    # 64-hex and hex-escape runs) before JSON dumping; the rest of
    # each record goes through the JSON-text sweep.
    redacted = []
    for record in records:
        rest = {k: v for k, v in record.items() if k != "pseudocode"}
        clean = redact_obj(rest, keep_sha256=False)
        if "pseudocode" in record:
            pseudo = record.get("pseudocode")
            clean["pseudocode"] = redact_text(
                pseudo, keep_sha256=False) if pseudo else pseudo
        redacted.append(clean)
    jsonl_text = "".join(
        json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n"
        for r in redacted)
    jsonl_path.write_text(jsonl_text, encoding="utf-8")

    lines = [
        f"# Pseudocode census: {abi}/{basename}",
        f"# Ghidra leg status: {status}",
        "# Derived evidence (small library), redacted: long hex, "
        "opaque strings,",
        "# URLs, byte arrays and constant tables removed. "
        "Structure/flow only;",
        "# no bypass/patch/key material. SHA-256 K presence is a "
        "boolean in the",
        "# crypto_scan record, not a dumped table.",
        "",
    ]
    for record in redacted:
        rtype = record.get("type", "?")
        if rtype == "function":
            lines.append("=" * 72)
            lines.append(
                f"{record.get('name')} @ {record.get('address_offset')} "
                f"size={record.get('size')} "
                f"external={record.get('external')} "
                f"thunk={record.get('thunk')}")
            lines.append(f"signature: {record.get('signature')}")
            callees = [c.get("name") for c in record.get("callees", [])
                       if isinstance(c, dict)]
            callers = [c.get("name") for c in record.get("callers", [])
                       if isinstance(c, dict)]
            lines.append(f"callees: {callees}")
            lines.append(f"callers: {callers}")
            scan = record.get("body_scan") or {}
            if scan:
                lines.append(
                    "flow: instructions="
                    f"{scan.get('instruction_count')} calls="
                    f"{scan.get('call_instructions')} cond_branches="
                    f"{scan.get('conditional_branches')} jumps="
                    f"{scan.get('unconditional_jumps')} terminal="
                    f"{scan.get('terminal_instructions')}")
                strings = scan.get("strings_referenced") or []
                if strings:
                    lines.append(f"strings_referenced: {strings}")
            lines.append(
                f"decompile: {record.get('decompile_status')} "
                f"lines={record.get('pseudocode_lines')} "
                f"truncated={record.get('pseudocode_truncated')}"
                + (f" error={record.get('decompile_error')}"
                   if record.get("decompile_error") else ""))
            lines.append("-" * 72)
            lines.append(record.get("pseudocode")
                         or "(no pseudocode)")
            lines.append("")
        else:
            lines.append("=" * 72)
            lines.append(f"# record type: {rtype}")
            lines.append(json.dumps(record, indent=2,
                                    ensure_ascii=False,
                                    sort_keys=True))
            lines.append("")
    txt_text = redact_text("\n".join(lines) + "\n", keep_sha256=False)
    txt_path.write_text(txt_text, encoding="utf-8")
    return {
        "jsonl": f"native4/{jsonl_path.name}",
        "txt": f"native4/{txt_path.name}",
        "jsonl_bytes": len(jsonl_text.encode("utf-8")),
        "txt_bytes": len(txt_text.encode("utf-8")),
        "jsonl_sha256": hashlib.sha256(
            jsonl_text.encode("utf-8")).hexdigest(),
        "record_count": len(redacted),
    }


# --------------------------------------------------------------------------
# Per-library summary + call-graph shape (summary carries no pseudocode)
# --------------------------------------------------------------------------

def size_stats(sizes):
    sizes = sorted(s for s in sizes if isinstance(s, int))
    if not sizes:
        return {"count": 0}
    buckets = {"<=16": 0, "17-64": 0, "65-256": 0, "257-1024": 0,
               ">1024": 0}
    for size in sizes:
        if size <= 16:
            buckets["<=16"] += 1
        elif size <= 64:
            buckets["17-64"] += 1
        elif size <= 256:
            buckets["65-256"] += 1
        elif size <= 1024:
            buckets["257-1024"] += 1
        else:
            buckets[">1024"] += 1
    return {
        "count": len(sizes), "min": sizes[0], "max": sizes[-1],
        "total": sum(sizes),
        "mean": round(sum(sizes) / len(sizes), 2),
        "median": sizes[len(sizes) // 2],
        "size_buckets": buckets,
    }


def internal_functions(by_type):
    return [f for f in by_type.get("function", [])
            if not f.get("external")]


def call_graph_shape(functions):
    """Nodes = internal functions (keyed by address offset, falling
    back to name); edges = internal callees. Shape only: degree
    distribution, components, SCCs, longest SCC-DAG path."""
    def key_of(ref):
        if not isinstance(ref, dict):
            return None
        return ref.get("address_offset") or ref.get("name")

    nodes = {}
    for func in functions:
        key = func.get("address_offset") or func.get("name")
        if key:
            nodes[key] = func.get("name")
    edges = {key: set() for key in nodes}
    external_callee_names = collections.Counter()
    self_loops = 0
    for func in functions:
        src = func.get("address_offset") or func.get("name")
        if src not in edges:
            continue
        for callee in func.get("callees") or []:
            if not isinstance(callee, dict):
                continue
            if callee.get("external"):
                if callee.get("name"):
                    external_callee_names[callee["name"]] += 1
                continue
            dst = key_of(callee)
            if dst in edges:
                if dst == src:
                    self_loops += 1
                edges[src].add(dst)
    in_degree = collections.Counter()
    for src, dsts in edges.items():
        for dst in dsts:
            in_degree[dst] += 1
    out_degrees = [len(dsts) for dsts in edges.values()]
    in_degrees = [in_degree.get(key, 0) for key in edges]
    edge_count = sum(out_degrees)
    # Weakly connected components (undirected BFS).
    undirected = {key: set(dsts) for key, dsts in edges.items()}
    for src, dsts in edges.items():
        for dst in dsts:
            undirected[dst].add(src)
    seen = set()
    component_sizes = []
    for start in undirected:
        if start in seen:
            continue
        stack, size = [start], 0
        seen.add(start)
        while stack:
            node = stack.pop()
            size += 1
            for nxt in undirected[node]:
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
        component_sizes.append(size)
    # SCCs via iterative Kosaraju.
    visited, order = set(), []
    for start in edges:
        if start in visited:
            continue
        stack = [(start, iter(sorted(edges[start])))]
        visited.add(start)
        while stack:
            node, it = stack[-1]
            advanced = False
            for nxt in it:
                if nxt not in visited:
                    visited.add(nxt)
                    stack.append((nxt, iter(sorted(edges[nxt]))))
                    advanced = True
                    break
            if not advanced:
                order.append(node)
                stack.pop()
    reverse = {key: set() for key in edges}
    for src, dsts in edges.items():
        for dst in dsts:
            reverse[dst].add(src)
    assigned, sccs = set(), []
    for start in reversed(order):
        if start in assigned:
            continue
        stack, comp = [start], []
        assigned.add(start)
        while stack:
            node = stack.pop()
            comp.append(node)
            for nxt in reverse[node]:
                if nxt not in assigned:
                    assigned.add(nxt)
                    stack.append(nxt)
        sccs.append(comp)
    # Longest path in the SCC DAG (depth shape).
    comp_of = {}
    for idx, comp in enumerate(sccs):
        for node in comp:
            comp_of[node] = idx
    dag = collections.defaultdict(set)
    for src, dsts in edges.items():
        for dst in dsts:
            if comp_of[src] != comp_of[dst]:
                dag[comp_of[src]].add(comp_of[dst])
    memo = {}

    def longest(node, guard):
        if node in memo:
            return memo[node]
        if node in guard:
            return 0
        guard.add(node)
        best = 0
        for nxt in dag.get(node, ()):
            best = max(best, 1 + longest(nxt, guard))
        guard.discard(node)
        memo[node] = best
        return best

    sys.setrecursionlimit(max(1000, len(sccs) * 4 + 100))
    depth = max((longest(i, set()) for i in range(len(sccs))),
                default=0)
    return {
        "node_count": len(nodes),
        "internal_edge_count": edge_count,
        "self_loops": self_loops,
        "external_callee_distinct": len(external_callee_names),
        "external_callees": dict(sorted(
            external_callee_names.items())[:MAX_LIST]),
        "out_degree_max": max(out_degrees, default=0),
        "in_degree_max": max(in_degrees, default=0),
        "leaf_count_out_degree_0": sum(1 for d in out_degrees if d == 0),
        "root_count_in_degree_0": sum(1 for d in in_degrees if d == 0),
        "weakly_connected_components": len(component_sizes),
        "largest_component_size": max(component_sizes, default=0),
        "scc_count": len(sccs),
        "largest_scc_size": max((len(c) for c in sccs), default=0),
        "cyclic_scc_count": sum(1 for c in sccs if len(c) > 1),
        "scc_dag_longest_path_edges": depth,
    }


def library_summary(abi, basename, elf, ghidra_record, census_files):
    by_type = records_by_type((ghidra_record or {}).get("records"))
    functions = by_type.get("function", [])
    internal = internal_functions(by_type)
    summary_record = first_record(by_type, "summary")
    imports = first_record(by_type, "imports")
    exports = first_record(by_type, "exports")
    registernatives = first_record(by_type, "registernatives")
    rodata = first_record(by_type, "rodata_census")
    crypto = first_record(by_type, "crypto_scan")
    meta = first_record(by_type, "program_meta")
    decompile_status = collections.Counter(
        f.get("decompile_status", "?") for f in functions)
    named = [f for f in internal
             if f.get("name") and not str(f["name"]).startswith("FUN_")]
    return {
        "abi": abi,
        "basename": basename,
        "ghidra_status": (ghidra_record or {}).get("status", "not_run"),
        "elf": elf,
        "program": {
            "language_id": meta.get("language_id"),
            "compiler_spec_id": meta.get("compiler_spec_id"),
            "pointer_size": meta.get("pointer_size"),
            "memory_blocks": meta.get("memory_blocks"),
        },
        "functions": {
            "total_records": len(functions),
            "internal_count": len(internal),
            "external_count": len(functions) - len(internal),
            "thunk_count": sum(1 for f in functions if f.get("thunk")),
            "named_internal_count": len(named),
            "unnamed_fun_count": len(internal) - len(named),
            "named_internal": sorted(
                {f["name"] for f in named})[:MAX_LIST],
            "size_stats_internal": size_stats(
                [f.get("size") for f in internal]),
            "decompile_status_counts": dict(sorted(
                decompile_status.items())),
            "pseudocode_truncated_count": sum(
                1 for f in functions if f.get("pseudocode_truncated")),
            "script_function_counts": summary_record.get(
                "function_counts"),
            "script_errors": summary_record.get("errors"),
            "largest_internal": [
                {"name": f.get("name"),
                 "address_offset": f.get("address_offset"),
                 "size": f.get("size")}
                for f in sorted(
                    internal,
                    key=lambda f: -(f.get("size") or 0))[:10]],
        },
        "call_graph": call_graph_shape(internal),
        "imports": {
            "count": imports.get("import_count"),
            "names": [i.get("name") for i in imports.get("imports", [])
                      if isinstance(i, dict)][:MAX_LIST],
            "by_category": imports.get("by_category"),
            "detail": (imports.get("imports") or [])[:MAX_LIST],
        },
        "exports": {
            "count": exports.get("export_count"),
            "jni_exports": exports.get("jni_exports"),
            "detail": (exports.get("exports") or [])[:MAX_LIST],
        },
        "jni_registration": {
            "native_method_entries": (
                registernatives.get("native_method_entries") or []
            )[:MAX_LIST],
            "native_method_entry_count": registernatives.get(
                "native_method_entry_count"),
            "registernatives_call_candidates": (
                registernatives.get(
                    "registernatives_call_candidates") or []
            )[:MAX_LIST],
            "string_xrefs": registernatives.get("string_xrefs"),
            "jni_symbols": registernatives.get("jni_symbols"),
        },
        "rodata": {
            "blocks": rodata.get("blocks"),
            "total_printable_strings": rodata.get(
                "total_printable_strings"),
            "length_buckets": rodata.get("length_buckets"),
            "categories": rodata.get("categories"),
            "allowlisted_strings": rodata.get("allowlisted_strings"),
            "jni_signature_strings": rodata.get(
                "jni_signature_strings"),
        },
        "crypto_presence_ghidra": crypto.get("presence"),
        "census_files": census_files,
    }


# --------------------------------------------------------------------------
# Cross-ABI diff (profile library)
# --------------------------------------------------------------------------

def _set_diff(a, b):
    a, b = set(a or []), set(b or [])
    return {
        "common": sorted(a & b)[:MAX_LIST],
        "common_count": len(a & b),
        "only_first": sorted(a - b)[:MAX_LIST],
        "only_first_count": len(a - b),
        "only_second": sorted(b - a)[:MAX_LIST],
        "only_second_count": len(b - a),
        "jaccard": round(len(a & b) / len(a | b), 4) if (a | b) else None,
    }


def _jni_table_set(lib):
    entries = (lib.get("jni_registration") or {}).get(
        "native_method_entries") or []
    return {f"{e.get('name')}{e.get('signature')}"
            for e in entries if isinstance(e, dict) and e.get("name")}


def _string_label_set(lib):
    labels = set()
    rodata = lib.get("rodata") or {}
    for entry in rodata.get("allowlisted_strings") or []:
        if isinstance(entry, dict) and entry.get("label"):
            labels.add(entry["label"])
    for entry in rodata.get("jni_signature_strings") or []:
        if isinstance(entry, dict) and entry.get("signature"):
            labels.add(entry["signature"])
    elf_strings = ((lib.get("elf") or {}).get("strings") or {})
    labels.update(elf_strings.get("allowlisted_strings") or [])
    labels.update(elf_strings.get("jni_signature_strings") or [])
    return labels


def _string_category_set(lib):
    cats = set(((lib.get("rodata") or {}).get("categories") or {}).keys())
    elf_strings = ((lib.get("elf") or {}).get("strings") or {})
    cats.update((elf_strings.get("categories") or {}).keys())
    return cats


def _crypto_present_set(lib):
    present = set()
    for source in (lib.get("crypto_presence_ghidra"),
                   ((lib.get("elf") or {}).get("crypto_presence"))):
        if isinstance(source, dict):
            for key, value in source.items():
                if value is True:
                    present.add(key)
    return present


def cross_abi_diff(libraries):
    """libraries: {(abi, basename): library_summary}. Diffs every
    non-arm64 profile copy against arm64-v8a, plus shared-counter
    arm64 as a genuine-AndroidX baseline contrast."""
    profile = {abi: lib for (abi, base), lib in libraries.items()
               if base == PROFILE_LIB}
    result = {
        "profile_abis_available": sorted(profile),
        "baseline_abi": "arm64-v8a",
        "diffs": {},
        "note": "shape diff only; address offsets and instruction "
                "sizes are ABI-specific and are not expected to "
                "match -- counts, sets and graph shape are the "
                "comparable quantities",
    }
    base = profile.get("arm64-v8a")
    if base is None:
        result["status"] = "no_arm64_profile_baseline"
        return result
    result["status"] = "ok"
    for abi in sorted(profile):
        if abi == "arm64-v8a":
            continue
        other = profile[abi]
        bf, of = base["functions"], other["functions"]
        bg, og = base["call_graph"], other["call_graph"]
        result["diffs"][f"arm64-v8a_vs_{abi}"] = {
            "function_counts": {
                "arm64_internal": bf["internal_count"],
                "other_internal": of["internal_count"],
                "delta": of["internal_count"] - bf["internal_count"],
                "arm64_external": bf["external_count"],
                "other_external": of["external_count"],
                "arm64_named": bf["named_internal_count"],
                "other_named": of["named_internal_count"],
            },
            "size_stats": {
                "arm64": bf["size_stats_internal"],
                "other": of["size_stats_internal"],
                "total_size_ratio_other_over_arm64": (
                    round(of["size_stats_internal"].get("total", 0)
                          / bf["size_stats_internal"]["total"], 4)
                    if bf["size_stats_internal"].get("total") else None),
            },
            "named_functions": _set_diff(bf["named_internal"],
                                         of["named_internal"]),
            "call_graph_shape": {
                key: {"arm64": bg.get(key), "other": og.get(key)}
                for key in ("node_count", "internal_edge_count",
                            "self_loops", "out_degree_max",
                            "in_degree_max", "leaf_count_out_degree_0",
                            "root_count_in_degree_0",
                            "weakly_connected_components",
                            "largest_scc_size", "cyclic_scc_count",
                            "scc_dag_longest_path_edges",
                            "external_callee_distinct")
            },
            "external_callees": _set_diff(
                list(bg["external_callees"].keys()),
                list(og["external_callees"].keys())),
            "imports": _set_diff(base["imports"]["names"],
                                 other["imports"]["names"]),
            "jni_table": _set_diff(_jni_table_set(base),
                                   _jni_table_set(other)),
            "string_labels_allowlisted": _set_diff(
                _string_label_set(base), _string_label_set(other)),
            "string_categories": _set_diff(
                _string_category_set(base), _string_category_set(other)),
            "crypto_presence": _set_diff(_crypto_present_set(base),
                                         _crypto_present_set(other)),
            "decompile_status": {
                "arm64": bf["decompile_status_counts"],
                "other": of["decompile_status_counts"],
            },
            "elf": {
                "arm64_size": (base.get("elf") or {}).get("size"),
                "other_size": (other.get("elf") or {}).get("size"),
                "arm64_needed": (base.get("elf") or {}).get(
                    "needed_libraries"),
                "other_needed": (other.get("elf") or {}).get(
                    "needed_libraries"),
                "arm64_canary": ((base.get("elf") or {}).get("imports")
                                 or {}).get("stack_canary_import"),
                "other_canary": ((other.get("elf") or {}).get("imports")
                                 or {}).get("stack_canary_import"),
            },
        }
    counter = libraries.get(("arm64-v8a", SHARED_COUNTER_LIB))
    if counter is not None:
        result["shared_counter_baseline_contrast"] = {
            "profile_arm64_internal_functions":
                base["functions"]["internal_count"],
            "shared_counter_arm64_internal_functions":
                counter["functions"]["internal_count"],
            "profile_imports": base["imports"]["names"],
            "shared_counter_imports": counter["imports"]["names"],
            "profile_jni_table": sorted(_jni_table_set(base)),
            "shared_counter_jni_table": sorted(_jni_table_set(counter)),
            "profile_crypto_presence": sorted(
                _crypto_present_set(base)),
            "shared_counter_crypto_presence": sorted(
                _crypto_present_set(counter)),
            "note": "shared-counter is the genuine AndroidX baseline "
                    "(round-3 identification); contrast is shape "
                    "only",
        }
    return result


# --------------------------------------------------------------------------
# Pseudocode signal extraction (shape heuristics, labelled inference)
# --------------------------------------------------------------------------

# JNIEnv vtable indices for the slots relevant to shape inference.
# Offsets in pseudocode are candidates only: the same scalar can be
# a struct-field offset, so a name is suggested, never asserted.
JNI_VTABLE_SLOTS = {
    6: "FindClass", 14: "ThrowNew", 15: "ExceptionOccurred",
    17: "ExceptionClear", 21: "NewGlobalRef", 22: "DeleteGlobalRef",
    23: "DeleteLocalRef", 31: "GetObjectClass", 33: "GetMethodID",
    94: "GetFieldID", 113: "GetStaticMethodID",
    163: "NewString", 164: "GetStringLength", 165: "GetStringChars",
    166: "ReleaseStringChars", 167: "NewStringUTF",
    168: "GetStringUTFLength", 169: "GetStringUTFChars",
    170: "ReleaseStringUTFChars", 171: "GetArrayLength",
    172: "NewObjectArray", 173: "GetObjectArrayElement",
    176: "NewByteArray", 184: "GetByteArrayElements",
    192: "ReleaseByteArrayElements", 200: "GetByteArrayRegion",
    208: "SetByteArrayRegion", 215: "RegisterNatives",
    216: "UnregisterNatives", 219: "GetJavaVM",
    221: "GetStringUTFRegion", 222: "GetPrimitiveArrayCritical",
    223: "ReleasePrimitiveArrayCritical", 224: "GetStringCritical",
    225: "ReleaseStringCritical", 228: "ExceptionCheck",
    229: "NewDirectByteBuffer", 230: "GetDirectBufferAddress",
}
INPUT_CONVERSION_SLOTS = {
    "GetStringUTFChars", "GetStringChars", "GetStringUTFLength",
    "GetStringLength", "GetByteArrayElements", "GetArrayLength",
    "GetPrimitiveArrayCritical", "GetByteArrayRegion",
    "GetStringUTFRegion", "GetStringCritical",
    "GetDirectBufferAddress",
}
OUTPUT_ENCODING_SLOTS = {
    "NewByteArray", "NewStringUTF", "NewString",
    "SetByteArrayRegion", "ReleaseByteArrayElements",
    "ReleaseStringUTFChars", "ReleasePrimitiveArrayCritical",
}
ERROR_SLOTS = {"ExceptionCheck", "ExceptionOccurred", "ThrowNew",
               "ExceptionClear"}

SIGNAL_PATTERNS = {
    "loops": re.compile(r"\b(?:while|for)\s*\(|\bdo\s*\{"),
    "conditionals": re.compile(r"\bif\s*\("),
    "switches": re.compile(r"\bswitch\s*\("),
    "cases": re.compile(r"\bcase\b"),
    "returns": re.compile(r"\breturn\b"),
    "comparisons": re.compile(r"==|!=|<=|>="),
    "shifts": re.compile(r">>|<<"),
    "xors": re.compile(r"(?<!\^)\^(?!\^)"),
    "bitwise_ands": re.compile(r"(?<!&)&(?!&)"),
    "adds": re.compile(r"\+"),
    "indirect_calls": re.compile(r"\(\s*\*+\s*\(\s*code\s*\*\*\s*\)"),
    "string_literals": re.compile(r'"(?:[^"\\]|\\.)*"'),
    "loop_bound_64": re.compile(
        r"(?:<|!=|==)\s*(?:0x40|64)\b|\b(?:0x40|64)\s*(?:>|!=)"),
    "const_32_or_64": re.compile(r"\b(?:0x20|0x40|32|64)\b"),
}
# Ghidra renders the JNIEnv call as (** (code **)(*env + 0x720))(...)
# (extra leading star) or, when JNIEnv types apply, (*env)->SlotName.
VTABLE_OFFSET_RE = re.compile(
    r"\(\s*\*+\s*\(\s*code\s*\*\*\s*\)\s*\([^)]*?\+\s*(0x[0-9a-fA-F]+|\d+)\s*\)")
JNI_SLOT_NAME_RES = {
    name: re.compile(r"\b" + re.escape(name) + r"\b")
    for name in sorted(set(JNI_VTABLE_SLOTS.values()))}
DAT_REF_RE = re.compile(r"\bDAT_([0-9a-fA-F]+)\b")
DAT_WRITE_RE = re.compile(r"\bDAT_([0-9a-fA-F]+)\s*(?:\[[^\]]*\])?\s*=(?!=)")
RETURN_SMALL_INT_RE = re.compile(r"\breturn\s+(-?\d{1,3})\s*;")
RETURN_BOOL_RE = re.compile(r"\breturn\s+(?:true|false)\s*;")


def pseudocode_signals(func, pointer_size):
    """Shape signals from one function's (unredacted, in-memory only)
    pseudocode. Counts and candidate slot names only -- no constant
    values beyond small return codes, no addresses of branches."""
    code = func.get("pseudocode") or ""
    signals = {name: len(pattern.findall(code))
               for name, pattern in SIGNAL_PATTERNS.items()}
    signals["pseudocode_present"] = bool(code)
    signals["pseudocode_lines"] = func.get("pseudocode_lines")
    signals["decompile_status"] = func.get("decompile_status")
    dat_refs = set(DAT_REF_RE.findall(code))
    dat_writes = set(DAT_WRITE_RE.findall(code))
    signals["global_refs_distinct"] = len(dat_refs)
    signals["global_writes_distinct"] = len(dat_writes)
    signals["return_small_int_values"] = sorted(
        {int(v) for v in RETURN_SMALL_INT_RE.findall(code)
         if -128 <= int(v) <= 255})[:32]
    signals["return_bool_count"] = len(RETURN_BOOL_RE.findall(code))
    # Candidate JNIEnv vtable slots from indirect-call offsets.
    slots = {}
    if pointer_size in (4, 8):
        for raw in VTABLE_OFFSET_RE.findall(code):
            try:
                offset = int(raw, 0)
            except ValueError:
                continue
            if offset % pointer_size:
                continue
            index = offset // pointer_size
            if index in JNI_VTABLE_SLOTS:
                name = JNI_VTABLE_SLOTS[index]
                slots[name] = slots.get(name, 0) + 1
    # Typed-JNIEnv rendering names the slot directly: (*env)->Name.
    for slot_name, pattern in JNI_SLOT_NAME_RES.items():
        hits = len(pattern.findall(code))
        if hits:
            slots[slot_name] = slots.get(slot_name, 0) + hits
    signals["jni_vtable_slot_candidates"] = dict(sorted(slots.items()))
    callees = [c for c in func.get("callees") or []
               if isinstance(c, dict)]
    signals["callee_names"] = sorted(
        {c["name"] for c in callees if c.get("name")})[:MAX_LIST]
    signals["external_callee_categories"] = dict(sorted(
        collections.Counter(
            import_category(c["name"]) for c in callees
            if c.get("external") and c.get("name")).items()))
    scan = func.get("body_scan") or {}
    signals["instruction_count"] = scan.get("instruction_count")
    signals["conditional_branches"] = scan.get("conditional_branches")
    signals["string_category_counts"] = scan.get(
        "string_category_counts") or {}
    return signals


def reachable_from(start_key, edges, max_depth=8):
    """Transitive internal callees of start_key (bounded depth)."""
    seen, frontier = set(), {start_key}
    for _ in range(max_depth):
        nxt = set()
        for node in frontier:
            for dst in edges.get(node, ()):
                if dst not in seen and dst != start_key:
                    seen.add(dst)
                    nxt.add(dst)
        if not nxt:
            break
        frontier = nxt
    return seen


def function_edges(functions):
    keys = {f.get("address_offset") or f.get("name") for f in functions}
    edges = {}
    for func in functions:
        src = func.get("address_offset") or func.get("name")
        dsts = set()
        for callee in func.get("callees") or []:
            if not isinstance(callee, dict) or callee.get("external"):
                continue
            dst = callee.get("address_offset") or callee.get("name")
            if dst in keys:
                dsts.add(dst)
        if src:
            edges[src] = dsts
    return edges


def classify_roles(func, signals, jni_entry_keys, registernatives_keys,
                   crypto_present):
    """Heuristic role labels with evidence + confidence. Inference,
    never assertion; observed roles (JNI entry / JNI_OnLoad) are the
    only high-confidence ones."""
    roles = []
    key = func.get("address_offset") or func.get("name")
    name = func.get("name") or ""
    slots = set(signals["jni_vtable_slot_candidates"])
    if key in jni_entry_keys or name.startswith("Java_"):
        roles.append({"role": "jni_entry", "confidence": "high",
                      "basis": "JNINativeMethod table fn / Java_* name"})
    if name == "JNI_OnLoad" or key in registernatives_keys:
        roles.append({"role": "registration", "confidence": "high"
                      if name == "JNI_OnLoad" else "medium",
                      "basis": "JNI_OnLoad export / RegisterNatives "
                               "vtable-load candidate site"})
    hash_score = 0
    hash_basis = []
    if signals["loops"] and signals["shifts"] >= 4:
        hash_score += 2
        hash_basis.append("loop + >=4 shifts (rotation shape)")
    if signals["xors"] >= 4 and signals["bitwise_ands"] >= 4:
        hash_score += 2
        hash_basis.append("xor/and density (round-function shape)")
    if signals["loop_bound_64"]:
        hash_score += 2
        hash_basis.append("loop bound 64 literal (SHA-256 rounds "
                          "shape; public structure)")
    if crypto_present.get("sha256_k_present"):
        hash_score += 1
        hash_basis.append("SHA-256 K constants present in library")
    if hash_score >= 4:
        roles.append({"role": "hash_core_candidate",
                      "confidence": "medium" if hash_score >= 6
                      else "low",
                      "basis": "; ".join(hash_basis),
                      "score": hash_score})
    callee_names = set(signals["callee_names"])
    if "memcmp" in callee_names or "CRYPTO_memcmp" in callee_names:
        roles.append({"role": "compare_candidate",
                      "confidence": "medium",
                      "basis": "memcmp-family import callee"})
    elif signals["loops"] and signals["conditionals"] >= 2 \
            and signals["comparisons"] >= 2 \
            and not any(r["role"] == "hash_core_candidate"
                        for r in roles):
        roles.append({"role": "compare_or_scan_candidate",
                      "confidence": "low",
                      "basis": "loop + conditionals + comparisons "
                               "(byte-compare/scan shape)"})
    if slots & INPUT_CONVERSION_SLOTS:
        roles.append({"role": "input_conversion_candidate",
                      "confidence": "medium",
                      "basis": "JNIEnv slot candidates: "
                               + ", ".join(sorted(
                                   slots & INPUT_CONVERSION_SLOTS))})
    if slots & OUTPUT_ENCODING_SLOTS:
        roles.append({"role": "output_encoding_candidate",
                      "confidence": "medium",
                      "basis": "JNIEnv slot candidates: "
                               + ", ".join(sorted(
                                   slots & OUTPUT_ENCODING_SLOTS))})
    if slots & ERROR_SLOTS:
        roles.append({"role": "error_handling_candidate",
                      "confidence": "medium",
                      "basis": "JNIEnv slot candidates: "
                               + ", ".join(sorted(slots & ERROR_SLOTS))})
    ext_cats = signals["external_callee_categories"]
    if ext_cats.get("file_io") or ext_cats.get("memory_mapping"):
        roles.append({"role": "io_candidate", "confidence": "medium",
                      "basis": f"import categories {ext_cats}"})
    if not roles:
        roles.append({"role": "utility_or_unknown",
                      "confidence": "low",
                      "basis": "no strong shape signal"})
    return roles


def jni_signature_shape(signature):
    """Input/output TYPE shape from a JNI signature (structure)."""
    type_names = {
        "Z": "boolean", "B": "byte", "C": "char", "S": "short",
        "I": "int", "J": "long", "F": "float", "D": "double",
        "V": "void",
    }

    def parse_one(text, pos):
        if pos >= len(text):
            return None, pos
        char = text[pos]
        if char == "[":
            inner, nxt = parse_one(text, pos + 1)
            return (f"{inner}[]" if inner else None), nxt
        if char == "L":
            end = text.find(";", pos)
            if end < 0:
                return None, len(text)
            return text[pos + 1:end].replace("/", "."), end + 1
        return type_names.get(char, char), pos + 1

    if not signature or not signature.startswith("("):
        return {"signature": signature, "inputs": None, "output": None}
    close = signature.find(")")
    if close < 0:
        return {"signature": signature, "inputs": None, "output": None}
    inputs, pos = [], 1
    while pos < close:
        parsed, pos = parse_one(signature, pos)
        if parsed is None:
            break
        inputs.append(parsed)
    output, _ = parse_one(signature, close + 1)
    return {"signature": signature, "inputs": inputs, "output": output}


# --------------------------------------------------------------------------
# Verifier state-machine reconstruction (SHAPE, labelled inference)
# --------------------------------------------------------------------------

def analyse_profile(abi, lib_summary, ghidra_record):
    """Role classification + inferred state machine for one profile
    copy. Static shape only: states are inferred phases, transitions
    are call-graph reachability, runtime order/persistence unknown.
    No decision-branch address, expected value or bypass detail."""
    by_type = records_by_type((ghidra_record or {}).get("records"))
    functions = internal_functions(by_type)
    meta = first_record(by_type, "program_meta")
    pointer_size = meta.get("pointer_size") or (
        8 if abi in ("arm64-v8a", "x86_64") else 4)
    crypto = {}
    for source in (first_record(by_type, "crypto_scan").get("presence"),
                   ((lib_summary.get("elf") or {})
                    .get("crypto_presence"))):
        if isinstance(source, dict):
            for key, value in source.items():
                if value is True:
                    crypto[key] = True
    registernatives = first_record(by_type, "registernatives")
    entries = registernatives.get("native_method_entries") or []
    by_offset = {f.get("address_offset"): f for f in functions
                 if f.get("address_offset")}
    by_name = {}
    for func in functions:
        if func.get("name"):
            by_name.setdefault(func["name"], func)
    jni_entries = []
    jni_entry_keys = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        func = by_offset.get(entry.get("fn_offset")) \
            or by_name.get(entry.get("fn_function"))
        key = None
        if func is not None:
            key = func.get("address_offset") or func.get("name")
            jni_entry_keys.add(key)
        jni_entries.append({
            "name": entry.get("name"),
            "signature_shape": jni_signature_shape(
                entry.get("signature")),
            "confidence": entry.get("confidence"),
            "function": func.get("name") if func else
            entry.get("fn_function"),
            "function_key": key,
        })
    registernatives_keys = set()
    for cand in registernatives.get(
            "registernatives_call_candidates") or []:
        if isinstance(cand, dict) and cand.get("function") in by_name:
            func = by_name[cand["function"]]
            registernatives_keys.add(
                func.get("address_offset") or func.get("name"))
    edges = function_edges(functions)
    per_function = []
    signals_by_key = {}
    roles_by_key = {}
    for func in functions:
        key = func.get("address_offset") or func.get("name")
        signals = pseudocode_signals(func, pointer_size)
        roles = classify_roles(func, signals, jni_entry_keys,
                               registernatives_keys, crypto)
        signals_by_key[key] = signals
        roles_by_key[key] = roles
        per_function.append({
            "name": func.get("name"),
            "address_offset": func.get("address_offset"),
            "size": func.get("size"),
            "signature": func.get("signature"),
            "roles": roles,
            "signals": signals,
        })
    # Per-JNI-entry reachable shape.
    entry_shapes = []
    for entry in jni_entries:
        key = entry["function_key"]
        reachable = reachable_from(key, edges) if key else set()
        scope = ([key] if key else []) + sorted(reachable)
        role_counts = collections.Counter()
        slot_counts = collections.Counter()
        totals = collections.Counter()
        for scope_key in scope:
            for role in roles_by_key.get(scope_key, []):
                role_counts[role["role"]] += 1
            sig = signals_by_key.get(scope_key, {})
            for slot, count in (sig.get("jni_vtable_slot_candidates")
                                or {}).items():
                slot_counts[slot] += count
            for field in ("loops", "conditionals", "returns",
                          "comparisons", "global_writes_distinct",
                          "global_refs_distinct"):
                totals[field] += sig.get(field) or 0
        entry_shapes.append({
            "name": entry["name"],
            "signature_shape": entry["signature_shape"],
            "function": entry["function"],
            "reachable_internal_functions": len(reachable),
            "reachable_roles": dict(sorted(role_counts.items())),
            "jni_slot_candidates_reachable": dict(sorted(
                slot_counts.items())),
            "signal_totals_reachable_incl_entry": dict(totals),
            "return_shape_entry": {
                "return_small_int_values": signals_by_key.get(
                    key, {}).get("return_small_int_values"),
                "return_bool_count": signals_by_key.get(
                    key, {}).get("return_bool_count"),
                "returns": signals_by_key.get(key, {}).get("returns"),
            } if key else None,
        })
    # Inferred states: only phases with evidence are emitted.
    def functions_with_role(role):
        return [pf["name"] for pf in per_function
                if any(r["role"] == role for r in pf["roles"])]

    states = []

    def add_state(state_id, label, evidence, confidence, observed=False):
        if evidence and any(evidence.values()):
            states.append({
                "id": state_id, "label": label,
                "evidence": evidence, "confidence": confidence,
                "kind": "observed" if observed else "inferred",
            })

    add_state(
        "S0_registration",
        "JNI_OnLoad registers native methods (RegisterNatives)",
        {"jni_table_entries": [
            f"{e['name']}{e['signature_shape']['signature']}"
            for e in jni_entries],
         "registration_functions": functions_with_role("registration")},
        "high", observed=bool(jni_entries))
    add_state(
        "S1_entry_dispatch",
        "Java call enters a registered native method",
        {"entries": [
            {"name": e["name"],
             "inputs": e["signature_shape"]["inputs"],
             "output": e["signature_shape"]["output"]}
            for e in jni_entries]},
        "high", observed=bool(jni_entries))
    add_state(
        "S2_input_acquisition",
        "JNI inputs converted to native buffers (string/byte-array "
        "access shape)",
        {"functions": functions_with_role(
            "input_conversion_candidate")},
        "medium")
    add_state(
        "S3_digest_computation",
        "internal hash computation (SHA-256 shape)",
        {"functions": functions_with_role("hash_core_candidate"),
         "sha256_k_present": bool(crypto.get("sha256_k_present")),
         "sha256_iv_present": bool(crypto.get("sha256_iv_present"))},
        "medium")
    add_state(
        "S4_decision",
        "comparison/decision shape (compared value and its source "
        "are not determined here)",
        {"functions": functions_with_role("compare_candidate")
         + functions_with_role("compare_or_scan_candidate")},
        "low")
    add_state(
        "S5_result_encoding",
        "result encoded back to Java (byte[]/int/boolean shape)",
        {"functions": functions_with_role(
            "output_encoding_candidate"),
         "entry_outputs": [
             e["signature_shape"]["output"] for e in jni_entries]},
        "medium")
    add_state(
        "S6_error_path",
        "JNI exception/error handling shape",
        {"functions": functions_with_role(
            "error_handling_candidate")},
        "medium")
    state_ids = [s["id"] for s in states]
    transitions = []
    chain = [sid for sid in ("S0_registration", "S1_entry_dispatch",
                             "S2_input_acquisition",
                             "S3_digest_computation", "S4_decision",
                             "S5_result_encoding")
             if sid in state_ids]
    for src, dst in zip(chain, chain[1:]):
        transitions.append({
            "from": src, "to": dst, "kind": "inferred",
            "basis": "call-graph reachability from JNI entries + "
                     "role order; runtime order not observed",
            "confidence": "medium" if src in (
                "S0_registration", "S1_entry_dispatch") else "low",
        })
    if "S6_error_path" in state_ids:
        transitions.append({
            "from": "any_entry_phase", "to": "S6_error_path",
            "kind": "inferred",
            "basis": "exception-slot candidates reachable from "
                     "entries; trigger conditions not determined",
            "confidence": "low",
        })
    global_writes = sum(
        (signals_by_key.get(k) or {}).get("global_writes_distinct") or 0
        for k in signals_by_key)
    return {
        "abi": abi,
        "pointer_size": pointer_size,
        "crypto_presence": crypto,
        "jni_entries": jni_entries,
        "entry_shapes": entry_shapes,
        "per_function_roles": per_function,
        "state_machine_shape": {
            "states": states,
            "transitions": transitions,
            "persistent_state_signal": {
                "global_writes_distinct_total": global_writes,
                "interpretation": (
                    "writes to globals in pseudocode suggest possible "
                    "cross-call state; whether it persists between "
                    "JNI calls is not determined statically"
                    if global_writes else
                    "no global writes seen in pseudocode; "
                    "cross-call state not indicated (not proof of "
                    "absence)"),
            },
            "caveat": "INFERENCE from static pseudocode signals + "
                      "call-graph reachability. States are phases, "
                      "not observed runtime states; ordering, "
                      "branch conditions and compared values are "
                      "not determined. No bypass/patch detail.",
        },
    }


# --------------------------------------------------------------------------
# Synthetic-input emulation feasibility (assessment only)
# --------------------------------------------------------------------------

def emulation_feasibility(profile_analysis, lib_summary):
    """Can the hash-check logic be emulated from pseudocode alone?
    Assessment of shape + blockers only. No emulation code, no
    synthetic inputs, no key/expected-value recovery. The one
    executed check is a benign public SHA-256 test vector against
    the stdlib reference implementation."""
    reference_digest = hashlib.sha256(b"abc").hexdigest()
    self_test = {
        "vector": "SHA-256(\"abc\") (public FIPS 180-4 example)",
        "reference_digest": reference_digest,
        "matches_public_vector": reference_digest == SHA256_ABC_DIGEST,
        "purpose": "validates the reference constants/implementation "
                   "shape only; says nothing about target inputs or "
                   "expected values, which are not extracted",
    }
    if profile_analysis is None:
        return {"status": "no_profile_analysis",
                "sha256_reference_self_test": self_test}
    crypto = profile_analysis.get("crypto_presence") or {}
    entry_shapes = profile_analysis.get("entry_shapes") or []
    imports = (lib_summary.get("imports") or {})
    import_names = imports.get("names") or []
    import_categories = {
        name: import_category(name) for name in import_names if name}
    impure_categories = {"file_io", "network", "time_random",
                         "process_anti_debug", "dynamic_loading"}
    impure_imports = sorted(
        name for name, cat in import_categories.items()
        if cat in impure_categories)
    hash_core = [pf["name"] for pf in
                 profile_analysis.get("per_function_roles", [])
                 if any(r["role"] == "hash_core_candidate"
                        for r in pf["roles"])]
    global_writes = (profile_analysis["state_machine_shape"]
                     ["persistent_state_signal"]
                     ["global_writes_distinct_total"])
    decompile_counts = (lib_summary["functions"]
                        ["decompile_status_counts"])
    pseudocode_complete = (
        decompile_counts.get("success", 0)
        >= lib_summary["functions"]["internal_count"]
        and lib_summary["functions"]["internal_count"] > 0)
    blockers = [
        "exact input semantics unknown: which bytes are hashed, in "
        "what order/concatenation, and with what length limits -- "
        "JNI signatures give types only",
        "string encoding at the boundary unknown unless "
        "GetStringUTFChars/GetStringChars slot candidates resolve "
        "it (modified UTF-8 vs UTF-16 changes the hashed bytes)",
        "compared/expected value source not determined (embedded, "
        "derived from another entry such as the byte[] producer, "
        "or supplied by the caller) -- and is not extracted here",
        "decompiler artifacts: undefined registers, sign/width "
        "choices and aliasing in pseudocode can silently change "
        "semantics; pseudocode is not compilable truth",
        "JNI object handling (exceptions, local refs, array "
        "pinning/copying) has no pseudocode-only equivalent",
    ]
    if not pseudocode_complete:
        blockers.append(
            f"pseudocode incomplete: decompile status counts "
            f"{decompile_counts}")
    if global_writes:
        blockers.append(
            "global writes in pseudocode suggest possible cross-"
            "call state; call ordering would matter and is unknown")
    if impure_imports:
        blockers.append(
            f"environment-touching imports present {impure_imports}; "
            "inputs may not be purely the JNI arguments")
    if not crypto.get("sha256_k_present"):
        blockers.append(
            "SHA-256 K constants not confirmed present; hash "
            "primitive identity rests on round-3 knowns + shape")
    return {
        "status": "assessed",
        "sha256_reference_self_test": self_test,
        "hash_primitive": {
            "sha256_k_present": bool(crypto.get("sha256_k_present")),
            "sha256_iv_present": bool(crypto.get("sha256_iv_present")),
            "aes_sbox_present": bool(crypto.get("aes_sbox_present")),
            "hash_core_candidate_functions": hash_core,
            "verdict": (
                "standard SHA-256 shape (public constants present); "
                "the primitive itself needs no emulation research"
                if crypto.get("sha256_k_present") else
                "hash primitive not confirmed from constants in "
                "this run; shape/round-3 knowns only"),
        },
        "input_output_shape": [
            {"entry": e["name"],
             "inputs": e["signature_shape"]["inputs"],
             "output": e["signature_shape"]["output"],
             "input_lengths": "unknown (types only)",
             "output_length_or_range": "unknown (type only)"}
            for e in entry_shapes],
        "determinism_shape": {
            "imports": import_names,
            "import_categories": import_categories,
            "environment_touching_imports": impure_imports,
            "global_writes_distinct_total": global_writes,
            "interpretation": (
                "pure-function shape inferred (no file/network/"
                "time/random imports, no global writes seen); "
                "still inference, not proof"
                if not impure_imports and not global_writes else
                "determinism not established from shape alone; see "
                "blockers"),
        },
        "pseudocode_completeness": {
            "decompile_status_counts": decompile_counts,
            "all_internal_decompiled": pseudocode_complete,
        },
        "full_verifier_from_pseudocode_alone": {
            "verdict": "partial_not_established",
            "meaning": "algorithm shape and I/O types are "
                       "recoverable; a faithful emulation of the "
                       "verifier decision is NOT established from "
                       "pseudocode alone, and none is implemented "
                       "here (boundary: no bypass/key recovery)",
            "blockers": blockers,
        },
    }


def expected_checks(libraries, profile_analyses):
    """Round-3 knowns vs this run's observation. Match/mismatch/
    unknown only; observation wins."""
    checks = []

    def add(name, expected, observed):
        if observed is None:
            verdict = "unknown"
        elif observed == expected:
            verdict = "match"
        else:
            verdict = "mismatch"
        checks.append({"check": name, "expected_round3": expected,
                       "observed": observed, "verdict": verdict})

    profile = libraries.get(("arm64-v8a", PROFILE_LIB))
    counter = libraries.get(("arm64-v8a", SHARED_COUNTER_LIB))
    add("profile arm64 internal function count",
        EXPECTED["profile_arm64_function_count"],
        profile["functions"]["internal_count"]
        if profile and profile["functions"]["total_records"] else None)
    add("profile arm64 import count (Ghidra)",
        EXPECTED["profile_arm64_import_count"],
        profile["imports"]["count"] if profile else None)
    add("profile arm64 import count (ELF dynsym)",
        EXPECTED["profile_arm64_import_count"],
        ((profile.get("elf") or {}).get("imports") or {}).get("count")
        if profile else None)
    add("profile arm64 stack canary import",
        EXPECTED["profile_stack_canary"],
        ((profile.get("elf") or {}).get("imports") or {}).get(
            "stack_canary_import") if profile else None)
    add("shared-counter arm64 internal function count",
        EXPECTED["shared_counter_arm64_function_count"],
        counter["functions"]["internal_count"]
        if counter and counter["functions"]["total_records"] else None)
    analysis = profile_analyses.get("arm64-v8a")
    observed_entries = {}
    if analysis:
        for entry in analysis["jni_entries"]:
            observed_entries[entry["name"]] = entry[
                "signature_shape"]["signature"]
    for name, signature in sorted(EXPECTED["jni_entries"].items()):
        add(f"JNI entry {name} signature", signature,
            observed_entries.get(name))
    add("profile arm64 SHA-256 K present", True,
        bool((analysis or {}).get("crypto_presence", {}).get(
            "sha256_k_present")) if analysis else None)
    return checks


# --------------------------------------------------------------------------
# Markdown summary (shape only, no pseudocode)
# --------------------------------------------------------------------------

def render_md(deep):
    lines = ["# Cricfy native full census (round 4, slice C)", ""]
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
        for target in inv.get("targets", []):
            lines.append(f"- target {target.get('abi')}/"
                         f"{target.get('basename')}: "
                         f"{target.get('status')}")
    lines.append("")

    lines.append("## Per-library census")
    libs = section("libraries").get("by_target", {})
    for label in sorted(libs):
        lib = libs[label]
        if lib.get("error"):
            lines.append(f"- {label}: error {lib['error']}")
            continue
        funcs = lib.get("functions", {})
        graph = lib.get("call_graph", {})
        jni = lib.get("jni_registration", {})
        census_files = lib.get("census_files", {})
        crypto_present = sorted(
            k for k, v in (lib.get("crypto_presence_ghidra")
                           or {}).items() if v)
        lines.append(
            f"- {label}: ghidra={lib.get('ghidra_status')}, "
            f"internal functions {funcs.get('internal_count')} "
            f"(named {funcs.get('named_internal_count')}, "
            f"external {funcs.get('external_count')}), "
            f"decompile {funcs.get('decompile_status_counts')}, "
            f"imports {lib.get('imports', {}).get('count')} "
            f"{lib.get('imports', {}).get('names')}, "
            f"JNI exports {lib.get('exports', {}).get('jni_exports')}, "
            f"call graph nodes {graph.get('node_count')} edges "
            f"{graph.get('internal_edge_count')} depth "
            f"{graph.get('scc_dag_longest_path_edges')}, "
            f"crypto {crypto_present}")
        for entry in jni.get("native_method_entries", [])[:40]:
            lines.append(f"  - JNI {entry.get('name')} "
                         f"{entry.get('signature')} "
                         f"fn={entry.get('fn_function')} "
                         f"confidence={entry.get('confidence')}")
        if census_files:
            lines.append(f"  - census files: {census_files.get('jsonl')}"
                         f", {census_files.get('txt')} "
                         f"({census_files.get('record_count')} records)")
    lines.append("")

    lines.append("## Cross-ABI diff (profile, vs arm64-v8a)")
    diff = section("cross_abi_diff")
    if diff.get("error"):
        lines.append(f"- error: {diff['error']}")
    else:
        lines.append(f"- status: {diff.get('status')}, ABIs: "
                     f"{diff.get('profile_abis_available')}")
        for name, d in sorted((diff.get("diffs") or {}).items()):
            fc = d.get("function_counts", {})
            jni = d.get("jni_table", {})
            strings = d.get("string_labels_allowlisted", {})
            lines.append(
                f"- {name}: internal functions arm64="
                f"{fc.get('arm64_internal')} other="
                f"{fc.get('other_internal')} "
                f"(delta {fc.get('delta')}), JNI table common "
                f"{jni.get('common_count')} only-arm64 "
                f"{jni.get('only_first_count')} only-other "
                f"{jni.get('only_second_count')}, string labels "
                f"jaccard {strings.get('jaccard')}, imports common "
                f"{d.get('imports', {}).get('common_count')}")
    lines.append("")

    lines.append("## Verifier state-machine shape (inference)")
    analyses = section("profile_analyses").get("by_abi", {})
    if section("profile_analyses").get("error"):
        lines.append(f"- error: {section('profile_analyses')['error']}")
    for abi in sorted(analyses):
        analysis = analyses[abi]
        if analysis.get("error"):
            lines.append(f"- {abi}: error {analysis['error']}")
            continue
        lines.append(f"### {abi}")
        for entry in analysis.get("entry_shapes", []):
            shape = entry.get("signature_shape", {})
            lines.append(
                f"- entry {entry.get('name')}: "
                f"{shape.get('inputs')} -> {shape.get('output')}, "
                f"reachable functions "
                f"{entry.get('reachable_internal_functions')}, roles "
                f"{entry.get('reachable_roles')}")
        machine = analysis.get("state_machine_shape", {})
        for state in machine.get("states", []):
            lines.append(f"- state {state.get('id')} "
                         f"[{state.get('kind')}/"
                         f"{state.get('confidence')}]: "
                         f"{state.get('label')}")
        for trans in machine.get("transitions", []):
            lines.append(f"  - {trans.get('from')} -> "
                         f"{trans.get('to')} "
                         f"[{trans.get('kind')}/"
                         f"{trans.get('confidence')}]")
        lines.append(f"- caveat: {machine.get('caveat')}")
    lines.append("")

    lines.append("## Synthetic-input emulation feasibility")
    feas = section("emulation_feasibility")
    if feas.get("error"):
        lines.append(f"- error: {feas['error']}")
    else:
        primitive = feas.get("hash_primitive", {})
        lines.append(f"- hash primitive: {primitive.get('verdict')} "
                     f"(K present {primitive.get('sha256_k_present')}, "
                     f"IV present {primitive.get('sha256_iv_present')}, "
                     f"hash-core candidates "
                     f"{primitive.get('hash_core_candidate_functions')})")
        self_test = feas.get("sha256_reference_self_test", {})
        lines.append(f"- benign self-test: {self_test.get('vector')} "
                     f"matches public vector: "
                     f"{self_test.get('matches_public_vector')}")
        det = feas.get("determinism_shape", {})
        lines.append(f"- determinism shape: "
                     f"{det.get('interpretation')}")
        full = feas.get("full_verifier_from_pseudocode_alone", {})
        lines.append(f"- full verifier from pseudocode alone: "
                     f"{full.get('verdict')} -- {full.get('meaning')}")
        for blocker in full.get("blockers", []):
            lines.append(f"  - blocker: {blocker}")
    lines.append("")

    lines.append("## Round-3 expectations vs observation")
    for check in section("expected_checks").get("checks", []):
        lines.append(f"- {check.get('check')}: expected "
                     f"{check.get('expected_round3')}, observed "
                     f"{check.get('observed')} -> "
                     f"{check.get('verdict')}")
    lines.append("")
    lines.append("Structure/flow/state-machine shape only. No bypass, "
                 "patch or key material. Pseudocode lives only in "
                 "the redacted native4/ census files. Unverified "
                 "until CI.")
    return redact_text("\n".join(lines)) + "\n"


# --------------------------------------------------------------------------
# Main: failure-isolated legs, redacted outputs, exit 0 unless APK missing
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
                        help="directory for deep4-native.json/.md and "
                             "native4/ census files")
    parser.add_argument("--ghidra-dir", default=None,
                        help="extracted Ghidra root containing "
                             "support/analyzeHeadless (11.4.2 pin)")
    parser.add_argument("--java-home", default=None,
                        help="JAVA_HOME for the Ghidra launcher (JDK 21)")
    parser.add_argument("--timeout", type=int, default=600,
                        help="per-library Ghidra timeout, seconds")
    parser.add_argument("--decompile-timeout", type=int, default=30,
                        help="per-function decompile timeout, seconds")
    parser.add_argument("--max-pseudocode-lines", type=int, default=400,
                        help="pseudocode cap per function, lines")
    args = parser.parse_args(argv)

    if not Path(args.apk).is_file():
        print(f"error: APK missing: {args.apk}", file=sys.stderr)
        return 2
    timeout = max(30, min(args.timeout, 3600))
    decompile_timeout = max(1, min(args.decompile_timeout, 300))
    max_lines = max(50, min(args.max_pseudocode_lines, 2000))
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    sections = {}
    libraries = {}          # (abi, basename) -> library_summary
    ghidra_records = {}     # (abi, basename) -> runner record
    profile_analyses = {}   # abi -> analyse_profile result

    with tempfile.TemporaryDirectory(prefix="cricfy-native4-") as tmp:
        work_dir = Path(tmp)
        holder = {}

        def do_inventory():
            inventory, extracted = inventory_and_extract(
                args.apk, work_dir)
            holder["extracted"] = extracted
            return inventory

        run_section("inventory", do_inventory, sections)
        extracted = holder.get("extracted", {})

        def do_ghidra():
            launcher, problem = find_analyze_headless(args.ghidra_dir)
            section = {
                "pinned_version": GHIDRA_PINNED_VERSION,
                "pinned_sha256": GHIDRA_PINNED_SHA256,
                "targets": [f"{abi}/{base}"
                            for abi, base, _r in TARGETS],
                "results": [],
            }
            if launcher is None:
                section["status"] = "not_run"
                section["reason"] = problem
                for abi, basename, required in TARGETS:
                    if (abi, basename) in extracted or required:
                        ghidra_records[(abi, basename)] = {
                            "target": f"{abi}/{basename}",
                            "status": "not_run", "records": [],
                            "error": problem}
                return section
            section["launcher"] = "support/analyzeHeadless"
            for abi, basename, required in TARGETS:
                so_path = extracted.get((abi, basename))
                if so_path is None or not Path(so_path).is_file():
                    status = "target_missing_from_apk" if required \
                        else "absent_optional"
                    section["results"].append({
                        "target": f"{abi}/{basename}",
                        "status": status})
                    if required:
                        ghidra_records[(abi, basename)] = {
                            "target": f"{abi}/{basename}",
                            "status": status, "records": []}
                    continue
                try:
                    record = run_ghidra_target(
                        launcher, so_path, abi, basename, work_dir,
                        args.java_home, timeout, decompile_timeout,
                        max_lines)
                except Exception as exc:
                    record = {
                        "target": f"{abi}/{basename}",
                        "status": "runner_error",
                        "error": redact_text(repr(exc))[:500],
                        "records": []}
                ghidra_records[(abi, basename)] = record
                # Summary copy: everything except raw records
                # (pseudocode belongs in native4/ census files only).
                section["results"].append({
                    k: v for k, v in record.items() if k != "records"})
            ok = sum(1 for r in section["results"]
                     if r.get("status") == "ok")
            attempted = sum(1 for r in section["results"]
                            if r.get("status") != "absent_optional")
            section["status"] = "ok" if attempted and ok == attempted \
                else ("partial" if ok else "failed")
            return section

        run_section("ghidra", do_ghidra, sections)

        def do_libraries():
            by_target = {}
            for abi, basename, required in TARGETS:
                if (abi, basename) not in extracted and not required:
                    continue
                label = f"{abi}/{basename}"
                try:
                    so_path = extracted.get((abi, basename))
                    elf = elf_summary(Path(so_path).read_bytes()) \
                        if so_path and Path(so_path).is_file() else {
                            "error": "target not extracted"}
                    record = ghidra_records.get((abi, basename), {
                        "status": "not_run", "records": []})
                    census_files = write_census_files(
                        out_dir, abi, basename, record)
                    summary = library_summary(
                        abi, basename, elf, record, census_files)
                    libraries[(abi, basename)] = summary
                    by_target[label] = summary
                except Exception as exc:
                    by_target[label] = {
                        "error": redact_text(repr(exc))[:1000]}
            return {"by_target": by_target}

        run_section("libraries", do_libraries, sections)

        run_section("cross_abi_diff",
                    lambda: cross_abi_diff(libraries), sections)

        def do_profile_analyses():
            by_abi = {}
            for abi, basename, _required in TARGETS:
                if basename != PROFILE_LIB:
                    continue
                lib = libraries.get((abi, basename))
                if lib is None:
                    continue
                try:
                    analysis = analyse_profile(
                        abi, lib, ghidra_records.get((abi, basename)))
                    profile_analyses[abi] = analysis
                    by_abi[abi] = analysis
                except Exception as exc:
                    by_abi[abi] = {
                        "error": redact_text(repr(exc))[:1000]}
            return {"by_abi": by_abi}

        run_section("profile_analyses", do_profile_analyses, sections)

        def do_feasibility():
            # Prefer arm64; fall back to any analysed profile ABI.
            abi = "arm64-v8a" if "arm64-v8a" in profile_analyses else (
                sorted(profile_analyses)[0] if profile_analyses
                else None)
            if abi is None:
                return emulation_feasibility(None, {})
            return emulation_feasibility(
                profile_analyses[abi],
                libraries.get((abi, PROFILE_LIB), {}))

        run_section("emulation_feasibility", do_feasibility, sections)
        run_section(
            "expected_checks",
            lambda: {"checks": expected_checks(libraries,
                                               profile_analyses)},
            sections)

    deep = redact_obj({
        "tool": "deep4_native.py",
        "round": 4,
        "slice": "C (native full)",
        "boundary": "structure/flow/state-machine shape only; no "
                    "bypass/patch/key extraction; pseudocode only "
                    "in redacted native4/ census files",
        "sections": sections,
    })
    (out_dir / "deep4-native.json").write_text(
        json.dumps(deep, indent=2, ensure_ascii=False, sort_keys=True)
        + "\n", encoding="utf-8")
    (out_dir / "deep4-native.md").write_text(render_md(deep),
                                             encoding="utf-8")
    print(f"wrote {out_dir / 'deep4-native.json'}, "
          f"{out_dir / 'deep4-native.md'} and "
          f"{out_dir / 'native4'} census files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
