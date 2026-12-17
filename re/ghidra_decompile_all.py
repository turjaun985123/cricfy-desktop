# Ghidra headless full-decompile census script for the Cricfy native
# libraries (round 4, slice C).
#
# Run via: analyzeHeadless <proj> <name> -import <so> -scriptPath re
#          -postScript ghidra_decompile_all.py <out.jsonl> \
#              [decompile-timeout-seconds] [max-pseudocode-lines] \
#          -deleteProject
#
# Pinned runtime: Ghidra 11.4.2 (JDK 21), whose scripting is Jython.
# This file is therefore Python 2 syntax: no f-strings, no typing,
# no str.fullmatch. (12.x/PyGhidra is deliberately not used; see
# deep3_native.py docstring.)
#
# Output: JSON Lines, flushed per record so a launcher timeout still
# leaves a parseable partial census. Record types, in order:
#   program_meta, function (one per function, address order),
#   imports, exports, registernatives, rodata_census, crypto_scan,
#   summary (absent when the run was cut short).
# Each function record carries name, address offset, size,
# signature, callees/callers, referenced-string shape, flow counts
# and capped pseudocode with decompile success/failure.
#
# BOUNDARY: structure/flow/state-machine shape only. Pseudocode of
# this small library is derived evidence for the CI artifact; it is
# written to a temp path and redacted by deep4_native.py (long hex,
# opaque quoted strings, URLs, byte/constant tables) before anything
# reaches an artifact. Referenced strings here are categories +
# allowlisted labels only. Crypto constants are presence booleans
# (SHA-256 K / AES sbox are public constants; only presence and hit
# offsets are emitted, never surrounding bytes).
#
# Every section is defensive: Java exceptions are caught with bare
# except (round-3 lesson: Jython does not reliably map Java
# exceptions onto Python exception classes), a failure records an
# error entry, and the remaining sections still run.

import json
import re
import sys

MAX_FUNCTIONS = 5000
MAX_LIST = 200
MAX_INSTRUCTIONS_PER_FUNCTION = 20000
MAX_REFS_PER_FUNCTION = 5000
MAX_REFS_PER_TARGET = 10000
MAX_TABLE_OFFSETS_SCANNED = 1500000
MAX_BLOCK_SCAN_BYTES = 4194304
MAX_TOTAL_SCAN_BYTES = 8388608
MAX_PSEUDOCODE_CHARS = 60000
DEFAULT_DECOMPILE_TIMEOUT = 30
DEFAULT_MAX_PSEUDOCODE_LINES = 400

ALLOWLIST_STRING_RE = re.compile(
    r"^(lib[\w.\-]+\.so(\.\d+)*|classes\d*\.dex|resources\.arsc|"
    r"AndroidManifest\.xml|app\.cricfy[\w.]*|Java_[\w$]+|JNI_OnLoad|"
    r"JNI_OnUnload|[\w.]+\.so)$")
JNI_SIGNATURE_RE = re.compile(
    r"^\([A-Za-z0-9/;$\[\]]{0,200}\)[A-Za-z0-9/;$\[\]]{1,64}$")
JNI_DESCRIPTOR_RE = re.compile(
    r"^L(?:app/cricfy|androidx/datastore|java/lang|android/os)/[\w/$]{1,120};$")
METHOD_NAME_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]{0,80}$")
IDENT_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]{0,127}$")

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

IMPORT_CATEGORIES = {
    "file_io": ("open", "open64", "openat", "openat64", "close", "read",
                "pread", "pread64", "write", "pwrite", "lseek", "lseek64",
                "fopen", "fclose", "fread", "fwrite", "fseek", "ftell",
                "stat", "fstat", "lstat", "access", "readlink", "opendir",
                "readdir", "closedir"),
    "memory_mapping": ("mmap", "mmap64", "munmap", "mprotect", "madvise",
                       "mlock", "malloc", "calloc", "realloc", "free",
                       "memalign", "posix_memalign", "aligned_alloc"),
    "crypto_digest": ("SHA1", "SHA1_Init", "SHA1_Update", "SHA1_Final",
                      "SHA224", "SHA256", "SHA256_Init", "SHA256_Update",
                      "SHA256_Final", "SHA384", "SHA512", "MD5", "MD5_Init",
                      "MD5_Update", "MD5_Final", "EVP_Digest",
                      "EVP_DigestInit_ex", "EVP_DigestUpdate",
                      "EVP_DigestFinal_ex", "EVP_sha256", "HMAC",
                      "AES_encrypt", "AES_decrypt", "RAND_bytes",
                      "getentropy", "arc4random", "arc4random_buf",
                      "CRYPTO_memcmp"),
    "process_anti_debug": ("ptrace", "kill", "tgkill", "getpid", "getppid",
                           "getuid", "geteuid", "prctl", "fork", "vfork",
                           "clone", "execve", "system", "popen", "abort",
                           "raise", "getauxval"),
    "dynamic_loading": ("dlopen", "dlsym", "dlclose", "dlerror", "dladdr",
                        "dl_iterate_phdr"),
    "network": ("socket", "connect", "bind", "listen", "accept", "send",
                "recv", "sendto", "recvfrom", "getaddrinfo",
                "gethostbyname"),
    "threading": ("pthread_create", "pthread_join", "pthread_mutex_lock",
                  "pthread_mutex_unlock", "pthread_once", "pthread_self"),
    "android_platform": ("__android_log_print", "__android_log_write",
                         "__android_log_vprint", "__system_property_get",
                         "AAssetManager_open", "AAsset_read"),
    "string_memory": ("memcpy", "memmove", "memset", "memcmp", "memchr",
                      "strlen", "strnlen", "strcmp", "strncmp", "strcpy",
                      "strncpy", "strchr", "strstr", "strdup", "snprintf",
                      "vsnprintf", "sprintf", "printf", "fprintf", "atoi",
                      "strtol", "strtoul"),
    "time_random": ("time", "clock_gettime", "gettimeofday", "clock",
                    "nanosleep", "usleep", "sleep", "rand", "srand",
                    "random", "getrandom"),
    "hardening_runtime": ("__stack_chk_fail", "__stack_chk_guard",
                          "__cxa_finalize", "__cxa_atexit", "__cxa_throw",
                          "_Unwind_Resume", "__assert_fail"),
}
IMPORT_CATEGORY_OF = {}
for _cat in IMPORT_CATEGORIES:
    for _name in IMPORT_CATEGORIES[_cat]:
        if _name not in IMPORT_CATEGORY_OF:
            IMPORT_CATEGORY_OF[_name] = _cat


def import_category(name):
    base = name.split("@")[0]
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


def string_categories_of(text):
    lowered = text.lower()
    cats = []
    for label in sorted(STRING_CATEGORIES.keys()):
        for needle in STRING_CATEGORIES[label]:
            if needle in lowered:
                cats.append(label)
                break
    return cats


def string_label(text):
    """Emit a string value only when it is structure: allowlisted
    label, JNI signature/descriptor, or a plain identifier (method
    name shape). Anything else is length + categories only."""
    if ALLOWLIST_STRING_RE.match(text) or JNI_SIGNATURE_RE.match(text) \
            or JNI_DESCRIPTOR_RE.match(text) or IDENT_RE.match(text):
        return text[:200]
    return None


# -- program accessors (globals provided by the Ghidra script host) --

def program():
    return currentProgram


def task_monitor():
    try:
        return monitor
    except:
        pass
    try:
        from ghidra.util.task import ConsoleTaskMonitor
        return ConsoleTaskMonitor()
    except:
        return None


def image_base_offset():
    try:
        return int(program().getImageBase().getOffset())
    except:
        return 0


def addr_offset(addr):
    try:
        return int(addr.getOffset()) - image_base_offset()
    except:
        return None


def offset_hex(addr):
    off = addr_offset(addr)
    if off is None:
        return None
    return "0x%x" % off


def function_manager():
    return program().getFunctionManager()


def safe_text(value, cap=500):
    if value is None:
        return None
    try:
        text = unicode(value)
    except:
        try:
            text = unicode(repr(value))
        except:
            return None
    return text[:cap]


def function_label(func):
    if func is None:
        return None
    try:
        name = func.getName()
    except:
        name = None
    if name and not name.startswith("FUN_") \
            and not name.startswith("thunk_"):
        return safe_text(name, 160)
    try:
        return "FUN_%s" % offset_hex(func.getEntryPoint())
    except:
        return safe_text(name, 160)


def function_ref(func):
    """Compact {name, address_offset, external} reference."""
    if func is None:
        return None
    external = False
    try:
        external = bool(func.isExternal())
    except:
        external = False
    try:
        entry = offset_hex(func.getEntryPoint())
    except:
        entry = None
    return {"name": function_label(func), "address_offset": entry,
            "external": external}


def containing_function(addr):
    try:
        return function_manager().getFunctionContaining(addr)
    except:
        return None


def refs_to(addr):
    """List of from-addresses referencing addr, capped."""
    out = []
    try:
        iterator = program().getReferenceManager().getReferencesTo(addr)
        while iterator.hasNext() and len(out) < MAX_REFS_PER_TARGET:
            ref = iterator.next()
            out.append(ref.getFromAddress())
    except:
        pass
    return out


def pointer_size():
    try:
        size = int(program().getDefaultPointerSize())
        if size in (4, 8):
            return size
    except:
        pass
    try:
        lang = program().getLanguageID().getIdAsString()
    except:
        lang = ""
    if "64" in lang or "AARCH64" in lang:
        return 8
    return 4


def address_of(value):
    try:
        space = program().getAddressFactory().getDefaultAddressSpace()
        return space.getAddress(value)
    except:
        return None


def read_c_string(memory, addr, cap):
    chars = []
    try:
        for i in range(cap):
            byte = int(memory.getByte(addr.add(i))) & 0xFF
            if byte == 0:
                break
            if byte < 0x20 or byte > 0x7E:
                return None
            chars.append(chr(byte))
        else:
            return None  # no terminator within cap
    except:
        return None
    if not chars:
        return None
    return "".join(chars)


def read_pointer(memory, addr, ptr_size):
    try:
        if ptr_size == 8:
            return int(memory.getLong(addr)) & 0xFFFFFFFFFFFFFFFF
        return int(memory.getInt(addr)) & 0xFFFFFFFF
    except:
        return None


def read_block_bytes(block, cap):
    """Raw bytes of an initialised block as a Jython str, bounded.
    Returns (bytes_str, truncated). Empty string on any failure."""
    try:
        if not block.isInitialized():
            return "", False
        size = int(block.getSize())
    except:
        return "", False
    want = min(size, cap)
    if want <= 0:
        return "", size > 0
    chunks = []
    total = 0
    try:
        from jarray import zeros
        stream = block.getData()
        while total < want:
            buf = zeros(min(65536, want - total), "b")
            count = int(stream.read(buf))
            if count <= 0:
                break
            chunks.append("".join(
                chr(int(buf[i]) & 0xFF) for i in range(count)))
            total += count
        try:
            stream.close()
        except:
            pass
    except:
        return "".join(chunks), True
    return "".join(chunks), size > total


# -- per-function census ----------------------------------------------

def function_signature(func):
    try:
        return safe_text(func.getPrototypeString(True, False), 500)
    except:
        pass
    try:
        return safe_text(func.getSignature(), 500)
    except:
        return None


def function_parameters(func):
    params = []
    try:
        for param in func.getParameters():
            entry = {}
            try:
                entry["name"] = safe_text(param.getName(), 80)
            except:
                entry["name"] = None
            try:
                entry["type"] = safe_text(
                    param.getDataType().getName(), 120)
            except:
                entry["type"] = None
            try:
                entry["length"] = int(param.getLength())
            except:
                entry["length"] = None
            params.append(entry)
            if len(params) >= 32:
                break
    except:
        pass
    return params


def related_functions(func, getter_name, mon):
    out = []
    seen = {}
    try:
        related = getattr(func, getter_name)(mon)
        iterator = related.iterator()
        while iterator.hasNext():
            other = iterator.next()
            ref = function_ref(other)
            if ref is None:
                continue
            key = (ref["name"], ref["address_offset"])
            if key in seen:
                continue
            seen[key] = True
            out.append(ref)
            if len(out) >= MAX_LIST:
                break
    except:
        pass
    out.sort(key=lambda r: (r["address_offset"] or "", r["name"] or ""))
    return out


def scan_function_body(func):
    """Instruction/flow counts + referenced-string shape for one
    function body. Bounded; partial counts are flagged."""
    result = {
        "instruction_count": 0,
        "call_instructions": 0,
        "conditional_branches": 0,
        "unconditional_jumps": 0,
        "terminal_instructions": 0,
        "scan_truncated": False,
        "strings_referenced": [],
        "string_category_counts": {},
        "data_ref_count": 0,
    }
    listing = program().getListing()
    ref_manager = program().getReferenceManager()
    strings_by_addr = {}
    scanned = 0
    try:
        iterator = listing.getInstructions(func.getBody(), True)
    except:
        return result
    while True:
        try:
            if not iterator.hasNext():
                break
            instr = iterator.next()
        except:
            break
        scanned += 1
        if scanned > MAX_INSTRUCTIONS_PER_FUNCTION:
            result["scan_truncated"] = True
            break
        result["instruction_count"] += 1
        try:
            flow = instr.getFlowType()
            if flow.isCall():
                result["call_instructions"] += 1
            if flow.isConditional():
                result["conditional_branches"] += 1
            elif flow.isJump():
                result["unconditional_jumps"] += 1
            if flow.isTerminal():
                result["terminal_instructions"] += 1
        except:
            pass
        if result["data_ref_count"] >= MAX_REFS_PER_FUNCTION:
            continue
        try:
            refs = ref_manager.getReferencesFrom(instr.getAddress())
        except:
            continue
        if not refs:
            continue
        for ref in refs:
            result["data_ref_count"] += 1
            if result["data_ref_count"] > MAX_REFS_PER_FUNCTION:
                result["scan_truncated"] = True
                break
            try:
                to_addr = ref.getToAddress()
            except:
                continue
            key = offset_hex(to_addr)
            if key is None or key in strings_by_addr:
                continue
            text = None
            try:
                data = listing.getDataAt(to_addr)
                if data is not None and data.hasStringValue():
                    value = data.getValue()
                    if value is not None:
                        text = unicode(value)
            except:
                text = None
            if text is None or len(text) < 2:
                continue
            cats = string_categories_of(text)
            strings_by_addr[key] = {
                "address_offset": key,
                "length": len(text),
                "categories": cats,
                "label": string_label(text),
            }
            for cat in cats:
                counts = result["string_category_counts"]
                counts[cat] = counts.get(cat, 0) + 1
            if len(strings_by_addr) >= MAX_LIST:
                result["scan_truncated"] = True
                break
    strings = [strings_by_addr[k] for k in sorted(strings_by_addr.keys())]
    result["strings_referenced"] = strings[:MAX_LIST]
    return result


def decompile_one(decomp, func, timeout, max_lines, mon):
    """Returns dict with status + capped pseudocode. Never raises."""
    record = {"decompile_status": "failed", "pseudocode": None,
              "pseudocode_lines": 0, "pseudocode_truncated": False,
              "decompile_error": None}
    if decomp is None:
        record["decompile_status"] = "decompiler_unavailable"
        return record
    try:
        if func.isExternal():
            record["decompile_status"] = "skipped_external"
            return record
    except:
        pass
    results = None
    try:
        results = decomp.decompileFunction(func, timeout, mon)
    except:
        record["decompile_error"] = safe_text(
            repr(sys.exc_info()[1]), 500)
        return record
    if results is None:
        record["decompile_error"] = "decompileFunction returned None"
        return record
    completed = False
    try:
        completed = bool(results.decompileCompleted())
    except:
        completed = False
    if not completed:
        timed_out = False
        try:
            timed_out = bool(results.isTimedOut())
        except:
            timed_out = False
        record["decompile_status"] = "timeout" if timed_out else "failed"
        try:
            record["decompile_error"] = safe_text(
                results.getErrorMessage(), 500)
        except:
            record["decompile_error"] = None
        return record
    code = None
    try:
        decompiled = results.getDecompiledFunction()
        if decompiled is not None:
            code = decompiled.getC()
    except:
        code = None
    if code is None:
        record["decompile_error"] = "completed but no C code returned"
        return record
    text = safe_text(code, MAX_PSEUDOCODE_CHARS * 2)
    if text is None:
        record["decompile_error"] = "pseudocode not text-convertible"
        return record
    lines = text.split("\n")
    record["pseudocode_lines"] = len(lines)
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        record["pseudocode_truncated"] = True
        text = "\n".join(lines)
    if len(text) > MAX_PSEUDOCODE_CHARS:
        text = text[:MAX_PSEUDOCODE_CHARS]
        record["pseudocode_truncated"] = True
    record["decompile_status"] = "success"
    record["pseudocode"] = text
    return record


def census_one_function(decomp, func, timeout, max_lines, mon):
    record = {"type": "function"}
    try:
        record["name"] = function_label(func)
    except:
        record["name"] = None
    try:
        raw_name = func.getName()
        record["raw_name"] = safe_text(raw_name, 160) \
            if raw_name and IDENT_RE.match(raw_name) else None
    except:
        record["raw_name"] = None
    try:
        record["address_offset"] = offset_hex(func.getEntryPoint())
    except:
        record["address_offset"] = None
    try:
        record["size"] = int(func.getBody().getNumAddresses())
    except:
        record["size"] = None
    for flag, getter in (("external", "isExternal"), ("thunk", "isThunk")):
        try:
            record[flag] = bool(getattr(func, getter)())
        except:
            record[flag] = False
    record["signature"] = function_signature(func)
    record["parameters"] = function_parameters(func)
    try:
        record["return_type"] = safe_text(
            func.getReturnType().getName(), 120)
    except:
        record["return_type"] = None
    try:
        record["calling_convention"] = safe_text(
            func.getCallingConventionName(), 80)
    except:
        record["calling_convention"] = None
    record["callees"] = related_functions(
        func, "getCalledFunctions", mon)
    record["callers"] = related_functions(
        func, "getCallingFunctions", mon)
    if record["external"]:
        record["body_scan"] = None
    else:
        try:
            record["body_scan"] = scan_function_body(func)
        except:
            record["body_scan"] = None
            record["body_scan_error"] = safe_text(
                repr(sys.exc_info()[1]), 300)
    record.update(decompile_one(decomp, func, timeout, max_lines, mon))
    return record


# -- imports / exports --------------------------------------------------

def census_imports_exports(errors):
    imports = {}
    exports = []
    # External functions are the import surface Ghidra resolved.
    try:
        iterator = function_manager().getExternalFunctions()
        while iterator.hasNext():
            func = iterator.next()
            try:
                name = func.getName() or ""
            except:
                continue
            base = name.split("@")[0]
            if not IDENT_RE.match(base) and not base.startswith("_Z"):
                base = "{opaque-import-name}"
            if base not in imports:
                imports[base] = {
                    "name": base[:160],
                    "category": import_category(base),
                    "call_sites": 0,
                    "callers": {},
                }
            rec = imports[base]
            try:
                entry = func.getEntryPoint()
            except:
                entry = None
            if entry is not None:
                for from_addr in refs_to(entry):
                    rec["call_sites"] += 1
                    caller = containing_function(from_addr)
                    label = function_label(caller) \
                        if caller is not None else None
                    if label:
                        rec["callers"][label] = \
                            rec["callers"].get(label, 0) + 1
    except:
        errors["imports"] = safe_text(repr(sys.exc_info()[1]), 500)
    import_list = []
    by_category = {}
    for name in sorted(imports.keys()):
        rec = imports[name]
        callers = sorted(rec["callers"].keys())
        import_list.append({
            "name": rec["name"], "category": rec["category"],
            "call_sites": rec["call_sites"],
            "caller_count": len(callers), "callers": callers[:40],
        })
        cat = by_category.setdefault(
            rec["category"], {"import_count": 0, "call_sites": 0})
        cat["import_count"] += 1
        cat["call_sites"] += rec["call_sites"]
    # Exported entry points + their primary symbols.
    try:
        symbol_table = program().getSymbolTable()
        iterator = symbol_table.getExternalEntryPoints()
        while iterator.hasNext():
            addr = iterator.next()
            name = None
            try:
                symbol = symbol_table.getPrimarySymbol(addr)
                if symbol is not None:
                    name = symbol.getName()
            except:
                name = None
            label = None
            if name and (IDENT_RE.match(name) or name.startswith("_Z")):
                label = name[:160]
            func = None
            try:
                func = function_manager().getFunctionAt(addr)
            except:
                func = None
            exports.append({
                "name": label,
                "address_offset": offset_hex(addr),
                "function": function_label(func) if func else None,
                "jni": bool(name) and (name in ("JNI_OnLoad",
                                                 "JNI_OnUnload")
                                       or name.startswith("Java_")),
            })
            if len(exports) >= MAX_LIST:
                break
    except:
        errors["exports"] = safe_text(repr(sys.exc_info()[1]), 500)
    exports.sort(key=lambda e: (e["address_offset"] or "",
                                e["name"] or ""))
    return ({"type": "imports", "import_count": len(import_list),
             "imports": import_list[:MAX_LIST],
             "by_category": by_category},
            {"type": "exports", "export_count": len(exports),
             "exports": exports,
             "jni_exports": [e["name"] for e in exports
                             if e["jni"] and e["name"]]})


# -- RegisterNatives: table scan + vtable-load scan + string xrefs ----
# (patterns reused from ghidra_census.py round 3)

def scan_native_method_tables(errors):
    memory = program().getMemory()
    ptr_size = pointer_size()
    stride = 3 * ptr_size
    entries = []
    scanned = 0
    blocks_scanned = []
    for block in memory.getBlocks():
        try:
            if not block.isInitialized() or block.isExecute():
                continue
            name = block.getName() or ""
            start = block.getStart()
            size = int(block.getSize())
        except:
            continue
        blocks_scanned.append(name)
        offset = 0
        while offset + stride <= size \
                and scanned < MAX_TABLE_OFFSETS_SCANNED:
            scanned += 1
            base_addr = start.add(offset)
            offset += ptr_size
            name_ptr = read_pointer(memory, base_addr, ptr_size)
            if not name_ptr:
                continue
            sig_ptr = read_pointer(memory, base_addr.add(ptr_size),
                                   ptr_size)
            fn_ptr = read_pointer(memory, base_addr.add(2 * ptr_size),
                                  ptr_size)
            if not sig_ptr or not fn_ptr:
                continue
            name_addr = address_of(name_ptr)
            sig_addr = address_of(sig_ptr)
            if name_addr is None or sig_addr is None:
                continue
            method_name = read_c_string(memory, name_addr, 96)
            if not method_name or not METHOD_NAME_RE.match(method_name):
                continue
            signature = read_c_string(memory, sig_addr, 256)
            if not signature or not JNI_SIGNATURE_RE.match(signature):
                continue
            thumb_bit = bool(fn_ptr & 1) and ptr_size == 4
            fn_addr = address_of(fn_ptr & ~1 if thumb_bit else fn_ptr)
            if fn_addr is None:
                continue
            try:
                fn_block = memory.getBlock(fn_addr)
            except:
                fn_block = None
            if fn_block is None or not fn_block.isExecute():
                continue
            fn_at = None
            try:
                fn_at = function_manager().getFunctionAt(fn_addr)
            except:
                fn_at = None
            fn_containing = fn_at or containing_function(fn_addr)
            if fn_at is not None:
                confidence = "high"
            elif fn_containing is not None:
                confidence = "medium"
            else:
                confidence = "low"
            entries.append({
                "name": method_name,
                "signature": signature,
                "entry_offset": offset_hex(base_addr),
                "entry_block": safe_text(name, 80),
                "fn_offset": offset_hex(fn_addr),
                "fn_function": function_label(fn_containing),
                "thumb_bit": thumb_bit,
                "confidence": confidence,
                "_entry_sort": addr_offset(base_addr) or 0,
            })
            if len(entries) >= 1000:
                break
        if len(entries) >= 1000:
            break
    entries.sort(key=lambda e: e["_entry_sort"])
    run_id = 0
    prev = None
    for entry in entries:
        if prev is None or entry["_entry_sort"] - prev != stride:
            run_id += 1
        entry["table_run"] = run_id
        prev = entry["_entry_sort"]
        del entry["_entry_sort"]
    return {
        "pointer_size": ptr_size,
        "blocks_scanned": blocks_scanned,
        "offsets_scanned": scanned,
        "native_method_entries": entries[:MAX_LIST],
        "native_method_entry_count": len(entries),
        "note": "best-effort JNINativeMethod table scan; high = fn "
                "is a function entry, medium = inside a function, "
                "low = executable block only. Absence proves nothing "
                "(tables may be built at runtime or obfuscated).",
    }


def scan_registernatives_calls(errors):
    """RegisterNatives is JNIEnv vtable index 215: load at offset
    215*pointer_size from the env pointer, then indirect call."""
    ptr_size = pointer_size()
    vtable_offset = 215 * ptr_size
    candidates = []
    scanned = 0
    listing = program().getListing()
    iterator = listing.getInstructions(True)
    while iterator.hasNext() and scanned < 2000000:
        instr = iterator.next()
        scanned += 1
        try:
            mnemonic = (instr.getMnemonicString() or "").lower()
            if not (mnemonic.startswith("ldr")
                    or mnemonic.startswith("ldur")
                    or mnemonic.startswith("mov")):
                continue
            hit = False
            for i in range(instr.getNumOperands()):
                for obj in instr.getOpObjects(i):
                    try:
                        if obj.getClass().getSimpleName() == "Scalar":
                            if int(obj.getUnsignedValue()) \
                                    == vtable_offset:
                                hit = True
                    except:
                        continue
            if not hit:
                continue
            addr = instr.getAddress()
            caller = containing_function(addr)
            candidates.append({
                "offset": offset_hex(addr),
                "mnemonic": mnemonic,
                "function": function_label(caller),
                "confidence": "medium"
                if mnemonic.startswith("ldr")
                or mnemonic.startswith("ldur") else "low",
            })
            if len(candidates) >= MAX_LIST:
                break
        except:
            continue
    return {
        "vtable_index": 215,
        "vtable_offset": vtable_offset,
        "instructions_scanned": scanned,
        "registernatives_call_candidates": candidates,
        "note": "loads at the RegisterNatives vtable offset; other "
                "JNIEnv slots share the shape, so candidates for "
                "the registration site, not proof",
    }


def scan_registernatives_string_xrefs(errors):
    """Xrefs to a defined string exactly 'RegisterNatives', if any.
    (Normally reached via the vtable, so absence proves nothing.)"""
    hits = []
    try:
        listing = program().getListing()
        iterator = listing.getDefinedData(True)
        scanned = 0
        while iterator.hasNext() and scanned < 200000:
            data = iterator.next()
            scanned += 1
            try:
                if not data.hasStringValue():
                    continue
                value = data.getValue()
                if value is None or unicode(value) != "RegisterNatives":
                    continue
            except:
                continue
            addr = data.getAddress()
            xrefs = []
            for from_addr in refs_to(addr)[:40]:
                caller = containing_function(from_addr)
                xrefs.append({
                    "from_offset": offset_hex(from_addr),
                    "function": function_label(caller)
                    if caller is not None else None,
                })
            hits.append({"string_offset": offset_hex(addr),
                         "xref_count": len(xrefs), "xrefs": xrefs})
            if len(hits) >= 20:
                break
    except:
        errors["registernatives_string_xrefs"] = safe_text(
            repr(sys.exc_info()[1]), 500)
    return hits


def census_registernatives(errors):
    result = {"type": "registernatives"}
    try:
        result.update(scan_native_method_tables(errors))
    except:
        errors["jni_table_scan"] = safe_text(
            repr(sys.exc_info()[1]), 500)
    try:
        result.update(scan_registernatives_calls(errors))
    except:
        errors["jni_registernatives_scan"] = safe_text(
            repr(sys.exc_info()[1]), 500)
    result["string_xrefs"] = scan_registernatives_string_xrefs(errors)
    jni_symbols = []
    try:
        iterator = program().getSymbolTable().getAllSymbols(True)
        while iterator.hasNext():
            symbol = iterator.next()
            name = symbol.getName() or ""
            if name in ("JNI_OnLoad", "JNI_OnUnload") \
                    or name.startswith("Java_"):
                jni_symbols.append({
                    "name": name[:160],
                    "offset": offset_hex(symbol.getAddress()),
                    "external": bool(symbol.isExternal()),
                })
            if len(jni_symbols) >= MAX_LIST:
                break
    except:
        errors["jni_symbols"] = safe_text(repr(sys.exc_info()[1]), 500)
    result["jni_symbols"] = jni_symbols
    return result


# -- .rodata string census + crypto constant presence -----------------

PRINTABLE_RE = re.compile(r"[\x20-\x7e]{4,}")


def census_rodata(errors):
    memory = program().getMemory()
    blocks = []
    total_strings = 0
    categories = {}
    allowlisted = {}
    signatures = {}
    length_buckets = {"4-7": 0, "8-15": 0, "16-31": 0, "32-63": 0,
                      "64+": 0}
    scanned_bytes = 0
    for block in memory.getBlocks():
        try:
            name = block.getName() or ""
            if "rodata" not in name.lower():
                continue
            start = block.getStart()
            size = int(block.getSize())
        except:
            continue
        cap = min(MAX_BLOCK_SCAN_BYTES,
                  MAX_TOTAL_SCAN_BYTES - scanned_bytes)
        if cap <= 0:
            blocks.append({"name": safe_text(name, 80), "size": size,
                           "scanned_bytes": 0, "truncated": True,
                           "string_count": 0})
            continue
        data, truncated = read_block_bytes(block, cap)
        scanned_bytes += len(data)
        block_strings = 0
        for match in PRINTABLE_RE.finditer(data):
            text = match.group(0)
            block_strings += 1
            total_strings += 1
            length = len(text)
            if length < 8:
                length_buckets["4-7"] += 1
            elif length < 16:
                length_buckets["8-15"] += 1
            elif length < 32:
                length_buckets["16-31"] += 1
            elif length < 64:
                length_buckets["32-63"] += 1
            else:
                length_buckets["64+"] += 1
            for cat in string_categories_of(text):
                categories[cat] = categories.get(cat, 0) + 1
            label = None
            if ALLOWLIST_STRING_RE.match(text) \
                    or JNI_SIGNATURE_RE.match(text) \
                    or JNI_DESCRIPTOR_RE.match(text):
                label = text[:200]
            if label:
                entry = allowlisted.setdefault(
                    label, {"label": label, "occurrences": 0,
                            "xref_count": 0})
                entry["occurrences"] += 1
                try:
                    str_addr = start.add(match.start())
                    entry["xref_count"] += len(refs_to(str_addr))
                except:
                    pass
                if JNI_SIGNATURE_RE.match(text):
                    signatures[label] = signatures.get(label, 0) + 1
        blocks.append({
            "name": safe_text(name, 80), "size": size,
            "address_offset": offset_hex(start),
            "scanned_bytes": len(data), "truncated": truncated,
            "string_count": block_strings,
        })
    return {
        "type": "rodata_census",
        "blocks": blocks,
        "total_printable_strings": total_strings,
        "length_buckets": length_buckets,
        "categories": categories,
        "allowlisted_strings": [allowlisted[k]
                                for k in sorted(allowlisted.keys())][:80],
        "jni_signature_strings": [
            {"signature": sig, "occurrences": signatures[sig]}
            for sig in sorted(signatures.keys())[:MAX_LIST]],
        "note": "raw printable-string scan of .rodata blocks; "
                "non-allowlisted values counted by category/length "
                "only, never copied out",
    }


def _hex_bytes(hex_text):
    return "".join(chr(int(hex_text[i:i + 2], 16))
                   for i in range(0, len(hex_text), 2))


def _words_be(hex_words):
    return "".join(_hex_bytes(w) for w in hex_words)


def _words_le(hex_words):
    return "".join(_hex_bytes(w)[::-1] for w in hex_words)


# Published algorithm constants, matched as byte sequences. Only
# presence booleans, pattern length and hit offsets are emitted.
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
     _hex_bytes("637c777bf26b6fc53001672bfed7ab76")),
    ("aes_inv_sbox_prefix",
     _hex_bytes("52096ad53036a538bf40a39e81f3d7fb")),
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
    ("chacha_sigma", "expand 32-byte k"),
    ("salsa_sigma", "expand 16-byte k"),
    ("tea_delta_le", _hex_bytes("b979379e")),
    ("tea_delta_be", _hex_bytes("9e3779b9")),
]


def census_crypto(errors):
    memory = program().getMemory()
    present = {}
    blocks_scanned = []
    scanned_bytes = 0
    for block in memory.getBlocks():
        try:
            if not block.isInitialized():
                continue
            name = block.getName() or ""
            start = block.getStart()
            base_offset = addr_offset(start)
        except:
            continue
        cap = min(MAX_BLOCK_SCAN_BYTES,
                  MAX_TOTAL_SCAN_BYTES - scanned_bytes)
        if cap <= 0:
            break
        data, truncated = read_block_bytes(block, cap)
        if not data:
            continue
        scanned_bytes += len(data)
        blocks_scanned.append({
            "name": safe_text(name, 80), "scanned_bytes": len(data),
            "truncated": truncated})
        for label, pattern in CRYPTO_PATTERNS:
            entry = present.setdefault(label, {
                "present": False, "pattern_bytes": len(pattern),
                "hit_count_capped_at_8": 0, "hits": []})
            if entry["hit_count_capped_at_8"] >= 8:
                continue
            start_at = 0
            while entry["hit_count_capped_at_8"] < 8:
                idx = data.find(pattern, start_at)
                if idx < 0:
                    break
                entry["present"] = True
                entry["hit_count_capped_at_8"] += 1
                entry["hits"].append({
                    "block": safe_text(name, 80),
                    "address_offset": ("0x%x" % (base_offset + idx))
                    if base_offset is not None else None,
                })
                start_at = idx + 1
    booleans = {}
    for label in present:
        booleans[label] = bool(present[label]["present"])
    booleans["sha256_k_present"] = bool(
        booleans.get("sha256_k_prefix_be")
        or booleans.get("sha256_k_prefix_le"))
    booleans["sha256_iv_present"] = bool(
        booleans.get("sha256_iv_prefix_be")
        or booleans.get("sha256_iv_prefix_le"))
    booleans["aes_sbox_present"] = bool(booleans.get("aes_sbox_prefix"))
    return {
        "type": "crypto_scan",
        "presence": booleans,
        "patterns": present,
        "blocks_scanned": blocks_scanned,
        "scanned_bytes": scanned_bytes,
        "note": "algorithm-presence booleans only (SHA-256 K and "
                "AES sbox are public constants); short patterns "
                "(tea_delta_*, 4 bytes) can occur by chance and are "
                "weak evidence on their own; no surrounding bytes",
    }


# -- main ---------------------------------------------------------------

def parse_int_arg(text, default, low, high):
    try:
        value = int(text)
    except:
        return default
    if value < low:
        return low
    if value > high:
        return high
    return value


def main():
    args = []
    try:
        args = list(getScriptArgs())
    except:
        args = []
    out_path = args[0] if args else "ghidra-decompile-all.jsonl"
    timeout = parse_int_arg(args[1], DEFAULT_DECOMPILE_TIMEOUT, 1, 300) \
        if len(args) > 1 else DEFAULT_DECOMPILE_TIMEOUT
    max_lines = parse_int_arg(
        args[2], DEFAULT_MAX_PSEUDOCODE_LINES, 50, 2000) \
        if len(args) > 2 else DEFAULT_MAX_PSEUDOCODE_LINES
    errors = {}
    mon = task_monitor()

    handle = open(out_path, "w")

    def emit(record):
        line = json.dumps(record, sort_keys=True)
        if isinstance(line, unicode):
            line = line.encode("utf-8")
        handle.write(line)
        handle.write("\n")
        handle.flush()

    try:
        meta = {
            "type": "program_meta",
            "tool": "ghidra_decompile_all.py",
            "boundary": "structure/flow/state-machine shape only; "
                        "pseudocode redacted downstream by "
                        "deep4_native.py before any artifact",
            "decompile_timeout_seconds": timeout,
            "max_pseudocode_lines": max_lines,
        }
        try:
            meta["program_name"] = safe_text(program().getName(), 200)
            meta["language_id"] = safe_text(
                program().getLanguageID().getIdAsString(), 120)
            meta["compiler_spec_id"] = safe_text(
                program().getCompilerSpec().getCompilerSpecID()
                .getIdAsString(), 120)
            meta["image_base_offset"] = image_base_offset()
            meta["pointer_size"] = pointer_size()
            blocks = []
            for block in program().getMemory().getBlocks():
                try:
                    blocks.append({
                        "name": safe_text(block.getName(), 80),
                        "address_offset": offset_hex(block.getStart()),
                        "size": int(block.getSize()),
                        "initialized": bool(block.isInitialized()),
                        "execute": bool(block.isExecute()),
                        "write": bool(block.isWrite()),
                    })
                except:
                    continue
                if len(blocks) >= 64:
                    break
            meta["memory_blocks"] = blocks
        except:
            errors["program_meta"] = safe_text(
                repr(sys.exc_info()[1]), 500)
        emit(meta)

        # Decompiler setup (standard Decompile.java script shape).
        decomp = None
        try:
            from ghidra.app.decompiler import DecompInterface
            decomp = DecompInterface()
            decomp.toggleCCode(True)
            decomp.toggleSyntaxTree(False)
            decomp.setSimplificationStyle("decompile")
            if not decomp.openProgram(program()):
                errors["decompiler"] = "openProgram returned False"
                decomp = None
        except:
            errors["decompiler"] = safe_text(
                repr(sys.exc_info()[1]), 500)
            decomp = None

        functions = []
        try:
            iterator = function_manager().getFunctions(True)
            while iterator.hasNext() and len(functions) < MAX_FUNCTIONS:
                functions.append(iterator.next())
        except:
            errors["function_list"] = safe_text(
                repr(sys.exc_info()[1]), 500)
        functions.sort(key=lambda f: (
            addr_offset(f.getEntryPoint())
            if addr_offset(f.getEntryPoint()) is not None else 0))

        counts = {"total": 0, "internal": 0, "external": 0,
                  "thunks": 0, "decompile_success": 0,
                  "decompile_failed": 0, "decompile_timeout": 0,
                  "decompile_skipped_external": 0,
                  "decompile_unavailable": 0, "pseudocode_truncated": 0}
        for func in functions:
            try:
                record = census_one_function(
                    decomp, func, timeout, max_lines, mon)
            except:
                record = {
                    "type": "function", "name": function_label(func),
                    "address_offset": None, "size": None,
                    "decompile_status": "failed",
                    "pseudocode": None, "pseudocode_lines": 0,
                    "pseudocode_truncated": False,
                    "decompile_error": safe_text(
                        repr(sys.exc_info()[1]), 500),
                }
                try:
                    record["address_offset"] = offset_hex(
                        func.getEntryPoint())
                except:
                    pass
            emit(record)
            counts["total"] += 1
            if record.get("external"):
                counts["external"] += 1
            else:
                counts["internal"] += 1
            if record.get("thunk"):
                counts["thunks"] += 1
            status = record.get("decompile_status")
            if status == "success":
                counts["decompile_success"] += 1
            elif status == "timeout":
                counts["decompile_timeout"] += 1
            elif status == "skipped_external":
                counts["decompile_skipped_external"] += 1
            elif status == "decompiler_unavailable":
                counts["decompile_unavailable"] += 1
            else:
                counts["decompile_failed"] += 1
            if record.get("pseudocode_truncated"):
                counts["pseudocode_truncated"] += 1

        if decomp is not None:
            try:
                decomp.dispose()
            except:
                pass

        try:
            imports, exports = census_imports_exports(errors)
        except:
            errors["imports_exports"] = safe_text(
                repr(sys.exc_info()[1]), 500)
            imports = {"type": "imports", "import_count": 0,
                       "imports": [], "by_category": {}}
            exports = {"type": "exports", "export_count": 0,
                       "exports": [], "jni_exports": []}
        emit(imports)
        emit(exports)

        for name, fn in (("registernatives", census_registernatives),
                         ("rodata_census", census_rodata),
                         ("crypto_scan", census_crypto)):
            try:
                emit(fn(errors))
            except:
                errors[name] = safe_text(repr(sys.exc_info()[1]), 500)
                emit({"type": name, "error": errors[name]})

        emit({"type": "summary", "function_counts": counts,
              "errors": errors})
        print("ghidra_decompile_all: wrote %s counts=%s errors=%s"
              % (out_path, counts, sorted(errors.keys())))
    finally:
        try:
            handle.close()
        except:
            pass


main()
