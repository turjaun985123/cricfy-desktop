# Ghidra headless census script for the Cricfy native libraries.
# Run via: analyzeHeadless <proj> <name> -import <so> -scriptPath re
#          -postScript ghidra_census.py <out.json> -deleteProject
#
# Pinned runtime: Ghidra 11.4.2 (JDK 21), whose scripting is Jython.
# This file is therefore Python 2 syntax: no f-strings, no typing,
# no str.fullmatch. (12.x/PyGhidra is deliberately not used; see
# deep3_native.py docstring.)
#
# HARD BOUNDARY: structure/flow only. Function/symbol census, JNI
# registration recovery (method names + signatures are structure),
# hash self-check flow shape, string-xref categories and import-call
# census. No bypass/patch detail, no keys/tokens/URL values: strings
# are categories/counts plus allowlisted safe labels only. The JSON
# is written to a temp path and redacted by deep3_native.py before
# anything reaches an artifact.
#
# Every section is defensive: a failure records an error entry and
# the remaining sections still run; the JSON is always written.

import json
import re
import sys

MAX_LIST = 200
MAX_INSTRUCTIONS_SCANNED = 2000000
MAX_TABLE_OFFSETS_SCANNED = 1500000
MAX_DEFINED_DATA_SCANNED = 200000
MAX_REFS_PER_TARGET = 10000

ALLOWLIST_STRING_RE = re.compile(
    r"^(lib[\w.\-]+\.so(\.\d+)*|classes\d*\.dex|resources\.arsc|"
    r"AndroidManifest\.xml|app\.cricfy[\w.]*|Java_[\w$]+|JNI_OnLoad|"
    r"JNI_OnUnload|[\w.]+\.so)$")
JNI_SIGNATURE_RE = re.compile(
    r"^\([A-Za-z0-9/;$\[\]]{0,200}\)[A-Za-z0-9/;$\[\]]{1,64}$")
METHOD_NAME_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]{0,80}$")

STRING_CATEGORIES = {
    "jni_registration": ("registernatives", "findclass", "getmethodid",
                         "getstaticmethodid", "jni_onload"),
    "hash_algorithms": ("sha-256", "sha256", "sha-1", "sha1", "sha-512",
                        "md5"),
    "cipher_algorithms": ("aes", "rsa", "chacha", "hmac"),
    "anti_debug": ("ptrace", "tracerpid", "frida", "debugger", "xposed",
                   "zygisk"),
    "root_detection": ("magisk", "supersu", "/system/bin/su", "rooted"),
    "emulator_detection": ("emulator", "goldfish", "ranchu", "qemu"),
    "integrity_paths": ("classes.dex", "resources.arsc", ".apk",
                        "androidmanifest.xml"),
    "package_identity": ("app.cricfy",),
    "proc_paths": ("/proc/", "/sys/"),
    "urls": ("http://", "https://"),
    "format_strings": ("%",),
}

IMPORT_CATEGORIES = {
    "file_io": ("open", "open64", "openat", "openat64", "close", "read",
                "pread", "pread64", "write", "lseek", "lseek64", "fopen",
                "fclose", "fread", "fwrite", "stat", "fstat", "lstat",
                "access", "readlink", "opendir", "readdir"),
    "memory_mapping": ("mmap", "mmap64", "munmap", "mprotect", "madvise",
                       "malloc", "calloc", "realloc", "free"),
    "crypto_digest": ("SHA1", "SHA256", "SHA512", "MD5", "EVP_Digest",
                      "EVP_DigestInit_ex", "EVP_DigestUpdate",
                      "EVP_DigestFinal_ex", "EVP_sha256", "HMAC",
                      "AES_encrypt", "AES_decrypt", "RAND_bytes",
                      "getentropy", "arc4random_buf"),
    "process_anti_debug": ("ptrace", "kill", "getpid", "getppid", "prctl",
                           "fork", "execve", "system", "popen", "abort"),
    "dynamic_loading": ("dlopen", "dlsym", "dlclose", "dlerror", "dladdr"),
    "network": ("socket", "connect", "send", "recv", "getaddrinfo"),
    "android_platform": ("__android_log_print", "__android_log_write",
                         "__system_property_get"),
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
    if base.startswith(("SHA", "MD5", "EVP_", "AES_", "HMAC")):
        return "crypto_digest"
    if base.startswith("pthread_"):
        return "threading"
    if base.startswith("_Z"):
        return "cxx_mangled"
    return "other"


# -- program accessors (globals provided by the Ghidra script host) --

def program():
    return currentProgram


def image_base_offset():
    try:
        return int(program().getImageBase().getOffset())
    except Exception:
        return 0


def addr_offset(addr):
    try:
        return int(addr.getOffset()) - image_base_offset()
    except Exception:
        return None


def offset_hex(addr):
    off = addr_offset(addr)
    if off is None:
        return None
    return "0x%x" % off


def function_manager():
    return program().getFunctionManager()


def function_label(func):
    if func is None:
        return None
    try:
        name = func.getName()
    except Exception:
        name = None
    if name and not name.startswith("FUN_") and not name.startswith("thunk_"):
        return name[:160]
    try:
        return "FUN_%s" % offset_hex(func.getEntryPoint())
    except Exception:
        return name


def containing_function(addr):
    try:
        return function_manager().getFunctionContaining(addr)
    except Exception:
        return None


def refs_to(addr):
    """List of from-addresses referencing addr, capped."""
    out = []
    try:
        iterator = program().getReferenceManager().getReferencesTo(addr)
        while iterator.hasNext() and len(out) < MAX_REFS_PER_TARGET:
            ref = iterator.next()
            out.append(ref.getFromAddress())
    except Exception:
        pass
    return out


def pointer_size():
    try:
        size = int(program().getDefaultPointerSize())
        if size in (4, 8):
            return size
    except Exception:
        pass
    try:
        lang = program().getLanguageID().getIdAsString()
    except Exception:
        lang = ""
    if "64" in lang or "AARCH64" in lang:
        return 8
    return 4


# -- sections ---------------------------------------------------------

def census_functions(errors):
    total = 0
    named = 0
    unnamed = 0
    external = 0
    thunks = 0
    sizes = []
    largest = []
    iterator = function_manager().getFunctions(True)
    while iterator.hasNext():
        func = iterator.next()
        total += 1
        try:
            if func.isExternal():
                external += 1
                continue
            if func.isThunk():
                thunks += 1
            name = func.getName() or ""
            if name.startswith("FUN_"):
                unnamed += 1
            else:
                named += 1
            size = int(func.getBody().getNumAddresses())
            sizes.append(size)
            largest.append((size, function_label(func),
                            offset_hex(func.getEntryPoint())))
        except Exception:
            continue
    sizes.sort()
    largest.sort(reverse=True)
    stats = {"count": len(sizes)}
    if sizes:
        stats["min"] = sizes[0]
        stats["max"] = sizes[-1]
        stats["mean"] = round(float(sum(sizes)) / len(sizes), 2)
        stats["median"] = sizes[len(sizes) // 2]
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
        stats["size_buckets"] = buckets
    return {
        "total": total,
        "named": named,
        "unnamed_fun": unnamed,
        "external": external,
        "thunks": thunks,
        "size_stats": stats,
        "largest": [{"size": s, "label": label, "offset": off}
                    for (s, label, off) in largest[:20]],
    }


def census_import_calls(errors):
    """Per imported function: call-site count + distinct callers.
    Counts references to the external entry point and to any thunk
    that forwards to it."""
    records = {}

    def record_for(name):
        if name not in records:
            records[name] = {"name": name[:160],
                             "category": import_category(name),
                             "call_sites": 0, "callers": {}}
        return records[name]

    def add_refs(name, addr):
        rec = record_for(name)
        for from_addr in refs_to(addr):
            rec["call_sites"] += 1
            caller = containing_function(from_addr)
            label = function_label(caller) if caller is not None else None
            if label:
                rec["callers"][label] = rec["callers"].get(label, 0) + 1

    iterator = function_manager().getFunctions(True)
    while iterator.hasNext():
        func = iterator.next()
        try:
            if func.isExternal():
                add_refs(func.getName(), func.getEntryPoint())
            elif func.isThunk():
                target = None
                try:
                    target = func.getThunkedFunction(True)
                except Exception:
                    target = None
                if target is not None and target.isExternal():
                    add_refs(target.getName(), func.getEntryPoint())
        except Exception:
            continue
    by_category = {}
    imports = []
    for name in sorted(records.keys()):
        rec = records[name]
        callers = sorted(rec["callers"].keys())
        imports.append({
            "name": rec["name"], "category": rec["category"],
            "call_sites": rec["call_sites"],
            "caller_count": len(callers),
            "callers": callers[:40],
        })
        cat = by_category.setdefault(
            rec["category"], {"import_count": 0, "call_sites": 0,
                              "callers": {}})
        cat["import_count"] += 1
        cat["call_sites"] += rec["call_sites"]
        for caller in callers:
            cat["callers"][caller] = True
    categories = {}
    for cat in sorted(by_category.keys()):
        entry = by_category[cat]
        categories[cat] = {
            "import_count": entry["import_count"],
            "call_sites": entry["call_sites"],
            "caller_count": len(entry["callers"]),
            "callers": sorted(entry["callers"].keys())[:60],
        }
    return {"import_count": len(imports), "imports": imports[:MAX_LIST],
            "by_category": categories}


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
    except Exception:
        return None
    if not chars:
        return None
    return "".join(chars)


def address_of(value):
    try:
        space = program().getAddressFactory().getDefaultAddressSpace()
        return space.getAddress(value)
    except Exception:
        return None


def read_pointer(memory, addr, ptr_size):
    try:
        if ptr_size == 8:
            return int(memory.getLong(addr)) & 0xFFFFFFFFFFFFFFFF
        return int(memory.getInt(addr)) & 0xFFFFFFFF
    except Exception:
        return None


def scan_native_method_tables(errors):
    """Best-effort JNINativeMethod recovery: scan initialised,
    non-executable blocks at pointer alignment for triples
    (name_ptr, signature_ptr, fn_ptr) where name is identifier-shaped,
    signature is a JNI signature, and fn lands in executable memory.
    Ghidra applies ELF relocations, so .data.rel.ro pointers should
    already hold program addresses."""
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
        except Exception:
            continue
        blocks_scanned.append(name)
        offset = 0
        while offset + stride <= size and scanned < MAX_TABLE_OFFSETS_SCANNED:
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
            except Exception:
                fn_block = None
            if fn_block is None or not fn_block.isExecute():
                continue
            fn_at = None
            try:
                fn_at = function_manager().getFunctionAt(fn_addr)
            except Exception:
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
                "entry_block": name,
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
    # Annotate consecutive runs: real tables are stride-packed.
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
        "note": "best-effort table scan; high = fn is a function "
                "entry, medium = inside a function, low = executable "
                "block only. Absence proves nothing (tables may be "
                "built at runtime or obfuscated).",
    }


def scan_registernatives_calls(errors):
    """RegisterNatives is JNIEnv vtable index 215, so the call shape
    is a load at offset 215*pointer_size from the env pointer followed
    by an indirect call. Record load sites carrying that scalar."""
    ptr_size = pointer_size()
    vtable_offset = 215 * ptr_size
    candidates = []
    scanned = 0
    listing = program().getListing()
    iterator = listing.getInstructions(True)
    while iterator.hasNext() and scanned < MAX_INSTRUCTIONS_SCANNED:
        instr = iterator.next()
        scanned += 1
        try:
            mnemonic = (instr.getMnemonicString() or "").lower()
            if not (mnemonic.startswith("ldr") or mnemonic.startswith("ldur")
                    or mnemonic.startswith("mov")):
                continue
            hit = False
            for i in range(instr.getNumOperands()):
                for obj in instr.getOpObjects(i):
                    try:
                        if obj.getClass().getSimpleName() == "Scalar":
                            if int(obj.getUnsignedValue()) == vtable_offset:
                                hit = True
                    except Exception:
                        continue
            if not hit:
                continue
            addr = instr.getAddress()
            caller = containing_function(addr)
            candidates.append({
                "offset": offset_hex(addr),
                "mnemonic": mnemonic,
                "function": function_label(caller),
                "confidence": "medium" if mnemonic.startswith("ldr")
                              or mnemonic.startswith("ldur") else "low",
            })
            if len(candidates) >= MAX_LIST:
                break
        except Exception:
            continue
    return {
        "vtable_index": 215,
        "vtable_offset": vtable_offset,
        "instructions_scanned": scanned,
        "registernatives_call_candidates": candidates,
        "note": "loads at the RegisterNatives vtable offset; other "
                "JNIEnv slots share the shape, so treat as candidates "
                "for the registration site, not proof",
    }


def census_jni_registration(errors):
    result = {}
    try:
        result.update(scan_native_method_tables(errors))
    except Exception as exc:
        errors["jni_table_scan"] = repr(exc)[:500]
    try:
        result.update(scan_registernatives_calls(errors))
    except Exception as exc:
        errors["jni_registernatives_scan"] = repr(exc)[:500]
    # Named JNI symbols, when present.
    jni_symbols = []
    try:
        iterator = program().getSymbolTable().getAllSymbols(True)
        while iterator.hasNext():
            symbol = iterator.next()
            name = symbol.getName() or ""
            if name == "JNI_OnLoad" or name == "JNI_OnUnload" \
                    or name.startswith("Java_"):
                jni_symbols.append({
                    "name": name[:160],
                    "offset": offset_hex(symbol.getAddress()),
                    "external": bool(symbol.isExternal()),
                })
            if len(jni_symbols) >= MAX_LIST:
                break
    except Exception as exc:
        errors["jni_symbols"] = repr(exc)[:500]
    result["jni_symbols"] = jni_symbols
    return result


def census_hash_flow(import_calls, errors):
    """Flow shape only: which functions touch file I/O, digest APIs,
    or both (the self-check shape), with xref/call counts. No digest
    values, paths or expected hashes are emitted."""
    categories = import_calls.get("by_category", {})

    def callers_of(cat):
        return set(categories.get(cat, {}).get("callers", []))

    file_callers = callers_of("file_io") | callers_of("memory_mapping")
    digest_callers = callers_of("crypto_digest")
    both = sorted(file_callers & digest_callers)
    return {
        "file_and_digest_callers": both[:60],
        "file_and_digest_caller_count": len(both),
        "file_only_caller_count": len(file_callers - digest_callers),
        "digest_only_caller_count": len(digest_callers - file_callers),
        "file_io_call_sites":
            categories.get("file_io", {}).get("call_sites", 0),
        "memory_mapping_call_sites":
            categories.get("memory_mapping", {}).get("call_sites", 0),
        "crypto_digest_call_sites":
            categories.get("crypto_digest", {}).get("call_sites", 0),
        "anti_debug_call_sites":
            categories.get("process_anti_debug", {}).get("call_sites", 0),
        "note": "co-occurrence shape only; caller lists are capped "
                "upstream in import_calls, so counts are lower bounds "
                "when a category exceeds the cap",
    }


def census_string_xrefs(errors):
    categories = {}
    allowlisted = {}
    signatures = {}
    total = 0
    scanned = 0
    listing = program().getListing()
    iterator = listing.getDefinedData(True)
    while iterator.hasNext() and scanned < MAX_DEFINED_DATA_SCANNED:
        data = iterator.next()
        scanned += 1
        try:
            value = None
            try:
                if data.hasStringValue():
                    value = data.getValue()
            except Exception:
                value = None
            if value is None:
                type_name = ""
                try:
                    type_name = data.getDataType().getName() or ""
                except Exception:
                    type_name = ""
                if "string" not in type_name.lower() \
                        and "char" not in type_name.lower():
                    continue
                value = data.getValue()
            if value is None:
                continue
            text = unicode(value)
        except Exception:
            continue
        if len(text) < 4:
            continue
        total += 1
        xref_count = len(refs_to(data.getAddress()))
        lowered = text.lower()
        for label in STRING_CATEGORIES:
            for needle in STRING_CATEGORIES[label]:
                if needle in lowered:
                    rec = categories.setdefault(
                        label, {"count": 0, "xref_total": 0,
                                "xref_max": 0})
                    rec["count"] += 1
                    rec["xref_total"] += xref_count
                    if xref_count > rec["xref_max"]:
                        rec["xref_max"] = xref_count
                    break
        if ALLOWLIST_STRING_RE.match(text):
            allowlisted[text] = allowlisted.get(text, 0) + xref_count
        if JNI_SIGNATURE_RE.match(text):
            signatures[text] = signatures.get(text, 0) + xref_count
    return {
        "defined_strings": total,
        "defined_data_scanned": scanned,
        "categories": categories,
        "allowlisted_strings": [
            {"label": label, "xref_count": allowlisted[label]}
            for label in sorted(allowlisted.keys())[:80]],
        "jni_signature_strings": [
            {"signature": sig, "xref_count": signatures[sig]}
            for sig in sorted(signatures.keys())[:MAX_LIST]],
        "note": "defined strings only (analysis may not define every "
                "string); non-allowlisted values are counted by "
                "category, never copied out",
    }


def main():
    args = []
    try:
        args = list(getScriptArgs())
    except Exception:
        args = []
    out_path = args[0] if args else "ghidra-census.json"
    errors = {}
    census = {
        "tool": "ghidra_census.py",
        "boundary": "structure/flow only; no bypass detail, keys, "
                    "tokens or URL values",
        "program": {},
        "errors": errors,
    }
    try:
        census["program"] = {
            "name": program().getName(),
            "language_id": program().getLanguageID().getIdAsString(),
            "compiler_spec_id":
                program().getCompilerSpec().getCompilerSpecID()
                .getIdAsString(),
            "image_base_offset": image_base_offset(),
            "pointer_size": pointer_size(),
        }
    except Exception as exc:
        errors["program"] = repr(exc)[:500]

    import_calls = {}
    sections = [
        ("functions", lambda: census_functions(errors)),
        ("import_calls", lambda: census_import_calls(errors)),
        ("jni_registration", lambda: census_jni_registration(errors)),
        ("string_xrefs", lambda: census_string_xrefs(errors)),
    ]
    for name, fn in sections:
        try:
            census[name] = fn()
        except Exception as exc:
            errors[name] = repr(exc)[:500]
            census[name] = {}
    import_calls = census.get("import_calls") or {}
    try:
        census["hash_flow"] = census_hash_flow(import_calls, errors)
    except Exception as exc:
        errors["hash_flow"] = repr(exc)[:500]
        census["hash_flow"] = {}

    handle = open(out_path, "w")
    try:
        handle.write(json.dumps(census, indent=2, sort_keys=True))
        handle.write("\n")
    finally:
        handle.close()
    print("ghidra_census: wrote %s (errors: %s)"
          % (out_path, sorted(errors.keys())))


main()
