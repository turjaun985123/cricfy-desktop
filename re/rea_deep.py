#!/usr/bin/env python3
"""REA deep dive (round 3, slice D): JNI bindings, key classes, methods.

Drives the REA MCP server (rea-agents, jadx-headless-mcp provider) past
the round-2 surface (inspect_android_package / signature / class search)
into the per-class tools named by the REA skill reference
(android-applications.md):

  1. inspect_android_jni_bindings -- JNI declarations vs native libs.
  2. Key app.cricfy.* classes (jadx-dir listing when given, else
     search_android_classes), inspect_android_class members census +
     trace_android_references incoming-reference census per class.
  3. inspect_android_method on security/player-relevant methods found
     in those inventories (verify/check/hash/config/update/play/link).

Boundary: structure/shape only. Raw tool responses are NEVER written;
each call leaves a redacted evidence summary (shape census, counts,
class/method names + signatures, string categories, constant shapes)
under <out-dir>/rea-deep/. Decompiled method bodies are summarised
structurally (line count, called-method census, literal categories),
never dumped. URLs reduce to host-only counts; keys/tokens/values are
redacted by rea_mcp's redaction, reused here by import.

rea_mcp.py is import-safe (main guard), so this script imports its MCP
stdio client, schema-driven fill_arguments and redaction helpers, and
layers selector filling on top: rea_mcp's filler classifies path/query
properties but cannot know class_name/method_name values, and would
fill optional mapping_path/library_path with the APK path. The overlay
below injects selectors by property-name/description heuristics and
strips guesses we must not make (mapping, ABI, library, overload).

Advertised-tools-only: tools/list first, call only what is advertised.
Every step is failure-isolated; the overall deadline is respected and
later phases are skipped (recorded) rather than overrunning it.
Execution order is selection (jadx listing, else class search) -> JNI
-> class inspect -> method inspect -> trace, so a tight deadline spends
itself on the highest-value calls first; the report presents sections
in task order regardless.

Exit policy mirrors rea_mcp.py: always 0 unless arguments are unusable.
Stdlib only.
"""

import argparse
import json
import math
import os
import re
import shutil
import sys
import time
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rea_mcp as rm  # noqa: E402  (McpServer, fill_arguments, redaction)

WANTED_TOOLS = [
    "inspect_android_jni_bindings",
    "search_android_classes",
    "inspect_android_class",
    "inspect_android_method",
    "trace_android_references",
]

# Method-name patterns worth a decompile look, security first.
METHOD_PATTERNS = ["verify", "hash", "check", "config", "update", "play", "link"]

# Class simple-name ranking for key-class selection (substring, lower).
CLASS_KEYWORDS = [
    ("player", 50), ("verify", 50), ("config", 45), ("update", 45),
    ("auth", 45), ("crypto", 45), ("play", 40), ("stream", 40),
    ("hash", 40), ("live", 35), ("link", 35), ("channel", 30),
    ("api", 30), ("network", 30), ("main", 25), ("splash", 20),
    ("home", 20), ("tv", 15), ("activity", 10), ("service", 10),
    ("fragment", 5), ("receiver", 5),
]
CLASS_EXCLUDE = {"R", "BuildConfig", "Manifest"}
CLASS_PENALTY_SUFFIXES = ("Adapter", "ViewHolder", "Item", "Model", "Data")

FQCN_RE = re.compile(r"\b(?:[a-z][A-Za-z0-9_]*\.){2,}[A-Z][A-Za-z0-9_$]*\b")
DEX_CLASS_RE = re.compile(r"\bL([A-Za-z0-9_$/]+);")
SO_RE = re.compile(r"\b[A-Za-z0-9_.\-]+\.so\b")
ABI_RE = re.compile(r"\b(arm64-v8a|armeabi-v7a|armeabi|x86_64|x86)\b")
STRING_LITERAL_RE = re.compile(r'"((?:[^"\\\n]|\\.)*)"')
CALL_RE = re.compile(r"\.([A-Za-z_$][A-Za-z0-9_$]*)\s*\(")
NEW_RE = re.compile(r"\bnew\s+([A-Z][A-Za-z0-9_$]*)\s*(?:<[^>]*>)?\s*\(")


def slug(text, limit=80):
    cleaned = re.sub(r"[^A-Za-z0-9_.\-]+", "-", str(text)).strip("-.")
    return cleaned[:limit] or "x"


# --------------------------------------------------------------------------
# Selector overlay on rea_mcp.fill_arguments
#
# fill_arguments(tool, apk, package_query, ctx, variant) fills path/query/
# detail/enum/object/array/number properties from the advertised schema.
# It has no notion of class/method selectors (class_name contains neither
# a QUERY_KEY as a whole word it checks nor a PATH_KEY, so it is left
# unfilled) and it fills any optional *_path with the APK path, which is
# wrong for mapping_path / library_path. This overlay fixes both after
# the fact, driven by the advertised property names + descriptions.
# --------------------------------------------------------------------------

CLASS_SELECTOR_KEYS = (
    "class_name", "classname", "fqcn", "fully_qualified_name",
    "fully_qualified_class_name", "declaring_class", "owner_class",
    "target_class", "dex_class", "raw_class_name", "class_identity",
    "type_name",
)
METHOD_SELECTOR_KEYS = (
    "method_name", "methodname", "target_method", "dex_method",
    "raw_method_name", "method_identity",
)
# Optional properties we must never guess: no mapping file exists, and
# ABI/library narrowing would bias the JNI census.
NEVER_FILL_KEYS = (
    "mapping_path", "mapping", "abi", "library", "library_path",
    "library_name", "logical_library_path", "native_library",
)
# Optional *_path properties that legitimately hold the APK path.
APK_PATH_KEYS = (
    "apk", "apk_path", "path", "file", "file_path", "target",
    "target_path", "input", "input_path", "binary", "binary_path",
    "artifact", "artifact_path",
)
LIMIT_KEYS = (
    "limit", "max_results", "max_count", "max_items", "max_references",
    "page_size", "result_count",
)


def dex_descriptor(class_name):
    return "L" + class_name.replace(".", "/") + ";"


def _selector_value(tool_name, lk, desc, spec, required, selectors):
    """Return (value, strip). value None + strip False = leave as filled;
    strip True = remove whatever fill_arguments put there."""
    cls = selectors.get("class_name")
    meth = selectors.get("method_name")
    if lk in NEVER_FILL_KEYS or "mapping" in lk:
        return None, True
    if "overload" in lk:
        # Reference: choose overload_index from the class inventory when
        # ambiguous instead of guessing; omit when unambiguous/unknown.
        if selectors.get("overload_index") is not None:
            return int(selectors["overload_index"]), False
        return None, True
    if "descriptor" in lk:
        if "method" in lk:
            if selectors.get("method_descriptor"):
                return selectors["method_descriptor"], False
            return None, not required
        if cls and required:
            # Only synthesise a DEX descriptor when the schema demands
            # one and offers no plain class selector we already filled.
            return dex_descriptor(cls), False
        return None, not required
    if lk == "class" or lk in CLASS_SELECTOR_KEYS:
        return (cls, False) if cls else (None, not required)
    if lk == "method" or lk in METHOD_SELECTOR_KEYS:
        return (meth, False) if meth else (None, not required)
    if lk in ("name", "selector", "identity", "symbol", "target_name"):
        value = meth if tool_name == "inspect_android_method" else cls
        return (value, False) if value else (None, False)
    if lk == "view" and selectors.get("view"):
        enum = spec.get("enum") or []
        if not enum or selectors["view"] in enum:
            return selectors["view"], False
        return None, True
    if "class" in desc and any(k in lk for k in ("name", "selector", "target", "symbol")):
        return (cls, False) if cls else (None, False)
    if "method" in desc and any(k in lk for k in ("name", "selector", "target", "symbol")):
        return (meth, False) if meth else (None, False)
    return None, False


def build_arguments(tool, base_ctx, selectors, variant=0, limit_cap=500):
    """fill_arguments + selector overlay. Returns (args, unfilled, notes)."""
    tool_name = tool.get("name") or ""
    args, _unfilled = rm.fill_arguments(
        tool, base_ctx["apk"], base_ctx["package_query"],
        ctx=base_ctx, variant=variant,
    )
    schema = rm._resolve_spec(tool.get("inputSchema") or {})
    props = schema.get("properties") or {}
    required = set(schema.get("required") or [])
    notes = []
    for key, raw_spec in props.items():
        spec = rm._resolve_spec(raw_spec)
        lk = key.lower()
        desc = str(spec.get("description") or "").lower()
        stype = rm._spec_type(spec)
        if stype in ("integer", "number"):
            if "overload" in lk:
                value, strip = _selector_value(
                    tool_name, lk, desc, spec, key in required, selectors)
                if strip:
                    args.pop(key, None)
                    notes.append(f"omitted {key} (no inventory overload)")
                elif value is not None:
                    args[key] = value
            elif key in args and any(k in lk for k in LIMIT_KEYS):
                capped = min(args[key], limit_cap)
                if capped != args[key]:
                    notes.append(f"capped {key} {args[key]}->{capped}")
                    args[key] = capped
            continue
        if stype not in (None, "string"):
            continue
        value, strip = _selector_value(
            tool_name, lk, desc, spec, key in required, selectors)
        if value is not None:
            args[key] = value
            notes.append(f"selector {key}={value}")
        elif strip and key in args:
            args.pop(key, None)
            notes.append(f"stripped guessed {key}")
        elif (key not in required and key in args and "path" in lk
              and lk not in APK_PATH_KEYS):
            # fill_arguments put the APK path in an optional *_path we do
            # not recognise (e.g. library_path): a wrong guess is worse
            # than the server default.
            args.pop(key, None)
            notes.append(f"stripped misfilled optional {key}")
    unfilled = [k for k in required if k not in args]
    return args, unfilled, notes


# --------------------------------------------------------------------------
# Response parsing: shape, evidence ids, coverage, string harvest
# --------------------------------------------------------------------------


def collect_strings(obj, out=None, depth=0):
    """All strings in a response, recursing into JSON-encoded strings."""
    if out is None:
        out = []
    if depth > 8 or len(out) > 20000:
        return out
    if isinstance(obj, str):
        out.append(obj)
        stripped = obj.strip()
        if stripped[:1] in ("{", "["):
            try:
                collect_strings(json.loads(stripped), out, depth + 1)
            except ValueError:
                pass
    elif isinstance(obj, dict):
        for value in obj.values():
            collect_strings(value, out, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for value in obj:
            collect_strings(value, out, depth + 1)
    return out


def shape_census(obj, depth=0):
    """Type/key/length shape of a response. No values, by construction."""
    if depth > 5:
        return {"type": type(obj).__name__, "truncated": True}
    if isinstance(obj, dict):
        keys = sorted(str(k) for k in obj)[:60]
        return {
            "type": "object",
            "key_count": len(obj),
            "keys": {k: shape_census(obj[k], depth + 1) for k in keys},
        }
    if isinstance(obj, (list, tuple)):
        shape = {"type": "array", "length": len(obj)}
        if obj:
            shape["first_item"] = shape_census(obj[0], depth + 1)
        return shape
    if isinstance(obj, str):
        return {"type": "string", "chars": len(obj)}
    if isinstance(obj, bool):
        return {"type": "boolean"}
    if isinstance(obj, (int, float)):
        return {"type": "number"}
    return {"type": "null" if obj is None else type(obj).__name__}


def _walk_dicts(obj, path="", depth=0):
    if depth > 8:
        return
    if isinstance(obj, dict):
        yield path, obj
        for key, value in obj.items():
            yield from _walk_dicts(value, f"{path}.{key}" if path else str(key),
                                   depth + 1)
    elif isinstance(obj, (list, tuple)):
        for i, value in enumerate(obj[:200]):
            yield from _walk_dicts(value, f"{path}[{i}]", depth + 1)
    elif isinstance(obj, str) and obj.strip()[:1] in ("{", "["):
        try:
            yield from _walk_dicts(json.loads(obj), path, depth + 1)
        except ValueError:
            pass


def evidence_ids(resp):
    """Evidence identifiers if the server returned any (ids are shape)."""
    found = []
    for path, node in _walk_dicts(resp):
        for key, value in node.items():
            lk = str(key).lower()
            if ((("evidence" in lk and "id" in lk) or lk in (
                    "parent_id", "parent_evidence_id", "evidence_ref"))
                    and isinstance(value, (str, int))
                    and str(value) not in found):
                found.append(str(value)[:200])
    return found[:20]


def coverage_scalars(resp):
    """Scalar coverage/completeness/total fields, path-qualified."""
    out = {}
    for path, node in _walk_dicts(resp):
        for key, value in node.items():
            lk = str(key).lower()
            if not isinstance(value, (str, int, float, bool)):
                continue
            if any(k in lk for k in ("coverage", "truncat", "complete",
                                     "total", "returned", "has_more",
                                     "partial", "scanned", "examined")):
                full = f"{path}.{key}" if path else str(key)
                if full not in out and len(out) < 40:
                    out[full] = value if not isinstance(value, str) \
                        else rm.redact_text(value)[:200]
    return out


def fqcn_census(strings):
    """Fully-qualified class names mentioned, DEX descriptors normalised."""
    counter = Counter()
    for text in strings:
        for match in FQCN_RE.findall(text):
            counter[match] += 1
        for match in DEX_CLASS_RE.findall(text):
            counter[match.replace("/", ".")] += 1
    return counter


def host_census(strings):
    """URL hosts only (no scheme/path/query), counted."""
    counter = Counter()
    for text in strings:
        for url in rm.URL_RE.findall(text):
            try:
                host = urlsplit(url.rstrip(".,;:!?")).hostname
            except ValueError:
                host = None
            if host:
                counter[host] += 1
    return dict(counter.most_common(30))


# --------------------------------------------------------------------------
# Structural summarizers (one per tool family)
# --------------------------------------------------------------------------

METHOD_LIST_KEYS = ("methods", "method_inventory", "declared_methods",
                    "native_methods", "declarations")
FIELD_LIST_KEYS = ("fields", "declared_fields")
MEMBER_LIST_KEYS = ("members", "inventory", "symbols")


def _member_from_item(item, kind):
    if isinstance(item, str):
        signature, name, descriptor = item, None, None
    elif isinstance(item, dict):
        signature = (item.get("signature") or item.get("prototype")
                     or item.get("declaration") or item.get("descriptor"))
        name = item.get("name") or item.get("method_name") or item.get("field_name")
        descriptor = item.get("descriptor") or item.get("dex_descriptor")
        # Only let an explicit kind/type override the list-derived kind
        # when it actually names a member kind -- "type" is often the
        # return/field type ("void", "java.lang.String"), not the kind.
        declared = item.get("kind") or item.get("type")
        if isinstance(declared, str) and "field" in declared.lower():
            kind = "field"
        elif isinstance(declared, str) and ("method" in declared.lower()
                                            or "constructor" in declared.lower()):
            kind = "method"
    else:
        return None
    if not name and signature:
        found = re.findall(r"([A-Za-z_$][A-Za-z0-9_$]*)\s*\(", str(signature))
        name = found[0] if found else None
        if "<init>" in str(signature):
            name = "<init>"
    if not name and not signature:
        return None
    return {
        "name": str(name)[:120] if name else None,
        "kind": kind if kind in ("method", "field") else "member",
        "signature": rm.redact_text(str(signature))[:300] if signature else None,
        "descriptor": str(descriptor)[:300] if descriptor else None,
    }


def extract_members(resp):
    """Method/field inventory from structured lists, text fallback."""
    members = []
    seen = set()

    def add(member):
        if not member:
            return
        key = (member["kind"], member["name"], member["signature"])
        if key not in seen:
            seen.add(key)
            members.append(member)

    for _path, node in _walk_dicts(resp):
        for key, value in node.items():
            if not isinstance(value, list):
                continue
            lk = str(key).lower()
            if lk in METHOD_LIST_KEYS:
                kind = "method"
            elif lk in FIELD_LIST_KEYS:
                kind = "field"
            elif lk in MEMBER_LIST_KEYS:
                kind = "member"
            else:
                continue
            for item in value[:1000]:
                add(_member_from_item(item, kind))
    if not members:
        # Text fallback: declaration-looking lines with a parameter list.
        for text in collect_strings(resp):
            for line in text.splitlines():
                stripped = line.strip()
                if "(" in stripped and ")" in stripped and re.search(
                        r"\b(public|private|protected|static|native|final|"
                        r"abstract|void|synchronized)\b", stripped):
                    add(_member_from_item(stripped, "method"))
                if len(members) >= 500:
                    break
    return members


def members_census(members, class_name=None):
    simple = (class_name or "").rsplit(".", 1)[-1]
    census = {
        "total": len(members),
        "methods": sum(1 for m in members if m["kind"] == "method"),
        "fields": sum(1 for m in members if m["kind"] == "field"),
        "constructors": sum(1 for m in members
                            if m["name"] in ("<init>", simple)),
        "native": 0, "static": 0, "public": 0, "private": 0,
        "protected": 0, "final": 0, "abstract": 0, "synchronized": 0,
    }
    for member in members:
        signature = member["signature"] or ""
        for keyword in ("native", "static", "public", "private",
                        "protected", "final", "abstract", "synchronized"):
            if re.search(r"\b" + keyword + r"\b", signature):
                census[keyword] += 1
    return census


def summarize_class(resp, class_name):
    members = extract_members(resp)
    strings = collect_strings(resp)
    return {
        "class_name": class_name,
        "members_census": members_census(members, class_name),
        "members": members[:200],
        "members_truncated": len(members) > 200,
        "referenced_classes": dict(fqcn_census(strings).most_common(40)),
        "hosts": host_census(strings),
        "_members_full": members,  # internal: method-candidate mining
    }


def summarize_trace(resp, class_name, max_referrers):
    strings = collect_strings(resp)
    counter = fqcn_census(strings)
    occurrences = sum(n for name, n in counter.items() if name != class_name)
    referrers = [name for name, _n in counter.most_common()
                 if name != class_name]
    by_package = Counter(".".join(name.split(".")[:2]) for name in referrers)
    explicit = {}
    for path, node in _walk_dicts(resp):
        for key, value in node.items():
            lk = str(key).lower()
            if isinstance(value, (int, float)) and any(
                    k in lk for k in ("incoming", "reference_count",
                                      "total_references", "ref_count")):
                explicit[f"{path}.{key}" if path else str(key)] = value
    return {
        "class_name": class_name,
        "explicit_incoming_counts": explicit,
        "unique_referrer_classes": len(referrers),
        "referrer_mentions": occurrences,
        "referrers": referrers[:max_referrers],
        "referrers_truncated": len(referrers) > max_referrers,
        "referrers_by_package": dict(by_package.most_common(20)),
    }


def summarize_jni(resp):
    strings = collect_strings(resp)
    joined = "\n".join(strings)
    members = extract_members(resp)
    status = Counter()
    for token in ("matched", "partial", "unmatched", "ambiguous",
                  "unresolved", "bound", "unbound", "candidate"):
        status[token] = len(re.findall(r"\b" + token + r"\b", joined, re.I))
    libraries = Counter(SO_RE.findall(joined))
    abis = Counter(ABI_RE.findall(joined))
    classes = fqcn_census(strings)
    return {
        "declarations_census": members_census(members),
        "declaration_names": sorted({m["name"] for m in members if m["name"]})[:200],
        "declaring_classes": dict(classes.most_common(60)),
        "native_libraries": dict(libraries.most_common(60)),
        "abis": dict(abis),
        "binding_status_mentions": {k: v for k, v in status.items() if v},
        "hosts": host_census(strings),
    }


def _literal_category(value):
    if value == "":
        return "empty"
    if re.match(r"https?://", value):
        return "url"
    if len(value) > 32 and re.search(r"[0-9]", value) \
            and re.search(r"[A-Z]", value) and re.search(r"[a-z]", value):
        return "long-opaque"
    if value.startswith("/") or re.search(r"\.(json|xml|html|m3u8|mpd|ts|key)$", value):
        return "path-like"
    if re.search(r"%[0-9.]*[sdfx]", value) or "{" in value:
        return "format/template"
    if re.fullmatch(r"(?:[a-z][A-Za-z0-9_]*\.){2,}[A-Za-z0-9_$]+", value):
        return "class-name-like"
    if re.fullmatch(r"[A-Za-z0-9_.\-]{1,40}", value):
        return "short-label"
    if len(value) <= 24 and re.fullmatch(r"[\x20-\x7e]+", value):
        return "short-text"
    return "other"


def summarize_method(resp, class_name, method_name):
    """Structural summary of a decompiled body. The body is not emitted."""
    strings = collect_strings(resp)

    def _is_json(text):
        if text.strip()[:1] not in ("{", "["):
            return False
        try:
            json.loads(text)
            return True
        except ValueError:
            return False

    code_like = [s for s in strings
                 if ("{" in s or ";" in s) and "\n" in s and not _is_json(s)]
    body = max(code_like, key=lambda s: (s.count("\n"), len(s)), default="")
    summary = {
        "class_name": class_name,
        "method_name": method_name,
        "body_found": bool(body),
        "response_text_chars": sum(len(s) for s in strings),
    }
    if not body:
        summary["note"] = "no code-like body string in response; shape only"
        return summary
    lines = body.splitlines()
    decl_lines = [ln.strip() for ln in lines[:15]
                  if "(" in ln and ")" in ln and re.search(
                      r"\b(public|private|protected|static|native|final|"
                      r"abstract|void|synchronized)\b", ln)]
    literals = STRING_LITERAL_RE.findall(body)
    categories = Counter(_literal_category(v) for v in literals)
    numbers = re.findall(r"(?<![\w.])-?\d+(?:\.\d+)?[Lf]?\b", body)
    int_buckets = Counter()
    for token in numbers:
        try:
            value = float(token.rstrip("Lf"))
        except ValueError:
            continue
        if value == 0:
            int_buckets["zero"] += 1
        elif abs(value) == 1:
            int_buckets["one"] += 1
        elif abs(value) < 100:
            int_buckets["small<100"] += 1
        elif abs(value) < 100000:
            int_buckets["medium<100k"] += 1
        else:
            int_buckets["large"] += 1
    summary.update({
        "body_chars": len(body),
        "body_lines": len(lines),
        "nonempty_lines": sum(1 for ln in lines if ln.strip()),
        "declaration_lines": [rm.redact_text(ln)[:300] for ln in decl_lines[:3]],
        "called_methods": dict(Counter(CALL_RE.findall(body)).most_common(40)),
        "called_method_kinds": len(set(CALL_RE.findall(body))),
        "instantiated_types": dict(Counter(NEW_RE.findall(body)).most_common(20)),
        "string_literals": {
            "total": len(literals),
            "categories": dict(categories),
            "hosts": host_census(literals),
        },
        "constants_shape": {
            "numeric_literals": len(numbers),
            "numeric_buckets": dict(int_buckets),
            "hex_literals": len(re.findall(r"\b0[xX][0-9a-fA-F]+\b", body)),
            "char_literals": len(re.findall(r"'(?:[^'\\]|\\.)'", body)),
            "true": len(re.findall(r"\btrue\b", body)),
            "false": len(re.findall(r"\bfalse\b", body)),
            "null": len(re.findall(r"\bnull\b", body)),
        },
        "control_flow": {
            keyword: len(re.findall(r"\b" + keyword + r"\b", body))
            for keyword in ("if", "else", "for", "while", "switch", "case",
                            "try", "catch", "finally", "throw", "return",
                            "synchronized", "instanceof")
        },
        "referenced_classes": dict(fqcn_census([body]).most_common(30)),
    })
    return summary


# --------------------------------------------------------------------------
# Key-class selection
# --------------------------------------------------------------------------


def rank_class(class_name, size_bytes=0):
    simple = class_name.rsplit(".", 1)[-1]
    lower = simple.lower()
    score = sum(weight for keyword, weight in CLASS_KEYWORDS if keyword in lower)
    if simple.endswith(CLASS_PENALTY_SUFFIXES):
        score -= 5
    if size_bytes:
        score += min(20, int(math.log10(size_bytes + 1) * 4))
    return score


def classes_from_jadx(jadx_dir, package_query):
    """app.cricfy.* classes from the jadx sources listing (names+size)."""
    sources = Path(jadx_dir) / "sources"
    root = sources.joinpath(*package_query.split("."))
    found = []
    if not root.is_dir():
        return found
    for path in sorted(root.rglob("*.java")):
        rel = path.relative_to(sources)
        package = ".".join(rel.parts[:-1])
        simple = path.stem
        if "$" in simple or simple in CLASS_EXCLUDE:
            continue
        try:
            size = path.stat().st_size
        except OSError:
            size = 0
        found.append({
            "class_name": f"{package}.{simple}",
            "size_bytes": size,
            "score": rank_class(f"{package}.{simple}", size),
        })
    found.sort(key=lambda c: (-c["score"], c["class_name"]))
    return found


def classes_from_search(resp, package_query):
    counter = fqcn_census(collect_strings(resp))
    found = []
    for name in counter:
        if not name.startswith(package_query + "."):
            continue
        simple = name.rsplit(".", 1)[-1]
        if "$" in name or simple in CLASS_EXCLUDE:
            continue
        found.append({"class_name": name, "size_bytes": 0,
                      "score": rank_class(name)})
    found.sort(key=lambda c: (-c["score"], c["class_name"]))
    return found


def method_candidates(class_summaries, max_methods):
    """Security/player methods from class inventories, spread per class."""
    candidates = []
    for entry in class_summaries:
        members = entry.get("_members_full") or []
        name_counts = Counter(m["name"] for m in members
                              if m["kind"] == "method" and m["name"])
        seen_names = Counter()
        for member in members:
            if member["kind"] != "method" or not member["name"]:
                continue
            name = member["name"]
            overload_index = seen_names[name]
            seen_names[name] += 1
            lower = name.lower()
            pattern = next((p for p in METHOD_PATTERNS if p in lower), None)
            if not pattern or name in ("<init>",):
                continue
            candidates.append({
                "class_name": entry["class_name"],
                "method_name": name,
                "pattern": pattern,
                "pattern_rank": METHOD_PATTERNS.index(pattern),
                "signature": member["signature"],
                "descriptor": member["descriptor"],
                # Only meaningful (and only sent) when truly ambiguous.
                "overload_index": overload_index if name_counts[name] > 1 else None,
                "overloads": name_counts[name],
            })
    candidates.sort(key=lambda c: (c["pattern_rank"], c["class_name"],
                                   c["method_name"]))
    chosen, per_class = [], Counter()
    for candidate in candidates:
        if per_class[candidate["class_name"]] >= 2:
            continue
        chosen.append(candidate)
        per_class[candidate["class_name"]] += 1
        if len(chosen) >= max_methods:
            break
    return chosen, len(candidates)


# --------------------------------------------------------------------------
# Call runner: advertised-only, failure-isolated, deadline-aware
# --------------------------------------------------------------------------


class DeepRunner:
    def __init__(self, server, tool_by_name, evidence_dir, base_ctx,
                 deadline, call_timeout):
        self.server = server
        self.tool_by_name = tool_by_name
        self.evidence_dir = evidence_dir
        self.base_ctx = base_ctx
        self.deadline = deadline
        self.call_timeout = call_timeout
        self.seq = 0
        self.calls = []
        self.server_dead = False
        self._schema_logged = set()

    def remaining(self):
        return self.deadline - time.time()

    def call(self, tool_name, selectors, label, summarize,
             limit_cap=500, timeout_cap=None):
        """One logical call (variant 0, then required-only retry on an
        error result). Returns (record, summary_or_None)."""
        self.seq += 1
        record = {
            "seq": self.seq, "tool": tool_name, "label": label,
            "selectors": {k: v for k, v in selectors.items() if v is not None},
            "attempted": False, "ok": False, "attempts": [],
        }
        self.calls.append(record)
        if self.server_dead:
            record["reason"] = "server connection lost earlier"
            return record, None
        tool = self.tool_by_name.get(tool_name)
        if tool is None:
            record["reason"] = "not advertised in tools/list"
            return record, None
        if tool_name not in self._schema_logged:
            self._schema_logged.add(tool_name)
            rm.write_json(self.evidence_dir / f"schema-{tool_name}.json", {
                "tool": tool_name,
                "description": tool.get("description"),
                "inputSchema": tool.get("inputSchema"),
            })
            record["schema_file"] = f"rea-deep/schema-{tool_name}.json"
        summary = None
        for variant in (0, 1):
            if self.remaining() < 20:
                record["reason"] = "deadline reached"
                break
            args, unfilled, notes = build_arguments(
                tool, self.base_ctx, selectors,
                variant=variant, limit_cap=limit_cap)
            if unfilled:
                record["reason"] = f"required arguments not fillable: {unfilled}"
                record["attempts"].append({
                    "variant": variant, "attempted": False,
                    "reason": record["reason"], "filled_arguments": args,
                    "overlay_notes": notes,
                })
                break
            timeout = int(max(20, min(
                timeout_cap or self.call_timeout, self.remaining())))
            started = time.time()
            try:
                resp, _skipped = self.server.request(
                    "tools/call", {"name": tool_name, "arguments": args},
                    timeout=timeout)
            except Exception as exc:
                record["attempted"] = True
                record["error"] = rm.redact_text(repr(exc))[:1000]
                record["attempts"].append({
                    "variant": variant, "attempted": True, "ok": False,
                    "arguments": args, "overlay_notes": notes,
                    "seconds": round(time.time() - started, 2),
                    "error": record["error"],
                })
                if isinstance(exc, ConnectionError):
                    self.server_dead = True
                    record["server_dead"] = True
                # Timeout/death: a variant retry will not help.
                break
            is_error = bool((resp.get("result") or {}).get("isError")) \
                or "error" in resp
            attempt = {
                "variant": variant, "attempted": True, "ok": not is_error,
                "arguments": args, "overlay_notes": notes,
                "seconds": round(time.time() - started, 2),
            }
            if is_error:
                attempt["error_excerpt"] = rm._error_excerpt(resp)
                record["error"] = attempt["error_excerpt"]
            record["attempts"].append(attempt)
            record["attempted"] = True
            record["arguments"] = args
            record["seconds"] = attempt["seconds"]
            # Evidence summary only -- never the raw response.
            try:
                summary = summarize(resp) if not is_error else None
            except Exception as exc:  # summarizer bug must not kill the leg
                summary = {"summary_error": rm.redact_text(repr(exc))[:500]}
            evidence = {
                "tool": tool_name, "label": label, "selectors": record["selectors"],
                "arguments": args, "ok": not is_error,
                "error_excerpt": attempt.get("error_excerpt"),
                "evidence_ids": evidence_ids(resp),
                "coverage": coverage_scalars(resp),
                "summary": {k: v for k, v in (summary or {}).items()
                            if not k.startswith("_")},
                "response_shape": shape_census(resp.get("result") or resp),
            }
            evidence_name = f"{self.seq:02d}-{tool_name}-{slug(label)}.json"
            rm.write_json(self.evidence_dir / evidence_name, evidence)
            record["evidence_file"] = f"rea-deep/{evidence_name}"
            record["evidence_ids"] = evidence["evidence_ids"]
            record["coverage"] = evidence["coverage"]
            if not is_error:
                record["ok"] = True
                record.pop("error", None)
                break
        return record, summary if record["ok"] else None


def start_server(rea, env, evidence_dir, init_timeout, deadline):
    """First candidate entrypoint that initializes wins (rea_mcp order).
    Returns (server, tool_by_name, attempt_records, worked_argv)."""
    candidates = [[rea, "mcp"], [rea, "serve"], [rea, "mcp", "serve"], [rea]]
    attempts = []
    for argv in candidates:
        if deadline - time.time() < 20:
            attempts.append({"argv": argv, "initialize_ok": False,
                             "error": "deadline reached"})
            break
        label = "-".join(Path(a).name if i == 0 else a
                         for i, a in enumerate(argv))
        attempt = {"argv": argv, "initialize_ok": False, "error": None}
        attempts.append(attempt)
        server = None
        try:
            server = rm.McpServer(argv, env,
                                  evidence_dir / f"mcp-{label}-stderr.txt")
            resp, skipped = server.request(
                "initialize",
                {"protocolVersion": "2024-11-05", "capabilities": {},
                 "clientInfo": {"name": "cricfy-desktop-re-deep",
                                "version": "1.0"}},
                timeout=max(5, min(init_timeout,
                                   int(deadline - time.time()))))
            if "error" in resp:
                attempt["error"] = rm.redact_text(
                    f"initialize returned error: {resp['error']!r}")[:1000]
                server.close()
                continue
            attempt["initialize_ok"] = True
            attempt["skipped_messages"] = skipped
            attempt["non_json_stdout_lines"] = server.non_json_lines[:20]
            server.notify("notifications/initialized")
            tools_resp, _ = server.request("tools/list", {}, timeout=60)
            tools = ((tools_resp.get("result") or {}).get("tools")) or []
            tool_by_name = {t.get("name"): t for t in tools
                            if isinstance(t, dict) and t.get("name")}
            attempt["tool_count"] = len(tools)
            attempt["tool_names"] = sorted(tool_by_name)
            attempt["wanted_advertised"] = [t for t in WANTED_TOOLS
                                            if t in tool_by_name]
            attempt["wanted_missing"] = [t for t in WANTED_TOOLS
                                         if t not in tool_by_name]
            rm.write_json(evidence_dir / "tools-list.json", {
                "tool_count": len(tools),
                "tool_names": sorted(tool_by_name),
                "wanted_advertised": attempt["wanted_advertised"],
                "wanted_missing": attempt["wanted_missing"],
            })
            return server, tool_by_name, attempts, argv
        except Exception as exc:
            attempt["error"] = rm.redact_text(repr(exc))[:1000]
            if server is not None:
                server.close()
    return None, {}, attempts, None


# --------------------------------------------------------------------------
# Orchestration + report
# --------------------------------------------------------------------------


def _public(summary):
    return {k: v for k, v in (summary or {}).items()
            if not k.startswith("_")}


def run(args):
    started = time.time()
    deadline = started + args.deadline_seconds
    apk = Path(args.apk).resolve()
    out_dir = Path(args.out_dir)
    evidence_dir = out_dir / "rea-deep"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)

    report = {
        "apk": str(apk),
        "apk_exists": apk.is_file(),
        "rea_executable": shutil.which(args.rea) or args.rea,
        "rea_jadx_mcp_jar_set": bool(env.get("REA_JADX_MCP_JAR")),
        "package_query": args.package_query,
        "deadline_seconds": args.deadline_seconds,
        "caps": {"max_classes": args.max_classes,
                 "max_methods": args.max_methods,
                 "max_referrers": args.max_referrers},
        "server_attempts": [],
        "server_worked": None,
        "advertised_tools": [],
        "wanted_missing": list(WANTED_TOOLS),
        "selection": {"source": None, "candidate_count": 0,
                      "candidates": [], "chosen": []},
        "jni": {"ok": False, "summary": None, "view_summaries": {}},
        "classes": [],
        "methods": [],
        "method_candidates_total": 0,
        "calls": [],
        "phase_skips": [],
        "rea_deep_ok": False,
        "error": None,
    }

    # Local selection first (cheap, no server): jadx listing if given.
    candidates = []
    if args.jadx_dir:
        candidates = classes_from_jadx(args.jadx_dir, args.package_query)
        if candidates:
            report["selection"]["source"] = "jadx-dir listing"
    chosen = candidates[:args.max_classes]
    report["selection"]["candidate_count"] = len(candidates)
    report["selection"]["candidates"] = candidates[:60]
    report["selection"]["chosen"] = [c["class_name"] for c in chosen]

    if not apk.is_file():
        report["error"] = f"APK not found: {apk}"
        return report, out_dir, evidence_dir, started
    if shutil.which(args.rea) is None and not Path(args.rea).is_file():
        report["error"] = f"rea executable not found: {args.rea}"
        return report, out_dir, evidence_dir, started

    server, tool_by_name, attempts, worked = start_server(
        args.rea, env, evidence_dir, args.init_timeout, deadline)
    report["server_attempts"] = attempts
    report["server_worked"] = worked
    report["advertised_tools"] = sorted(tool_by_name)
    report["wanted_missing"] = [t for t in WANTED_TOOLS
                                if t not in tool_by_name]
    if server is None:
        report["error"] = "no MCP entrypoint initialized"
        return report, out_dir, evidence_dir, started

    base_ctx = {
        "apk": apk,
        "package_query": args.package_query,
        "snapshot_path": (evidence_dir / "snapshot.json").resolve(),
        "carried_ids": {},
    }
    runner = DeepRunner(server, tool_by_name, evidence_dir, base_ctx,
                        deadline, args.call_timeout)
    try:
        # Selection fallback: search_android_classes for app.cricfy.
        if not chosen:
            holder = {}

            def summarize_search(resp):
                found = classes_from_search(resp, args.package_query)
                holder["candidates"] = found
                return {"candidate_count": len(found),
                        "candidates": found[:60]}

            record, _summary = runner.call(
                "search_android_classes", {}, args.package_query,
                summarize_search, limit_cap=1000)
            if record["ok"] and holder.get("candidates"):
                candidates = holder["candidates"]
                chosen = candidates[:args.max_classes]
                report["selection"] = {
                    "source": "search_android_classes",
                    "candidate_count": len(candidates),
                    "candidates": candidates[:60],
                    "chosen": [c["class_name"] for c in chosen],
                }

        # 1. JNI bindings census (whole APK; class-scoped retry only if
        #    the schema demands a class selector we can now supply).
        jni_record, jni_summary = runner.call(
            "inspect_android_jni_bindings", {}, "whole-apk", summarize_jni)
        if (not jni_record["ok"] and chosen
                and "not fillable" in str(jni_record.get("reason", ""))):
            jni_record, jni_summary = runner.call(
                "inspect_android_jni_bindings",
                {"class_name": chosen[0]["class_name"]},
                chosen[0]["class_name"], summarize_jni)
        report["jni"]["ok"] = jni_record["ok"]
        report["jni"]["summary"] = jni_summary
        report["jni"]["call_seq"] = jni_record["seq"]
        # Paged views (declarations / libraries) when the schema has one.
        jni_tool = tool_by_name.get("inspect_android_jni_bindings") or {}
        jni_schema = rm._resolve_spec(jni_tool.get("inputSchema") or {})
        view_spec = rm._resolve_spec(
            (jni_schema.get("properties") or {}).get("view") or {})
        for view in ("declarations", "libraries"):
            if jni_record["ok"] and view in (view_spec.get("enum") or []):
                _rec, view_summary = runner.call(
                    "inspect_android_jni_bindings", {"view": view},
                    f"view-{view}", summarize_jni)
                if view_summary is not None:
                    report["jni"]["view_summaries"][view] = view_summary

        # 2a. Class inventories.
        class_entries = []
        for candidate in chosen:
            class_name = candidate["class_name"]
            if runner.remaining() < 20:
                report["phase_skips"].append(
                    f"inspect_android_class {class_name}: deadline")
                class_entries.append({**candidate, "inspect_ok": False,
                                      "inspect": None, "trace": None,
                                      "trace_ok": False})
                continue
            record, summary = runner.call(
                "inspect_android_class", {"class_name": class_name},
                class_name,
                lambda resp, cn=class_name: summarize_class(resp, cn))
            class_entries.append({
                **candidate,
                "inspect_ok": record["ok"],
                "inspect_call_seq": record["seq"],
                "inspect": _public(summary),
                "_summary_full": summary,
                "trace": None, "trace_ok": False,
            })

        # 3. Security/player method decompiles (structural summary only).
        summaries = [e["_summary_full"] for e in class_entries
                     if e.get("_summary_full")]
        chosen_methods, total_candidates = method_candidates(
            summaries, args.max_methods)
        report["method_candidates_total"] = total_candidates
        for candidate in chosen_methods:
            label = f"{candidate['class_name']}.{candidate['method_name']}"
            if runner.remaining() < 20:
                report["phase_skips"].append(
                    f"inspect_android_method {label}: deadline")
                report["methods"].append({**candidate, "ok": False,
                                          "summary": None,
                                          "reason": "deadline reached"})
                continue
            selectors = {
                "class_name": candidate["class_name"],
                "method_name": candidate["method_name"],
                "method_descriptor": candidate["descriptor"],
                "overload_index": candidate["overload_index"],
            }
            record, summary = runner.call(
                "inspect_android_method", selectors, label,
                lambda resp, c=candidate: summarize_method(
                    resp, c["class_name"], c["method_name"]))
            report["methods"].append({
                **candidate, "ok": record["ok"], "call_seq": record["seq"],
                "summary": summary,
                "error": record.get("error") or record.get("reason"),
            })

        # 2b. Incoming references per class (last: cheapest to lose).
        for entry in class_entries:
            class_name = entry["class_name"]
            if runner.remaining() < 20:
                report["phase_skips"].append(
                    f"trace_android_references {class_name}: deadline")
                continue
            record, summary = runner.call(
                "trace_android_references", {"class_name": class_name},
                class_name,
                lambda resp, cn=class_name: summarize_trace(
                    resp, cn, args.max_referrers),
                limit_cap=200,
                timeout_cap=min(args.call_timeout, 180))
            entry["trace_ok"] = record["ok"]
            entry["trace_call_seq"] = record["seq"]
            entry["trace"] = summary
        for entry in class_entries:
            entry.pop("_summary_full", None)
        report["classes"] = class_entries
    except Exception as exc:  # evidence script must never kill the leg
        report["error"] = f"unexpected: {exc!r}"[:2000]
    finally:
        server.close()

    report["calls"] = runner.calls
    report["rea_deep_ok"] = bool(
        report["jni"]["ok"]
        or any(c.get("inspect_ok") for c in report["classes"]))
    return report, out_dir, evidence_dir, started


def render_md(report, elapsed):
    def esc(text):
        return str(text).replace("|", "\\|")

    lines = [
        "# REA deep dive (round 3)",
        "",
        f"- rea_deep_ok: **{report['rea_deep_ok']}**",
        f"- server: `{report['server_worked']}` "
        f"({len(report['advertised_tools'])} tools advertised; "
        f"wanted missing: {report['wanted_missing'] or 'none'})",
        f"- elapsed: {elapsed:.1f}s of {report['deadline_seconds']}s deadline",
        f"- error: {report['error'] or 'none'}",
        "",
        "Structure/shape only: no raw responses, no method bodies, "
        "hosts without URLs, values redacted. Per-call evidence "
        "summaries live in `rea-deep/`.",
        "",
        "## JNI bindings",
        "",
    ]
    jni = report["jni"]
    if jni["summary"]:
        s = jni["summary"]
        lines += [
            f"- declarations census: `{s['declarations_census']}`",
            f"- native libraries: `{s['native_libraries']}`",
            f"- ABIs: `{s['abis']}`",
            f"- binding status mentions: `{s['binding_status_mentions']}`",
            f"- declaration names ({len(s['declaration_names'])}): "
            + ", ".join(f"`{n}`" for n in s["declaration_names"][:60]),
            f"- declaring classes: `{s['declaring_classes']}`",
        ]
        for view, view_summary in jni["view_summaries"].items():
            lines.append(
                f"- view `{view}`: declarations "
                f"`{view_summary['declarations_census']}`, libraries "
                f"`{view_summary['native_libraries']}`")
    else:
        lines.append("- not obtained (see call index)")
    selection = report["selection"]
    lines += [
        "",
        "## Key classes",
        "",
        f"Selection source: {selection['source'] or 'none'}; "
        f"{selection['candidate_count']} candidates, "
        f"{len(selection['chosen'])} chosen.",
        "",
        "| class | score | members | methods | fields | native | "
        "referrers | inspect | trace |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for entry in report["classes"]:
        census = ((entry.get("inspect") or {}).get("members_census") or {})
        trace = entry.get("trace") or {}
        lines.append(
            f"| `{esc(entry['class_name'])}` | {entry['score']} "
            f"| {census.get('total', '-')} | {census.get('methods', '-')} "
            f"| {census.get('fields', '-')} | {census.get('native', '-')} "
            f"| {trace.get('unique_referrer_classes', '-')} "
            f"| {'ok' if entry.get('inspect_ok') else 'FAIL'} "
            f"| {'ok' if entry.get('trace_ok') else 'FAIL'} |")
    lines += [
        "",
        "## Methods (structural summaries)",
        "",
        f"{report['method_candidates_total']} pattern-matching candidates, "
        f"{len(report['methods'])} inspected. Bodies are summarised, "
        "never dumped.",
        "",
        "| method | pattern | body lines | called kinds | literal "
        "categories | ok |",
        "|---|---|---|---|---|---|",
    ]
    for method in report["methods"]:
        summary = method.get("summary") or {}
        literals = (summary.get("string_literals") or {}).get("categories")
        lines.append(
            f"| `{esc(method['class_name'])}.{esc(method['method_name'])}` "
            f"| {method['pattern']} | {summary.get('body_lines', '-')} "
            f"| {summary.get('called_method_kinds', '-')} "
            f"| `{literals or '-'}` "
            f"| {'ok' if method.get('ok') else 'FAIL'} |")
    lines += [
        "",
        "## Call index",
        "",
        "| # | tool | label | attempted | ok | seconds | evidence / error |",
        "|---|---|---|---|---|---|---|",
    ]
    for call in report["calls"]:
        detail = call.get("evidence_file") or call.get("error") \
            or call.get("reason") or ""
        lines.append(
            f"| {call['seq']} | `{call['tool']}` | `{esc(call['label'])}` "
            f"| {call['attempted']} | {call['ok']} "
            f"| {call.get('seconds', '-')} | {esc(str(detail)[:160])} |")
    if report["phase_skips"]:
        lines += ["", "## Phase skips (deadline)", ""]
        lines += [f"- {skip}" for skip in report["phase_skips"]]
    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--apk", required=True)
    ap.add_argument("--out-dir", default="out/deep")
    ap.add_argument("--jadx-dir", default=None,
                    help="jadx output dir; key classes picked from its "
                         "sources listing when present")
    ap.add_argument("--rea", default="rea",
                    help="rea executable (default: from PATH)")
    ap.add_argument("--package-query", default="app.cricfy")
    ap.add_argument("--init-timeout", type=int, default=30)
    ap.add_argument("--call-timeout", type=int, default=300)
    ap.add_argument("--deadline-seconds", type=int, default=1500,
                    help="overall budget; later phases skip to fit")
    ap.add_argument("--max-classes", type=int, default=12)
    ap.add_argument("--max-methods", type=int, default=8)
    ap.add_argument("--max-referrers", type=int, default=20)
    args = ap.parse_args(argv)

    started = time.time()
    try:
        report, out_dir, _evidence_dir, started = run(args)
    except Exception as exc:  # evidence script must never kill the leg
        out_dir = Path(args.out_dir)
        (out_dir / "rea-deep").mkdir(parents=True, exist_ok=True)
        report = {
            "apk": args.apk, "rea_deep_ok": False, "server_worked": None,
            "advertised_tools": [], "wanted_missing": list(WANTED_TOOLS),
            "deadline_seconds": args.deadline_seconds,
            "selection": {"source": None, "candidate_count": 0,
                          "candidates": [], "chosen": []},
            "jni": {"ok": False, "summary": None, "view_summaries": {}},
            "classes": [], "methods": [], "method_candidates_total": 0,
            "calls": [], "phase_skips": [],
            "error": f"unexpected: {exc!r}"[:2000],
        }
    elapsed = time.time() - started
    report["elapsed_seconds"] = round(elapsed, 2)
    attempted = [c for c in report["calls"] if c["attempted"]]
    report["coverage"] = {
        "calls_total": len(report["calls"]),
        "calls_attempted": len(attempted),
        "calls_ok": sum(1 for c in attempted if c["ok"]),
        "calls_failed": sum(1 for c in attempted if not c["ok"]),
        "calls_not_attempted": len(report["calls"]) - len(attempted),
        "classes_chosen": len(report["selection"]["chosen"]),
        "classes_inspected_ok": sum(
            1 for c in report["classes"] if c.get("inspect_ok")),
        "classes_traced_ok": sum(
            1 for c in report["classes"] if c.get("trace_ok")),
        "methods_inspected_ok": sum(
            1 for m in report["methods"] if m.get("ok")),
        "evidence_ids": sorted({
            eid for c in report["calls"] for eid in c.get("evidence_ids", [])}),
    }
    rm.write_json(out_dir / "deep3-rea.json", report)
    rm.write_evidence(out_dir / "deep3-rea.md", render_md(report, elapsed))
    print(
        f"rea_deep: rea_deep_ok={report['rea_deep_ok']} "
        f"server={report['server_worked']} "
        f"calls_ok={report['coverage']['calls_ok']}/"
        f"{report['coverage']['calls_attempted']} "
        f"classes={report['coverage']['classes_inspected_ok']}/"
        f"{report['coverage']['classes_chosen']} "
        f"methods={report['coverage']['methods_inspected_ok']} "
        f"error={report['error']}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
