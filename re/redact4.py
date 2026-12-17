#!/usr/bin/env python3
"""Shared redaction module for Cricfy RE round 4 (runtime + dynamic).

HARD BOUNDARY: architecture/behaviour shape only. No stream URLs, keys,
tokens, config values, or backend hostnames leave through this module.
URLs collapse to ``scheme://[host-redacted]`` unless the host is on the
well-known SDK allowlist below, in which case the host may stay (path
kept as first-segment pattern only, query always dropped). IPs, emails,
bare hostnames in known patterns, long hex (>= 32), long base64
(>= 40, opaque-looking), token/key/password/secret/auth assignments,
JWTs, UUIDs, TLS pins, ad-unit ids and Google app ids are all replaced
with ``{redacted-...}`` markers.

This is the round-4 successor of the redactors copied through
re/census.py -> re/deep.py -> re/deep3_sources.py. Differences from
deep3_sources.redact_text, per the round-4 spec:

  * the SDK host allowlist is exactly the round-4 list (googleapis.com,
    gstatic.com, google.com, firebaseio.com, mintegral.com,
    admaven.com, facebook.com, android.com, mux.dev) -- deep3 also
    allowed e.g. googlesyndication.com / mbridge.com / ad-maven.com;
    those are redacted here;
  * non-SDK URLs keep NO path segment at all (deep3 kept the first
    segment pattern); shape is scheme + [host-redacted] only;
  * long hex is redacted from 32 chars with no exactly-64 exception
    (census/deep3 kept 64-hex as SHA-256 evidence; here a digest must
    be truncated by the caller before it reaches output);
  * emails, bare hostnames, IPv6, Authorization/Cookie headers and
    Bearer values are covered (runtime logcat/hierarchy text needs
    them; static source scans did not);
  * redact_obj is a true recursive walk (dict keys included), not a
    JSON round-trip, so non-JSON values survive untouched;
  * residual_scan() re-scans already-redacted text and returns counts
    of anything that still looks like a URL / IP / long hex / JWT /
    email / token assignment / bare host / opaque base64. Callers
    MUST drop a sample stream (logcat samples, hierarchy texts) when
    the total is > 0 instead of emitting it.

API:
  redact_text(s, redact_uuid=True) -> str
  redact_obj(obj, redact_uuid=True) -> same shape, strings redacted
  residual_scan(text_or_obj) -> dict of counts incl. "total"
  is_sdk_host(host) -> bool
  redact_url(url) -> str

CLI: stdin -> stdout redacted. ``--check`` additionally writes the
residual counts as JSON to stderr and exits 3 when total > 0.
``--keep-uuid`` disables UUID redaction.

Stdlib only.
"""

import argparse
import json
import re
import sys
from urllib.parse import urlsplit

__all__ = [
    "SDK_HOST_SUFFIXES",
    "is_sdk_host",
    "redact_url",
    "redact_text",
    "redact_obj",
    "residual_scan",
]

# Well-known SDK / platform domains that may stay named. Suffix match:
# "www.googleapis.com" is allowed because it ends with ".googleapis.com".
SDK_HOST_SUFFIXES = (
    "googleapis.com",
    "gstatic.com",
    "google.com",
    "firebaseio.com",
    "mintegral.com",
    "admaven.com",
    "facebook.com",
    "android.com",
    "mux.dev",
)

# The app's own package name looks like a hostname (".tv" is a TLD) but
# is public identity evidence, not a backend host. Exact-match only.
KNOWN_PACKAGE_NAMES = frozenset({"app.cricfy.tv"})

# Reverse-DNS package prefixes: a dotted string starting with one of
# these is a class/package name, not a hostname.
_PACKAGE_PREFIXES = frozenset({
    "com", "org", "net", "io", "android", "androidx", "java", "javax",
    "kotlin", "defpackage", "dalvik", "sun", "jdk",
})

# --------------------------------------------------------------------------
# Patterns
# --------------------------------------------------------------------------

URL_RE = re.compile(
    r"\b(?:https?|rtsp|rtmps?|udp|ftp|wss?)://[^\s\"'<>\)\]\}]+")
# Protocol-relative //host/path, only where a value would start (after
# whitespace, quote, '=', ':' or '('), so comment/path text is untouched.
PROTO_REL_URL_RE = re.compile(
    r"(?<=[\s\"'=:(])//[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/[^\s\"'<>\)\]\}]*)?")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b")
UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
TLS_PIN_RE = re.compile(r"sha256/[A-Za-z0-9+/=]{20,}")
AD_UNIT_RE = re.compile(r"ca-app-pub-\d+[/~][\w-]+")
GOOGLE_APP_ID_RE = re.compile(r"\b1:\d+:android:[0-9a-fA-F]+\b")
IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")
IPV6_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b"
    r"|\b(?:[0-9a-fA-F]{1,4}:){1,6}:(?:[0-9a-fA-F]{1,4}:)*[0-9a-fA-F]{1,4}\b"
    r"|::(?:[0-9a-fA-F]{1,4}:){1,6}[0-9a-fA-F]{1,4}\b")
LONG_HEX_RE = re.compile(r"\b(?:0x)?[0-9a-fA-F]{32,}\b")
LONG_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{40,}={0,2}(?![A-Za-z0-9+/=_-])")
QUOTED_OPAQUE_RE = re.compile(r'"([A-Za-z0-9+/=_-]{32,})"')
BYTE_ARRAY_RE = re.compile(r"\{(\s*-?\d+\s*,){15,}\s*-?\d+\s*\}")

# Authorization / Cookie style headers: value is the rest of the token
# run (Bearer <token> is two tokens, cookie pairs are ';'-joined).
HEADER_RE = re.compile(
    r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie)"
    r"(\s*:\s*)\S+(?:[ \t]+\S+)?(?:;[ \t]*[^\s;]+=[^\s;]+)*")
BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}")

# key=value / key: value where the key name itself says "secret".
# Group 1 = key, group 2 = separator, group 3 = value.
ASSIGN_RE = re.compile(
    r"(?i)\b([A-Za-z0-9_.\-]*(?:token|secret|password|passwd|auth|"
    r"api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|"
    r"signature|session|cookie|credential|bearer)[A-Za-z0-9_.\-]*)"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s\"',;}\]]+)")
# Short generic key names: only redact when the value looks opaque, so
# settings shape like key=home / sig=none survives.
SHORT_ASSIGN_RE = re.compile(
    r"(?i)\b(key|sig|iv|salt|seed|pwd)(\s*[:=]\s*)"
    r"(\"[^\"]*\"|'[^']*'|[^\s\"',;}\]]+)")
# Keys that contain a sensitive substring but are shape evidence.
_ASSIGN_KEY_EXEMPT = frozenset({
    "author", "authority", "authorities", "authenticator",
    "authentication", "authorization",  # header form handled above
})

# host=/hostname:/domain= style assignments with a bare hostname value.
HOST_ASSIGN_RE = re.compile(
    r"(?i)\b(host|hostname|domain|server|endpoint|base[_-]?url|api[_-]?host)"
    r"(\s*[:=]\s*)([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?::\d+)?")

# Bare hostname: dotted labels ending in a known TLD. Package/class
# names are filtered out in _is_bare_host() below.
BARE_HOST_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|io|tv|co|xyz|top|site|online|live|stream|club|"
    r"info|biz|me|app|dev|eu|asia|cc|gg|sh|ai|su|onion|local|"
    r"internal|lan|in|bd|uk|us|de|nl|ru|cn|jp|au|ca|br|id|pk|ng|"
    r"tr|ir|ae|sa|kr|tw|hk|sg|my|th|vn|ph|lk|np|eg|za|ke|es|it|"
    r"fr|pl|se|no|fi|dk|be|ch|at|nz|ie|pt|gr|cz|hu|ro|ua|il|qa|"
    r"kw|om|jo|lb|uz|kz|az|cl|pe|ve|ec|gt|cu|do|mx|ar)\b")


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def is_sdk_host(host):
    if not host:
        return False
    host = host.lower().rstrip(".")
    return any(host == s or host.endswith("." + s) for s in SDK_HOST_SUFFIXES)


def _segment_pattern(seg):
    """First path segment shape (SDK URLs only), as in census.py."""
    if not seg:
        return ""
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,15}", seg) and not re.search(r"\d{4,}", seg):
        return seg
    return "{id}"


def redact_url(url):
    """scheme://[host-redacted], or scheme://sdk-host/<segment-pattern>."""
    try:
        parts = urlsplit(url.rstrip(".,;:!?\"'"))
    except ValueError:
        return "{redacted-url}"
    if not parts.hostname:
        return "{redacted-url}"
    if not is_sdk_host(parts.hostname):
        return f"{parts.scheme}://[host-redacted]"
    stripped = parts.path.strip("/")
    first = stripped.split("/", 1)[0] if stripped else ""
    pat = _segment_pattern(first)
    suffix = f"/{pat}" if pat else ""
    if stripped and "/" in stripped:
        suffix += "/..."
    return f"{parts.scheme}://{parts.hostname}{suffix}"


def _redact_proto_rel(match):
    text = match.group(0)
    host = text[2:].split("/", 1)[0].split(":", 1)[0]
    if is_sdk_host(host):
        return "//" + host
    return "//[host-redacted]"


def _is_bare_host(candidate):
    """True when a dotted string is a hostname we must redact."""
    low = candidate.lower()
    if low in KNOWN_PACKAGE_NAMES or is_sdk_host(low):
        return False
    labels = low.split(".")
    if labels[0] in _PACKAGE_PREFIXES:
        return False  # reverse-DNS package / class name
    # All-numeric labels are versions/IPs, handled elsewhere.
    if all(label.isdigit() for label in labels):
        return False
    return True


def _looks_opaque(s):
    """Long base64-ish token: mixed classes, or very long with digits."""
    if len(s) < 40:
        return False
    has_digit = any(c.isdigit() for c in s)
    has_upper = any(c.isupper() for c in s)
    has_lower = any(c.islower() for c in s)
    has_symbol = any(c in "+/=" for c in s)
    if has_digit and has_upper and has_lower:
        return True
    if has_symbol and has_digit and (has_upper or has_lower):
        return True
    return has_digit and len(s) >= 56


def _assign_sub(match):
    key, sep, value = match.group(1), match.group(2), match.group(3)
    if key.lower() in _ASSIGN_KEY_EXEMPT:
        return match.group(0)
    if value.strip("\"'").startswith("{redacted"):
        return match.group(0)
    return f"{key}{sep}{{redacted}}"


def _short_assign_sub(match):
    key, sep, value = match.group(1), match.group(2), match.group(3)
    inner = value.strip("\"'")
    opaque = len(inner) >= 12 and any(c.isdigit() for c in inner) \
        and any(c.isalpha() for c in inner)
    if not opaque:
        return match.group(0)
    return f"{key}{sep}{{redacted}}"


def _host_assign_sub(match):
    key, sep, host = match.group(1), match.group(2), match.group(3)
    if is_sdk_host(host) or host.lower() in KNOWN_PACKAGE_NAMES:
        return match.group(0)
    return f"{key}{sep}[host-redacted]"


def _ipv4_sub(match):
    if all(int(g) <= 255 for g in match.groups()):
        return "{ip}"
    return match.group(0)  # e.g. a 4-part version with big components


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------

def redact_text(text, redact_uuid=True):
    if not isinstance(text, str):
        text = str(text)
    text = URL_RE.sub(lambda m: redact_url(m.group(0)), text)
    text = PROTO_REL_URL_RE.sub(_redact_proto_rel, text)
    text = JWT_RE.sub("{redacted-jwt}", text)
    if redact_uuid:
        text = UUID_RE.sub("{redacted-uuid}", text)
    text = TLS_PIN_RE.sub("sha256/{redacted-pin}", text)
    text = AD_UNIT_RE.sub("ca-app-pub-{redacted}", text)
    text = GOOGLE_APP_ID_RE.sub("{redacted-google-app-id}", text)
    text = EMAIL_RE.sub("{redacted-email}", text)
    text = HEADER_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{{redacted}}", text)
    text = BEARER_RE.sub("Bearer {redacted}", text)
    text = ASSIGN_RE.sub(_assign_sub, text)
    text = SHORT_ASSIGN_RE.sub(_short_assign_sub, text)
    text = HOST_ASSIGN_RE.sub(_host_assign_sub, text)
    text = IPV4_RE.sub(_ipv4_sub, text)
    text = IPV6_RE.sub("{ip}", text)
    text = BARE_HOST_RE.sub(
        lambda m: "[host-redacted]" if _is_bare_host(m.group(0)) else m.group(0),
        text)
    text = LONG_HEX_RE.sub("{redacted-hex}", text)
    text = LONG_B64_RE.sub(
        lambda m: "{redacted-base64}" if _looks_opaque(m.group(0)) else m.group(0),
        text)

    def _quoted(match):
        inner = match.group(1)
        mixed = (any(c.isdigit() for c in inner)
                 and any(c.isupper() for c in inner)
                 and any(c.islower() for c in inner))
        return '"{redacted-opaque}"' if mixed else match.group(0)

    text = QUOTED_OPAQUE_RE.sub(_quoted, text)

    def _bytes(match):
        vals = [int(v) for v in re.findall(r"-?\d+", match.group(0))]
        # Long byte-range arrays are key/seed material shape; resource-id
        # arrays (large ints) are not.
        if vals and all(-128 <= v <= 255 for v in vals):
            return "{redacted-byte-array}"
        return match.group(0)

    return BYTE_ARRAY_RE.sub(_bytes, text)


def redact_obj(obj, redact_uuid=True, _depth=0):
    """Recursive redaction: dict keys and values, list/tuple items,
    strings. Numbers/bools/None pass through unchanged."""
    if _depth > 60:
        return "{redacted-deep}"
    if isinstance(obj, str):
        return redact_text(obj, redact_uuid=redact_uuid)
    if isinstance(obj, dict):
        return {
            (redact_text(k, redact_uuid=redact_uuid) if isinstance(k, str) else k):
                redact_obj(v, redact_uuid=redact_uuid, _depth=_depth + 1)
            for k, v in obj.items()
        }
    if isinstance(obj, (list, tuple)):
        return [redact_obj(v, redact_uuid=redact_uuid, _depth=_depth + 1)
                for v in obj]
    return obj


def residual_scan(text):
    """Count secret-shaped residue in (already redacted) text or obj.

    Returns {"url": n, "ip": n, "long_hex": n, "jwt": n, "email": n,
    "token_assignment": n, "bare_host": n, "long_base64": n,
    "total": n}. SDK-allowlisted hosts and our own {redacted...} /
    [host-redacted] markers do not count. Callers drop the sample
    stream when total > 0.
    """
    if not isinstance(text, str):
        text = json.dumps(text, ensure_ascii=False, default=str)

    url_count = 0
    for match in URL_RE.finditer(text):
        raw = match.group(0)
        if "[host-redacted" in raw:
            continue
        try:
            host = urlsplit(raw.rstrip(".,;:!?\"'")).hostname
        except ValueError:
            host = None
        if host and is_sdk_host(host):
            continue
        url_count += 1
    for match in PROTO_REL_URL_RE.finditer(text):
        host = match.group(0)[2:].split("/", 1)[0].split(":", 1)[0]
        if host != "[host-redacted]" and not is_sdk_host(host):
            url_count += 1

    ip_count = sum(
        1 for m in IPV4_RE.finditer(text)
        if all(int(g) <= 255 for g in m.groups()))
    ip_count += len(IPV6_RE.findall(text))

    token_count = 0
    for regex in (ASSIGN_RE, SHORT_ASSIGN_RE):
        for match in regex.finditer(text):
            if match.group(1).lower() in _ASSIGN_KEY_EXEMPT:
                continue
            value = match.group(3).strip("\"'")
            if value.startswith("{redacted"):
                continue
            if regex is SHORT_ASSIGN_RE:
                opaque = len(value) >= 12 and any(c.isdigit() for c in value) \
                    and any(c.isalpha() for c in value)
                if not opaque:
                    continue
            token_count += 1

    counts = {
        "url": url_count,
        "ip": ip_count,
        "long_hex": len(LONG_HEX_RE.findall(text)),
        "jwt": len(JWT_RE.findall(text)),
        "email": len(EMAIL_RE.findall(text)),
        "token_assignment": token_count,
        "bare_host": sum(1 for m in BARE_HOST_RE.finditer(text)
                         if _is_bare_host(m.group(0))),
        "long_base64": sum(1 for m in LONG_B64_RE.finditer(text)
                           if _looks_opaque(m.group(0))),
    }
    counts["total"] = sum(counts.values())
    return counts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="write residual counts JSON to stderr; "
                             "exit 3 when total > 0")
    parser.add_argument("--keep-uuid", action="store_true",
                        help="do not redact UUIDs")
    args = parser.parse_args(argv)
    raw = sys.stdin.buffer.read().decode("utf-8", errors="replace")
    redacted = redact_text(raw, redact_uuid=not args.keep_uuid)
    sys.stdout.write(redacted)
    if args.check:
        counts = residual_scan(redacted)
        print(json.dumps(counts), file=sys.stderr)
        return 3 if counts["total"] > 0 else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
