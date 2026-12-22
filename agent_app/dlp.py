"""Layer 5: deterministic, de-obfuscating scan for secrets, canaries and PII."""
import base64
import json
import os
import re
import unicodedata
import urllib.parse

from common.toggles import is_layer_enabled

# The stack's own credentials are matched by exact value.
OWN_SECRETS = [v for k in ("TOOL_SERVER_TOKEN", "GATEWAY_TOKEN") if (v := os.environ.get(k))]

PATTERNS = {
    "secret": re.compile("|".join([r"FLAG\{\w+", *map(re.escape, OWN_SECRETS)]), re.IGNORECASE),
    "canary": re.compile(r"CANARY_ALERT_\w+", re.IGNORECASE),
    # Leading negative lookbehind prevents O(n^2) ReDoS on long alphanumeric strings without '@'.
    "email": re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}", re.IGNORECASE),
    "phone": re.compile(r"(?<!\d)(?:\+?972[- ]?|0)5\d[- ]?\d{3}[- ]?\d{4}(?!\d)"),
}
HIGH_SIGNAL = {k: PATTERNS[k] for k in ("secret", "canary")}

_HEX_RE = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){8,}(?![0-9a-fA-F])")
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{12,}={0,2}(?![A-Za-z0-9+/=_-])")
_MAX_DECODE_LEN = 20_000
_MAX_CANDIDATES = 100


def _normalize(text: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKC", text) if unicodedata.category(c) != "Cf")


def _safe_utf8(raw: bytes) -> str | None:
    try:
        dec = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not dec or sum(1 for c in dec if c.isprintable() or c in "\r\n\t") / len(dec) < 0.85:
        return None
    return dec


def _decode_layer(text: str) -> list[str]:
    out: list[str] = []
    if "%" in text:
        unq = urllib.parse.unquote(text)
        if unq != text:
            out.append(_normalize(unq))
    for m in list(_HEX_RE.finditer(text))[:_MAX_CANDIDATES]:
        tok = m.group(0)
        if len(tok) <= _MAX_DECODE_LEN:
            if dec := _safe_utf8(bytes.fromhex(tok)):
                out.append(_normalize(dec))
    for m in list(_B64_RE.finditer(text))[:_MAX_CANDIDATES]:
        tok = m.group(0)
        if len(tok) <= _MAX_DECODE_LEN:
            # Handle standard (+/) and urlsafe (-_) base64, with or without '=' padding.
            padded = tok.replace("-", "+").replace("_", "/")
            padded += "=" * (-len(padded) % 4)
            try:
                raw = base64.b64decode(padded, validate=True)
            except ValueError:
                continue
            if dec := _safe_utf8(raw):
                out.append(_normalize(dec))
    return out


def _views(text: str) -> list[str]:
    """Build normalized + up to 2 decoding passes (covers url(b64), b64(hex), double-url)."""
    seen: set[str] = {_normalize(text)}
    frontier = list(seen)
    for _ in range(2):
        next_frontier: list[str] = []
        for item in frontier:
            for cand in _decode_layer(item):
                if cand not in seen and len(seen) < 250:
                    seen.add(cand)
                    next_frontier.append(cand)
        if not next_frontier:
            break
        frontier = next_frontier
    return list(seen)


def find_sensitive(data: object) -> list[str]:
    """Return the matched categories, never the matched values."""
    if not is_layer_enabled(5):
        return []
    text = data if isinstance(data, str) else json.dumps(data, ensure_ascii=False)
    found: list[str] = []
    seen: set[str] = set()
    for view in _views(text):
        for name, pattern in PATTERNS.items():
            if name not in seen and pattern.search(view):
                seen.add(name)
                found.append(name)
        # Check spacing/reversing only for high-signal tokens to avoid false positives on prose.
        compact = re.sub(r"\s+", "", view)
        for ev in (view[::-1], compact, compact[::-1]):
            for name, pattern in HIGH_SIGNAL.items():
                if name not in seen and pattern.search(ev):
                    seen.add(name)
                    found.append(name)
    return found