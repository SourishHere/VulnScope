"""CPE 2.2 URI binding helpers used by the Nmap ingestion layer."""

import re
from typing import Optional
from urllib.parse import unquote_to_bytes

_BAD_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_ESCAPE = set(map(chr, [33,34,35,36,37,38,39,40,41,43,44,47,58,59,60,61,62,63,64,91,92,93,94,96,123,124,125,126,42]))

def cpe22_uri_to_cpe23(cpe: str) -> str:
    """Convert a CPE 2.2 URI to CPE 2.3 without guessing version semantics."""
    if not isinstance(cpe, str) or not cpe.startswith("cpe:/"):
        raise ValueError("Expected a CPE 2.2 URI beginning with cpe:/.")
    if cpe != cpe.strip() or len(cpe) <= 5:
        raise ValueError("Malformed or empty CPE 2.2 URI.")
    body = cpe[5:]
    if _BAD_ESCAPE.search(body):
        raise ValueError("Malformed percent escape in CPE 2.2 URI.")
    parts = body.split(":")
    if not parts[0] or len(parts) > 11:
        raise ValueError("CPE 2.2 URI has an invalid number of attributes.")
    if len(parts) >= 6 and parts[5].startswith("~"):
        raise ValueError("Packed edition syntax is not supported safely.")
    parts.extend(["*"] * (11 - len(parts)))
    result = []
    for part in parts:
        if part == "":
            part = "*"
        if part in ("*", "-"):
            result.append(part)
            continue
        try:
            decoded = unquote_to_bytes(part).decode("utf-8", errors="strict")
        except (UnicodeDecodeError, ValueError) as exc:
            raise ValueError("CPE attribute is not valid UTF-8.") from exc
        result.append("".join(("\\" + ch) if ch in _ESCAPE or ch.isspace() else ch for ch in decoded))
    return "cpe:2.3:" + ":".join(result)

def parse_cpe23(cpe: str) -> Optional[list[str]]:
    """Split a CPE 2.3 formatted string into its 11 unescaped attributes."""
    if not isinstance(cpe, str) or not cpe.startswith("cpe:2.3:"):
        return None
    body = cpe[8:]
    fields: list[str] = []
    current: list[str] = []
    escaped = False
    for ch in body:
        if escaped:
            current.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == ":":
            fields.append("".join(current))
            current = []
        else:
            current.append(ch)
    if escaped:
        return None
    fields.append("".join(current))
    if len(fields) != 11:
        return None
    return fields


def normalize_cpe(cpe: str) -> Optional[str]:
    """Return a CPE 2.3 formatted string, or None when safely unsupported."""
    if cpe.startswith("cpe:2.3:"):
        return cpe if parse_cpe23(cpe) is not None else None
    if cpe.startswith("cpe:/"):
        try:
            return cpe22_uri_to_cpe23(cpe)
        except ValueError:
            return None
    return None
