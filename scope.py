"""Scope allowlist - the hard boundary on what may be scanned. Fail closed.

Use the URL safe_target() RETURNS, never the raw input. Scanners expand things a
URL parser does not (nuclei -u splits on commas and expands CIDR ranges), so a
string can look in scope and still reach other hosts. Rebuilding the URL from
strictly parsed parts means the scanner sees exactly what was checked.
"""
import re
from pathlib import Path

# scheme, host, port, path. No commas, backslashes, '@' or whitespace anywhere.
# ponytail: no IPv6 literals; add them here if you ever need to test one.
_TARGET = re.compile(
    r"(?:(https?)://)?([a-z0-9.-]+)(:\d{1,5})?(/(?:(?![,\\@])[!-~])*)?",
    re.IGNORECASE | re.ASCII,
)


def safe_target(target, allow) -> str | None:
    """Canonical URL if the target's host is authorized, else None.

    An allow entry covers itself and its subdomains, on label boundaries:
    'example.com' covers 'a.example.com', not 'evilexample.com'.
    """
    m = _TARGET.fullmatch(target.strip()) if isinstance(target, str) else None
    if not m:
        return None
    scheme, host, port, path = m.groups()
    if path and not scheme:  # '10.0.0.5/24' is a range, not a URL
        return None
    host = host.lower().rstrip(".")
    for entry in allow:
        a = entry.lower().rstrip(".")
        if a and (host == a or host.endswith("." + a)):
            return f"{(scheme or 'http').lower()}://{host}{port or ''}{path or ''}"
    return None


def load_allowlist(path) -> list[str]:
    """Hosts from the scope file. A missing file means nothing is in scope."""
    p = Path(path)
    if not p.exists():
        return []
    lines = (s.strip() for s in p.read_text(encoding="utf-8-sig").splitlines())
    return [s for s in lines if s and not s.startswith("#")]
