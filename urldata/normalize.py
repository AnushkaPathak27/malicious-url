"""URL normalization + privacy sanitizing.

Two deliberate choices (see README "Design decisions"):
1. Dedup key = sha256 of the *normalized* URL, so http://A.com/x#frag and http://a.com/x collapse.
2. For live data, query-string VALUES are replaced with '~' before storing, because
   user-submitted URLs can carry tokens/emails/session IDs. Features (e.g. query length)
   are computed from the raw URL first, so little signal is lost.
"""
import hashlib
import re
from urllib.parse import parse_qsl, urlsplit, urlunsplit

_SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://")
DEFAULT_PORTS = {"http": 80, "https": 443}
MAX_LEN = 2048  # reject absurdly long inputs (cheap abuse protection)


def has_scheme(u: str) -> bool:
    return bool(_SCHEME.match(u))


def _sanitize_query(q: str) -> str:
    if not q:
        return ""
    pairs = parse_qsl(q, keep_blank_values=True)
    if not pairs:
        return "~"
    return "&".join(f"{k}=~" for k, _ in pairs)


def normalize(raw, sanitize_query: bool = False):
    """Return {"url", "host", "hash"} or None if the URL is unusable."""
    if not isinstance(raw, str):
        return None
    raw = raw.strip()
    if not raw or len(raw) > MAX_LEN or any(c.isspace() for c in raw):
        return None
    s = raw if has_scheme(raw) else "http://" + raw
    try:
        p = urlsplit(s)
        host = p.hostname
        port = p.port
    except ValueError:
        return None
    if not host:
        return None
    host = host.lower().rstrip(".")
    scheme = p.scheme.lower()
    netloc = f"[{host}]" if ":" in host else host
    if port and DEFAULT_PORTS.get(scheme) != port:
        netloc += f":{port}"
    # userinfo (user:pass@) is dropped from the stored URL for privacy;
    # its presence is still captured as the has_at feature.
    path = p.path or "/"
    query = _sanitize_query(p.query) if sanitize_query else p.query
    url = urlunsplit((scheme, netloc, path, query, ""))
    h = hashlib.sha256(url.encode("utf-8", "replace")).hexdigest()
    return {"url": url, "host": host, "hash": h}
