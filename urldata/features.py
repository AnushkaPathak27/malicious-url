"""Lexical features computed from the RAW url (before query sanitizing)."""
import ipaddress
import math
from collections import Counter
from urllib.parse import urlsplit

from .normalize import has_scheme

KEYWORDS = ("login", "signin", "verify", "secure", "account", "update", "bank",
            "paypal", "confirm", "password", "webscr", "wallet", "free", "bonus")


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def extract(raw: str) -> dict:
    raw = raw.strip()
    had = has_scheme(raw)
    p = urlsplit(raw if had else "http://" + raw)
    host = p.hostname or ""
    path, query = p.path or "", p.query or ""
    try:
        ipaddress.ip_address(host)
        is_ip = 1
    except ValueError:
        is_ip = 0
    low = raw.lower()
    alnum = sum(c.isalnum() for c in raw)
    n_digits = sum(c.isdigit() for c in raw)
    return {
        "had_scheme": int(had),            # Kaggle URLs often lack a scheme: keep this signal explicit
        "is_https": int(p.scheme == "https"),
        "url_len": len(raw),
        "host_len": len(host),
        "path_len": len(path),
        "query_len": len(query),
        "n_dots": raw.count("."),
        "n_hyphens": raw.count("-"),
        "n_underscores": raw.count("_"),
        "n_digits": n_digits,
        "digit_ratio": round(n_digits / len(raw), 4) if raw else 0.0,
        "n_special": len(raw) - alnum - raw.count(".") - raw.count("-") - raw.count("_") - raw.count("/"),
        "has_at": int("@" in p.netloc),
        "has_ip_host": is_ip,
        "has_port": int(p.port is not None) if _safe_port(p) else 0,
        "n_subdomains": 0 if is_ip else max(0, host.count(".") - 1),  # crude: ignores co.uk-style TLDs
        "host_hyphens": host.count("-"),
        "host_digits": sum(c.isdigit() for c in host),
        "path_depth": len([s for s in path.split("/") if s]),
        "n_params": len([q for q in query.split("&") if q]),
        "entropy": round(_entropy(raw), 4),
        "kw_count": sum(low.count(k) for k in KEYWORDS),
        "double_slash_in_path": int("//" in path),
    }


def _safe_port(p) -> bool:
    try:
        p.port
        return True
    except ValueError:
        return False


def tld_of(host: str) -> str:
    return host.rsplit(".", 1)[-1] if "." in host else ""
