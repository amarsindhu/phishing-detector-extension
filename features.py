"""Turn a URL into numbers a machine-learning model can learn from.

IMPORTANT: extension/features.js is a line-by-line port of this file.
If you change a feature here, change it there too (tests/test_parity.py checks they agree).
"""
import math
import re
from urllib.parse import urlparse

from detector import (
    KNOWN_BRANDS, LEET_MAP, RISKY_TLDS, SHORTENER_DOMAINS, SUSPICIOUS_KEYWORDS,
    _is_ip_address, _matches_official_domain, _normalize_url,
)

SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


def _entropy(text: str) -> float:
    """Randomness of a string. Random-looking domains score higher."""
    if not text:
        return 0.0
    counts = {c: text.count(c) for c in set(text)}
    return -sum((n / len(text)) * math.log2(n / len(text)) for n in counts.values())


def _has_port(parsed) -> bool:
    try:
        return parsed.port is not None
    except ValueError:  # e.g. "http://site.com:abc/"
        return True


def _compute(raw_url: str) -> dict:
    url = _normalize_url(str(raw_url))
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().strip(".")
    path_query = f"{parsed.path}?{parsed.query}".lower()
    de_leeted = host.translate(LEET_MAP)
    # Lengths are measured WITHOUT the "https://" part: datasets often leave it off,
    # but a browser always includes it, so measuring it would make the two disagree.
    schemeless = SCHEME_RE.sub("", url, count=1)

    brand_fake = any(
        (b in host or b in de_leeted) and not _matches_official_domain(host, official)
        for b, official in KNOWN_BRANDS.items()
    )

    return {
        "url_length": len(schemeless),
        "host_length": len(host),
        "path_length": len(parsed.path),
        "num_dots": host.count("."),
        "num_hyphens": host.count("-"),
        "num_digits_host": sum(c.isdigit() for c in host),
        "digit_ratio_host": sum(c.isdigit() for c in host) / max(1, len(host)),
        "num_subdomains": max(0, host.count(".") - 1),
        "num_params": parsed.query.count("&") + (1 if parsed.query else 0),
        "num_slashes": parsed.path.count("/"),
        "host_entropy": _entropy(host),
        "is_ip": int(_is_ip_address(host)),
        "has_at": int("@" in parsed.netloc),
        "has_port": int(_has_port(parsed)),
        "is_shortener": int(host in SHORTENER_DOMAINS),
        "risky_tld": int(any(host.endswith(t) for t in RISKY_TLDS)),
        "num_keywords": sum(kw in host or kw in path_query for kw in SUSPICIOUS_KEYWORDS),
        "brand_impersonation": int(brand_fake),
        "double_slash_in_path": int("//" in parsed.path),
    }


def extract_features(raw_url: str) -> dict:
    """Never crashes: real datasets contain broken URLs."""
    raw = str(raw_url)
    for attempt, candidate in enumerate([raw, raw.replace("[", "").replace("]", "")]):
        try:
            feats = _compute(candidate)
            feats["is_malformed"] = int(attempt > 0)
            return feats
        except ValueError:
            continue
    feats = _compute("http://invalid.invalid")  # last resort: neutral values
    feats["is_malformed"] = 1
    return feats
