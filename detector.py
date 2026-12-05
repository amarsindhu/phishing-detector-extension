import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlparse

try:
    import whois
except ImportError:
    whois = None

RISKY_TLDS = {
    ".xyz", ".top", ".club", ".online", ".site", ".win", ".vip",
    ".icu", ".buzz", ".gq", ".tk", ".ml", ".cf", ".ga", ".click", ".link"
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy"
}

SUSPICIOUS_KEYWORDS = {
    "login", "signin", "verify", "verification", "update", "secure",
    "account", "banking", "confirm", "claim", "bonus", "prize",
    "reward", "otp", "wallet", "support", "alert", "suspended"
}

KNOWN_BRANDS = {
    "telenor": ["telenor.com.pk", "telenor.com"],
    "jazz": ["jazz.com.pk", "jazzcash.com.pk"],
    "easypaisa": ["easypaisa.com.pk"],
    "hbl": ["hbl.com", "hblpak.com"],
    "meezan": ["meezanbank.com"],
    "ubl": ["ubldigital.com"],
    "nayapay": ["nayapay.com"],
    "sadapay": ["sadapay.pk"],
    "google": ["google.com", "google.com.pk"],
    "facebook": ["facebook.com", "fb.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com"],
    "microsoft": ["microsoft.com", "live.com", "office.com"],
    "apple": ["apple.com", "icloud.com"],
    "paypal": ["paypal.com"],
    "netflix": ["netflix.com"],
    "amazon": ["amazon.com"],
}

LEET_MAP = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s",
})


@dataclass
class DetectionResult:
    url: str
    domain: str
    score: int
    verdict: str
    reasons: list[str] = field(default_factory=list)
    domain_age_days: int | None = None


def _normalize_url(raw_url: str) -> str:
    cleaned = raw_url.strip()
    if not cleaned:
        return ""
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned):
        cleaned = "http://" + cleaned
    return cleaned


def _is_ip_address(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _matches_official_domain(hostname: str, official_domains: list[str]) -> bool:
    for official in official_domains:
        if hostname == official or hostname.endswith("." + official):
            return True
    return False


def _check_domain_age_days(domain: str) -> int | None:
    if whois is None:
        return None
    try:
        info = whois.whois(domain)
        creation = info.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if isinstance(creation, datetime):
            if creation.tzinfo is None:
                creation = creation.replace(tzinfo=timezone.utc)
            return max(0, (datetime.now(timezone.utc) - creation).days)
    except Exception:
        return None
    return None


def analyze_url(
    raw_url: str,
    has_password_field: bool = False,
    check_domain_age: bool = False,
) -> DetectionResult:
    normalized = _normalize_url(raw_url)
    parsed = urlparse(normalized)
    hostname = (parsed.hostname or "").lower().strip(".")
    full_path = f"{parsed.path}?{parsed.query}".lower()

    if not hostname:
        return DetectionResult(
            url=raw_url,
            domain="Invalid link",
            score=0,
            verdict="Suspicious",
            reasons=["Could not read a valid website address from this input"],
        )

    score = 0
    reasons: list[str] = []

    if _is_ip_address(hostname):
        score += 45
        reasons.append("Uses a raw IP address instead of a real website name")

    if hostname in SHORTENER_DOMAINS:
        score += 35
        reasons.append("Shortened link hides the real destination website")

    de_leeted_host = hostname.translate(LEET_MAP)
    impersonated_brand = None
    for brand, official_list in KNOWN_BRANDS.items():
        if _matches_official_domain(hostname, official_list):
            impersonated_brand = None
            break
        if brand in hostname or brand in de_leeted_host:
            impersonated_brand = brand
            break

    if impersonated_brand:
        score += 50
        reasons.append(f"Imitates {impersonated_brand} but is not official")

    for tld in RISKY_TLDS:
        if hostname.endswith(tld):
            score += 25
            reasons.append(f"Risky domain ending ({tld})")
            break

    if has_password_field:
        is_known_safe = any(
            _matches_official_domain(hostname, official_list)
            for official_list in KNOWN_BRANDS.values()
        )
        if not is_known_safe:
            score += 25
            reasons.append("Asks for a password on this page")

    if "@" in parsed.netloc:
        score += 40
        reasons.append("Contains an '@' symbol used to disguise the real address")

    if not _is_ip_address(hostname) and hostname.count(".") >= 3:
        score += 15
        reasons.append("Unusually long chain of subdomains")

    if hostname.count("-") >= 2:
        score += 15
        reasons.append("Uses multiple hyphens often seen in lookalike links")

    matched_kw = [kw for kw in SUSPICIOUS_KEYWORDS if kw in hostname or kw in full_path]
    if matched_kw:
        score += min(20, len(matched_kw) * 10)
        reasons.append(f"Contains urgent or login wording ({', '.join(matched_kw[:2])})")

    if parsed.scheme == "http" and (matched_kw or has_password_field or impersonated_brand):
        score += 15
        reasons.append("Uses insecure HTTP instead of encrypted HTTPS")

    age_days: int | None = None
    if check_domain_age and not _is_ip_address(hostname):
        age_days = _check_domain_age_days(hostname)
        if age_days is not None and age_days < 30:
            score += 30
            reasons.append(f"Newly registered domain ({age_days} days old)")

    score = min(100, score)

    if score >= 60:
        verdict = "Likely phishing"
    elif score >= 25:
        verdict = "Suspicious"
    else:
        verdict = "Looks OK"
        if not reasons:
            reasons.append("No common phishing signs found in this link")

    return DetectionResult(
        url=raw_url,
        domain=hostname,
        score=score,
        verdict=verdict,
        reasons=reasons,
        domain_age_days=age_days,
    )
