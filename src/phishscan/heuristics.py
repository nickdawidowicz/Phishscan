"""Offline URL heuristics. No network, fully deterministic."""
from __future__ import annotations

import difflib
import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

BRANDS = {
    "paypal", "apple", "google", "microsoft", "amazon", "netflix", "facebook",
    "instagram", "allegro", "inpost", "dhl", "mbank", "santander", "revolut",
    "binance", "coinbase", "olx", "blik", "pkobp", "orlen", "poczta", "dpd",
    "whatsapp", "telegram", "steam", "discord", "linkedin", "dropbox",
}
SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "click", "link", "work", "support", "country",
    "gq", "tk", "ml", "cf", "ga", "buzz", "rest", "cam", "icu", "monster",
}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc",
}
KEYWORDS = {
    "login", "signin", "verify", "secure", "account", "update", "confirm",
    "wallet", "password", "billing", "suspend", "unlock", "payment",
    "doplata", "dopłata", "weryfikacja", "paczka",
}
TWO_PART_SLDS = {"co.uk", "com.pl", "org.uk", "com.au", "co.jp", "com.br", "net.pl"}
HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t"})


@dataclass
class Finding:
    code: str
    weight: int
    detail: str


def registered_domain(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_PART_SLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def normalize(url: str) -> str:
    url = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def analyze_url(url: str) -> list[Finding]:
    out: list[Finding] = []
    url = normalize(url)
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        return [Finding("no_host", 60, "URL has no valid host")]

    if parts.scheme not in ("http", "https"):
        out.append(Finding("odd_scheme", 40, f"scheme {parts.scheme!r}"))
    if parts.scheme == "http":
        out.append(Finding("no_https", 10, "no TLS"))
    if "@" in parts.netloc:
        out.append(Finding("userinfo", 35, "'@' in URL hides the real host"))

    try:
        ipaddress.ip_address(host)
        out.append(Finding("ip_host", 35, "host is a raw IP address"))
        return out
    except ValueError:
        pass

    labels = host.split(".")
    tld = labels[-1]
    reg = registered_domain(host)
    reg_label = reg.split(".")[0]

    if any(l.startswith("xn--") for l in labels):
        out.append(Finding("punycode", 30, "internationalised domain (possible homoglyph)"))
    if tld in SUSPICIOUS_TLDS:
        out.append(Finding("risky_tld", 15, f".{tld} is frequently abused"))
    if host in SHORTENERS or reg in SHORTENERS:
        out.append(Finding("shortener", 20, "URL shortener hides destination"))
    if len(labels) - len(reg.split(".")) >= 3:
        out.append(Finding("many_subdomains", 15, "deep subdomain nesting"))
    if len(url) > 120:
        out.append(Finding("long_url", 8, f"{len(url)} chars"))
    if reg_label.count("-") >= 2:
        out.append(Finding("hyphens", 12, "many hyphens in domain"))
    if re.search(r"\d{4,}", reg_label):
        out.append(Finding("digits", 8, "long digit run in domain"))

    haystack = (host + parts.path).lower()
    hits = sorted(k for k in KEYWORDS if k in haystack)
    if hits:
        out.append(Finding("keywords", min(5 * len(hits), 15), "keywords: " + ", ".join(hits)))

    # brand impersonation
    tokens = set(re.split(r"[.\-_]", host)) | {reg_label}
    for brand in BRANDS:
        if reg_label == brand:
            continue  # brand's own label (note: TLD is not verified)
        if any(t == brand for t in tokens) or (len(brand) >= 5 and brand in host):
            out.append(Finding("brand_in_host", 40, f"'{brand}' appears but registered domain is {reg}"))
            break
        deob = reg_label.translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w")
        if deob == brand or (len(brand) >= 5 and difflib.SequenceMatcher(None, reg_label, brand).ratio() >= 0.85):
            out.append(Finding("typosquat", 45, f"{reg_label!r} looks like {brand!r}"))
            break
    return out


def score(findings: list[Finding]) -> int:
    return min(100, sum(f.weight for f in findings))


def verdict_from_score(s: int) -> str:
    return "PHISHING" if s >= 60 else "SUSPICIOUS" if s >= 25 else "SAFE"
