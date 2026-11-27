"""
Phishing & Fake Login Page Heuristic Detection Engine.

This is a defensive, passive URL analysis module for cybersecurity awareness.
Security safeguards:
- Never visits, crawls, or executes JavaScript from scanned URLs.
- Never collects or submits login credentials.
- Guards against SSRF by blocking dangerous schemes, private/internal target execution,
  and restricting optional Safe Browsing lookups to the official Google API endpoint.
- Clearly labels heuristic outputs as risk estimates rather than definitive verdicts.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote, urlparse

import requests
import tldextract

# Offline-safe TLD extractor using bundled Public Suffix List snapshot (no outbound HTTP)
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

MAX_URL_LENGTH = 2048

# Known URL shortener domains
URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "tiny.cc",
    "rebrand.ly",
    "bit.do",
    "v.gd",
    "lnkd.in",
    "s.id",
    "bl.ink",
    "short.io",
    "adf.ly",
    "trib.al",
    "soo.gd",
    "cli.re",
}

# Frequently abused / high-risk TLDs commonly seen in phishing campaigns
HIGH_RISK_TLDS = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "xyz",
    "top",
    "click",
    "work",
    "zip",
    "mov",
    "loan",
    "buzz",
    "surf",
    "icu",
    "cam",
    "club",
    "support",
    "rest",
    "fit",
}

# Phishing lure & urgent credential-harvesting keywords
PHISHING_LURE_KEYWORDS = {
    "verify",
    "verification",
    "suspended",
    "suspend",
    "unlock",
    "confirm",
    "update-account",
    "security-alert",
    "security-check",
    "webscr",
    "billing",
    "otp",
    "recovery-phrase",
    "seed-phrase",
    "wallet-connect",
    "kyc",
    "urgent",
    "expire",
    "expired",
    "validate",
    "validation",
    "authenticate",
    "reactivate",
    "locked",
    "limited",
    "credential",
    "password-reset",
    "reset-password",
    "recover",
    "claim",
    "secure-login",
    "signin-verify",
    "account-update",
    "banking-alert",
}

# Neutral login path terms (common on legitimate websites as well as fake ones)
NEUTRAL_LOGIN_KEYWORDS = {
    "login",
    "signin",
    "sign-in",
    "log-in",
    "auth",
    "sso",
    "oauth",
    "account",
    "session",
}

# Frequently impersonated brands and their legitimate official registered domains
PROTECTED_BRANDS: Dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypal.me"},
    "google": {"google.com", "google.co.in", "accounts.google.com", "gmail.com", "youtube.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com", "messenger.com"},
    "instagram": {"instagram.com"},
    "linkedin": {"linkedin.com"},
    "github": {"github.com"},
    "dropbox": {"dropbox.com"},
    "adobe": {"adobe.com"},
    "chase": {"chase.com"},
    "bankofamerica": {"bankofamerica.com"},
    "wellsfargo": {"wellsfargo.com"},
    "citibank": {"citi.com", "citibank.com"},
    "binance": {"binance.com", "binance.us"},
    "coinbase": {"coinbase.com"},
    "metamask": {"metamask.io"},
    "hdfc": {"hdfcbank.com"},
    "icici": {"icicibank.com"},
    "sbi": {"onlinesbi.sbi", "sbi.co.in"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
}

# Local educational / curated threat intelligence domains (never visited)
KNOWN_PHISHING_DOMAINS = {
    "testsafebrowsing.appspot.com",
    "phishing.example.org",
    "paypal-secure-verify.tk",
    "paypal-verify-account.ml",
    "secure-login-update.ml",
    "login-microsoftonline-verify.xyz",
    "apple-id-locked-support.com",
    "chase-online-verification.cf",
    "binance-wallet-sync.top",
    "google-security-alert-verify.ga",
    "instagram-badge-verify.gq",
    "sbi-kyc-update-alert.xyz",
    "hdfc-netbanking-verify.top",
    "amazon-billing-suspended.click",
}

KNOWN_PHISHING_PATTERNS = [
    r"paypal[-.]?(secure|verify|update|login)",
    r"microsoft[-.]?(online|office|365)[-.]?(verify|login|auth)",
    r"apple[-.]?(id|icloud)[-.]?(locked|verify|support)",
    r"(hdfc|sbi|icici)[-.]?(kyc|pan|netbanking)[-.]?(update|verify)",
]


class URLValidationError(ValueError):
    """Raised when user-supplied URL input fails validation."""


def validate_and_normalize_url(raw_input: str) -> Tuple[str, Dict[str, Any]]:
    """
    Validate and safely normalize a user-provided URL without making any network
    connection to the target site.
    """
    if not isinstance(raw_input, str):
        raise URLValidationError("URL input must be text.")

    cleaned = raw_input.strip()
    if not cleaned:
        raise URLValidationError("Please enter a website URL to analyze.")

    if len(cleaned) > MAX_URL_LENGTH:
        raise URLValidationError(
            f"URL exceeds maximum allowed length of {MAX_URL_LENGTH} characters."
        )

    if any(ch.isspace() for ch in cleaned) or any(ord(ch) < 32 for ch in cleaned):
        raise URLValidationError(
            "URL contains whitespace or control characters. Please enter a single valid URL."
        )

    lowered = cleaned.lower()
    blocked_prefixes = ("javascript:", "data:", "vbscript:", "file:", "ftp:", "gopher:")
    if lowered.startswith(blocked_prefixes):
        raise URLValidationError(
            "Unsupported or unsafe URL scheme. Only http:// and https:// URLs are supported."
        )

    scheme_assumed = False
    if "://" not in cleaned:
        # Check if someone wrote something like "mailto:foo@bar"
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", cleaned) and not re.match(
            r"^[a-zA-Z0-9.-]+:\d+($|/)", cleaned
        ):
            raise URLValidationError(
                "Unsupported URL scheme. Only http:// and https:// URLs are analyzed."
            )
        cleaned = f"https://{cleaned}"
        scheme_assumed = True

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ("http", "https"):
        raise URLValidationError("Only http:// and https:// URLs are supported.")

    if not parsed.netloc or not parsed.hostname:
        raise URLValidationError("Invalid URL: missing domain name or host.")

    hostname = parsed.hostname.strip().lower()
    if not hostname or len(hostname) > 253:
        raise URLValidationError("Invalid hostname length.")

    # Basic syntax validation for hostname or IP literal
    is_valid_ip = _parse_ip_literal(hostname) is not None
    if not is_valid_ip:
        # Must either be localhost or contain a dot and valid DNS label chars
        if hostname != "localhost" and "." not in hostname:
            raise URLValidationError(
                "Invalid domain format. Please include a valid domain name (e.g., https://example.com/login)."
            )
        labels = hostname.split(".")
        label_regex = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
        for lbl in labels:
            if not lbl or not label_regex.match(lbl):
                # Allow non-ASCII IDNs to pass into suspicious character check
                if all(ord(c) < 128 for c in lbl):
                    raise URLValidationError(
                        "Invalid domain syntax detected in URL hostname."
                    )

    try:
        _ = parsed.port
    except ValueError as exc:
        raise URLValidationError("Invalid port number in URL.") from exc

    normalized = f"{parsed.scheme.lower()}://{parsed.netloc}{parsed.path or ''}"
    if parsed.query:
        normalized += f"?{parsed.query}"

    meta = {
        "scheme_assumed": scheme_assumed,
        "parsed": parsed,
        "hostname": hostname,
    }
    return normalized, meta


def _parse_ip_literal(hostname: str) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Return an ipaddress object if hostname is a standard or obfuscated IP literal."""
    host = hostname.strip("[]")
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass

    # Detect single decimal integer IPv4 (e.g. http://3232235777)
    if re.fullmatch(r"\d{8,10}", host):
        val = int(host)
        if 0 <= val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val)

    # Detect hex/octal dotted IPv4 (e.g. 0x7f.0.0.1 or 0177.0.0.1)
    parts = host.split(".")
    if len(parts) == 4:
        octets: List[int] = []
        try:
            for p in parts:
                if p.lower().startswith("0x"):
                    num = int(p, 16)
                elif len(p) > 1 and p.startswith("0"):
                    num = int(p, 8)
                elif p.isdigit():
                    num = int(p, 10)
                else:
                    return None
                if not 0 <= num <= 255:
                    return None
                octets.append(num)
            return ipaddress.IPv4Address(bytes(octets))
        except ValueError:
            return None

    return None


def _is_private_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Check whether an IP belongs to private, loopback, link-local, or reserved space."""
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _normalize_homoglyphs(text: str) -> str:
    """Normalize common leetspeak / visual lookalike substitutions for typosquatting checks."""
    replacements = str.maketrans(
        {
            "0": "o",
            "1": "l",
            "3": "e",
            "4": "a",
            "5": "s",
            "7": "t",
            "8": "b",
            "@": "a",
            "$": "s",
        }
    )
    normalized = text.lower().translate(replacements)
    normalized = normalized.replace("rn", "m").replace("vv", "w")
    return normalized


def _levenshtein(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two short strings."""
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            insertions = prev[j + 1] + 1
            deletions = curr[j] + 1
            substitutions = prev[j] + (ca != cb)
            curr.append(min(insertions, deletions, substitutions))
        prev = curr
    return prev[-1]


def _check_https(parsed: Any, scheme_assumed: bool) -> Dict[str, Any]:
    """Evaluate HTTPS transport security and port anomalies."""
    scheme = parsed.scheme.lower()
    port = parsed.port

    if scheme == "http":
        impact = 18
        msg = "Website uses unencrypted HTTP instead of HTTPS."
        if port == 443:
            impact += 10
            msg += " Unusually configured on port 443."
        return {
            "id": "https_check",
            "name": "HTTPS Verification",
            "status": "FAIL",
            "risk": "Medium",
            "score_impact": impact,
            "summary": "Insecure HTTP",
            "details": (
                f"{msg} Credentials entered on HTTP pages can be intercepted in plaintext. "
                "Note: HTTPS alone also does not guarantee legitimacy."
            ),
        }

    if port and port not in (443,):
        return {
            "id": "https_check",
            "name": "HTTPS Verification",
            "status": "WARN",
            "risk": "Medium",
            "score_impact": 10,
            "summary": f"HTTPS (Non-standard port {port})",
            "details": (
                f"URL uses HTTPS on non-standard port {port}. Legitimate login portals rarely "
                "require unusual port numbers."
            ),
        }

    note = " (scheme was omitted in input; evaluated as https://)" if scheme_assumed else ""
    return {
        "id": "https_check",
        "name": "HTTPS Verification",
        "status": "PASS",
        "risk": "Low",
        "score_impact": 0,
        "summary": "HTTPS Enabled",
        "details": (
            f"URL specifies HTTPS{note}, which encrypts traffic in transit. "
            "Remember: phishing sites also obtain free SSL/TLS certificates, so always verify the domain."
        ),
    }


def _check_ip_address(hostname: str) -> Tuple[Dict[str, Any], Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]]:
    """Detect raw or obfuscated IP addresses used instead of domain names."""
    ip_obj = _parse_ip_literal(hostname)
    if ip_obj is not None:
        is_private = _is_private_ip(ip_obj)
        ssrf_note = (
            " This points to a private, loopback, or reserved internal IP range (SSRF/local network target)."
            if is_private
            else ""
        )
        return (
            {
                "id": "ip_check",
                "name": "IP Address Detection",
                "status": "FAIL",
                "risk": "High",
                "score_impact": 55,
                "summary": "Private IP Detected" if is_private else "Public IP Used",
                "details": (
                    f"Hostname '{hostname}' resolves directly to IP address {ip_obj} instead of a "
                    f"registered domain name.{ssrf_note} Legitimate organizations almost never host public "
                    "login pages on raw IP addresses."
                ),
            },
            ip_obj,
        )

    if hostname == "localhost":
        return (
            {
                "id": "ip_check",
                "name": "IP Address Detection",
                "status": "WARN",
                "risk": "Medium",
                "score_impact": 20,
                "summary": "Localhost Target",
                "details": "Hostname points to local machine (localhost). Not a public login domain.",
            },
            None,
        )

    return (
        {
            "id": "ip_check",
            "name": "IP Address Detection",
            "status": "PASS",
            "risk": "Low",
            "score_impact": 0,
            "summary": "Domain Name Used",
            "details": "Host uses a standard domain name rather than a raw IP address.",
        },
        None,
    )


def _check_keywords_and_brand_impersonation(
    url: str, hostname: str, registered_domain: str, subdomain: str, parsed: Any
) -> Dict[str, Any]:
    """Detect suspicious credential-lure keywords and brand impersonation."""
    full_lower = unquote(url).lower()
    host_lower = hostname.lower()
    path_query = unquote(f"{parsed.path}?{parsed.query}").lower()

    found_lures = sorted({kw for kw in PHISHING_LURE_KEYWORDS if kw in full_lower})
    found_login_terms = sorted(
        {kw for kw in NEUTRAL_LOGIN_KEYWORDS if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", path_query)}
    )
    host_login_terms = sorted(
        {kw for kw in NEUTRAL_LOGIN_KEYWORDS if kw in host_lower}
    )

    impersonated_brands: List[str] = []
    for brand, official_domains in PROTECTED_BRANDS.items():
        if brand in host_lower and registered_domain not in official_domains:
            impersonated_brands.append(brand)

    score_impact = 0
    findings: List[str] = []

    if impersonated_brands:
        score_impact += 30
        findings.append(
            f"Possible brand impersonation detected ({', '.join(impersonated_brands)}) "
            f"on non-official domain '{registered_domain}'."
        )

    if found_lures:
        # Weight 18 for 1 lure keyword, up to 28 for multiple lures
        lure_points = min(28, 16 + (len(found_lures) - 1) * 6)
        score_impact += lure_points
        findings.append(
            f"Phishing lure keywords found: {', '.join(found_lures[:6])}."
        )

    if host_login_terms and not impersonated_brands:
        score_impact += 10
        findings.append(
            f"Login-related terms appear directly in the hostname ({', '.join(host_login_terms)})."
        )
    elif found_login_terms and score_impact == 0:
        # Legitimate websites frequently have /login or /signin paths; treat as informational
        score_impact += 5
        return {
            "id": "keyword_check",
            "name": "Suspicious Keywords & Login Patterns",
            "status": "INFO",
            "risk": "Low",
            "score_impact": score_impact,
            "summary": f"Login Path ({', '.join(found_login_terms[:3])})",
            "details": (
                f"Login-oriented path terms detected ({', '.join(found_login_terms)}), which is normal "
                "for authentic sign-in pages too. Always verify you reached this login page intentionally."
            ),
        }

    score_impact = min(score_impact, 40)

    if score_impact >= 18:
        return {
            "id": "keyword_check",
            "name": "Suspicious Keywords & Login Patterns",
            "status": "FAIL",
            "risk": "High" if impersonated_brands else "Medium",
            "score_impact": score_impact,
            "summary": "Suspicious Keywords Found",
            "details": " ".join(findings),
        }

    if score_impact > 0:
        return {
            "id": "keyword_check",
            "name": "Suspicious Keywords & Login Patterns",
            "status": "WARN",
            "risk": "Medium",
            "score_impact": score_impact,
            "summary": "Login Terms in Hostname",
            "details": " ".join(findings),
        }

    return {
        "id": "keyword_check",
        "name": "Suspicious Keywords & Login Patterns",
        "status": "PASS",
        "risk": "Low",
        "score_impact": 0,
        "summary": "No Phishing Lures",
        "details": "No high-risk credential lure keywords or brand impersonation indicators detected.",
    }


def _check_url_shortener(registered_domain: str) -> Dict[str, Any]:
    """Detect known URL shortening services that obscure final destinations."""
    if registered_domain in URL_SHORTENERS:
        return {
            "id": "shortener_check",
            "name": "URL Shortening Detection",
            "status": "FAIL",
            "risk": "Medium",
            "score_impact": 25,
            "summary": f"Shortener ({registered_domain})",
            "details": (
                f"Domain '{registered_domain}' is a URL shortening service. Attackers frequently hide "
                "fake login pages behind shortened links. Do not enter credentials without inspecting the final destination."
            ),
        }

    return {
        "id": "shortener_check",
        "name": "URL Shortening Detection",
        "status": "PASS",
        "risk": "Low",
        "score_impact": 0,
        "summary": "Direct URL",
        "details": "URL does not use a known URL shortening service.",
    }


def _check_url_structure(url: str, subdomain: str, parsed: Any) -> Dict[str, Any]:
    """Analyze subdomain depth, URL length, path depth, and query structure."""
    sub_labels = [s for s in subdomain.split(".") if s] if subdomain else []
    sub_count = len(sub_labels)
    url_len = len(url)
    path_segments = [p for p in parsed.path.split("/") if p]
    query_params = [q for q in parsed.query.split("&") if q]

    score_impact = 0
    notes: List[str] = []

    if sub_count >= 3:
        score_impact += 18
        notes.append(f"Excessive subdomain nesting ({sub_count} levels: '{subdomain}').")
    elif sub_count == 2:
        score_impact += 8
        notes.append(f"Multiple subdomains detected ({sub_count} levels: '{subdomain}').")

    if url_len > 120:
        score_impact += 14
        notes.append(f"Unusually long URL ({url_len} characters).")
    elif url_len > 75:
        score_impact += 7
        notes.append(f"Long URL ({url_len} characters).")

    if len(path_segments) >= 5:
        score_impact += 6
        notes.append(f"Deeply nested path ({len(path_segments)} segments).")

    if len(query_params) >= 5:
        score_impact += 6
        notes.append(f"High number of query parameters ({len(query_params)}).")

    score_impact = min(score_impact, 30)

    if score_impact >= 15:
        return {
            "id": "structure_check",
            "name": "URL Structure & Subdomains",
            "status": "FAIL",
            "risk": "Medium",
            "score_impact": score_impact,
            "summary": f"{sub_count} Subdomains / {url_len} Chars",
            "details": " ".join(notes),
        }
    if score_impact > 0:
        return {
            "id": "structure_check",
            "name": "URL Structure & Subdomains",
            "status": "WARN",
            "risk": "Medium",
            "score_impact": score_impact,
            "summary": f"{sub_count} Subdomains / {url_len} Chars",
            "details": " ".join(notes),
        }

    return {
        "id": "structure_check",
        "name": "URL Structure & Subdomains",
        "status": "PASS",
        "risk": "Low",
        "score_impact": 0,
        "summary": "Clean Structure",
        "details": f"Standard URL length ({url_len} chars) and clean subdomain hierarchy ({sub_count} subdomain level(s)).",
    }


def _check_suspicious_characters(url: str, hostname: str, parsed: Any) -> Dict[str, Any]:
    """Check for @ userinfo trick, punycode/IDN homographs, excessive hyphens, and obfuscation."""
    score_impact = 0
    issues: List[str] = []

    if "@" in parsed.netloc:
        score_impact += 25
        issues.append(
            "Contains '@' in the authority section, a classic trick to disguise the real destination host."
        )

    if "xn--" in hostname.lower():
        score_impact += 20
        issues.append(
            "Contains Punycode ('xn--'), which can indicate an IDN homograph lookalike domain."
        )

    if any(ord(c) > 127 for c in hostname):
        score_impact += 22
        issues.append(
            "Contains non-ASCII Unicode characters in the hostname (possible homograph spoofing)."
        )

    hyphen_count = hostname.count("-")
    if hyphen_count >= 3:
        score_impact += 15
        issues.append(f"Excessive hyphens ({hyphen_count}) in hostname.")
    elif hyphen_count == 2:
        score_impact += 6
        issues.append(f"Multiple hyphens ({hyphen_count}) in hostname.")

    if "//" in parsed.path:
        score_impact += 10
        issues.append("Contains double slashes ('//') inside the URL path (possible redirect lure).")

    if "%" in parsed.netloc:
        score_impact += 15
        issues.append("Contains percent-encoded obfuscation in the hostname.")

    score_impact = min(score_impact, 35)

    if score_impact >= 15:
        return {
            "id": "characters_check",
            "name": "Suspicious URL Characters",
            "status": "FAIL",
            "risk": "Medium",
            "score_impact": score_impact,
            "summary": "Obfuscation Detected",
            "details": " ".join(issues),
        }
    if score_impact > 0:
        return {
            "id": "characters_check",
            "name": "Suspicious URL Characters",
            "status": "WARN",
            "risk": "Medium",
            "score_impact": score_impact,
            "summary": "Minor Character Flags",
            "details": " ".join(issues),
        }

    return {
        "id": "characters_check",
        "name": "Suspicious URL Characters",
        "status": "PASS",
        "risk": "Low",
        "score_impact": 0,
        "summary": "No Obfuscation",
        "details": "No '@', Punycode, excessive hyphens, or suspicious encoding tricks detected.",
    }


def _check_domain_patterns(
    hostname: str,
    domain_label: str,
    tld: str,
    registered_domain: str,
    ip_obj: Optional[ipaddress.IPv4Address | ipaddress.IPv6Address],
) -> Dict[str, Any]:
    """Evaluate TLD reputation, typosquatting lookalikes, digit obfuscation, and passive DNS."""
    if ip_obj is not None or hostname == "localhost":
        return {
            "id": "domain_pattern_check",
            "name": "Domain Pattern & Lookalike Check",
            "status": "INFO",
            "risk": "Low",
            "score_impact": 0,
            "summary": "Skipped (IP/Localhost)",
            "details": "Domain pattern check is not applicable when an IP address or localhost is used.",
        }

    score_impact = 0
    findings: List[str] = []

    if tld in HIGH_RISK_TLDS:
        score_impact += 16
        findings.append(
            f"Top-level domain '.{tld}' is frequently abused in low-cost phishing campaigns."
        )

    digit_count = sum(ch.isdigit() for ch in domain_label)
    if digit_count >= 4:
        score_impact += 12
        findings.append(f"Domain label '{domain_label}' contains unusually many digits ({digit_count}).")

    # Lookalike / typosquatting detection against major brands
    normalized_label = _normalize_homoglyphs(domain_label)
    # Strip hyphenated words to also test individual segments
    segments = [domain_label] + [s for s in domain_label.split("-") if len(s) >= 4]
    matched_typo: Optional[str] = None
    for brand, official_domains in PROTECTED_BRANDS.items():
        if registered_domain in official_domains:
            continue
        if brand in normalized_label and brand not in domain_label:
            matched_typo = brand
            break
        for seg in segments:
            norm_seg = _normalize_homoglyphs(seg)
            if len(brand) >= 5 and _levenshtein(norm_seg, brand) <= 1 and seg != brand:
                matched_typo = brand
                break
        if matched_typo:
            break

    if matched_typo:
        score_impact += 28
        findings.append(
            f"Possible typosquatting / lookalike of brand '{matched_typo}' detected in '{domain_label}'."
        )

    # Passive DNS resolution check (never opens an HTTP connection to target)
    dns_note = ""
    try:
        socket.setdefaulttimeout(2.0)
        addr_info = socket.getaddrinfo(hostname, None)
        resolved_ips = []
        for entry in addr_info:
            ip_str = entry[4][0]
            try:
                resolved = ipaddress.ip_address(ip_str)
                resolved_ips.append(resolved)
                if _is_private_ip(resolved):
                    score_impact += 25
                    findings.append(
                        f"Domain resolves to a private/internal IP ({resolved}) — potential SSRF or internal phishing lure."
                    )
                    break
            except ValueError:
                continue
        if resolved_ips and not any(_is_private_ip(r) for r in resolved_ips):
            dns_note = f"Passive DNS resolved to public IP {resolved_ips[0]}."
    except socket.gaierror:
        dns_note = "Domain did not resolve via DNS (NXDOMAIN or offline environment)."
    except Exception:
        dns_note = "Passive DNS lookup unavailable."

    score_impact = min(score_impact, 40)

    if score_impact >= 16:
        return {
            "id": "domain_pattern_check",
            "name": "Domain Pattern & Lookalike Check",
            "status": "FAIL",
            "risk": "High" if matched_typo else "Medium",
            "score_impact": score_impact,
            "summary": "Typosquatting / Risky TLD" if matched_typo else f"Risky TLD (.{tld})",
            "details": " ".join(findings + ([dns_note] if dns_note else [])),
        }

    if score_impact > 0:
        return {
            "id": "domain_pattern_check",
            "name": "Domain Pattern & Lookalike Check",
            "status": "WARN",
            "risk": "Medium",
            "score_impact": score_impact,
            "summary": "Suspicious Domain Pattern",
            "details": " ".join(findings + ([dns_note] if dns_note else [])),
        }

    return {
        "id": "domain_pattern_check",
        "name": "Domain Pattern & Lookalike Check",
        "status": "PASS",
        "risk": "Low",
        "score_impact": 0,
        "summary": "Standard Domain Pattern",
        "details": f"Domain '{registered_domain}' uses a standard TLD ('.{tld}') with no obvious lookalike mutations. {dns_note}".strip(),
    }


def _check_threat_intelligence(url: str, hostname: str, registered_domain: str) -> Dict[str, Any]:
    """
    Check local threat intelligence IOC list and optional Google Safe Browsing API.
    Never contacts the target URL itself.
    """
    matched_local = (
        hostname in KNOWN_PHISHING_DOMAINS
        or registered_domain in KNOWN_PHISHING_DOMAINS
        or any(re.search(pattern, hostname) for pattern in KNOWN_PHISHING_PATTERNS)
    )

    if matched_local:
        return {
            "id": "threat_intel_check",
            "name": "Threat Intelligence & Safe Browsing",
            "status": "FAIL",
            "risk": "High",
            "score_impact": 65,
            "summary": "Known Phishing Indicator",
            "details": (
                f"Domain '{hostname}' matches a known phishing domain or high-confidence phishing IOC pattern "
                "in the local threat intelligence database."
            ),
        }

    api_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    if api_key:
        try:
            endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
            body = {
                "client": {"clientId": "fake-login-awareness-detector", "clientVersion": "1.0.0"},
                "threatInfo": {
                    "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}],
                },
            }
            resp = requests.post(endpoint, json=body, timeout=5, allow_redirects=False)
            if resp.status_code == 200:
                data = resp.json()
                if data.get("matches"):
                    threat_type = data["matches"][0].get("threatType", "SOCIAL_ENGINEERING")
                    return {
                        "id": "threat_intel_check",
                        "name": "Threat Intelligence & Safe Browsing",
                        "status": "FAIL",
                        "risk": "High",
                        "score_impact": 70,
                        "summary": f"Flagged ({threat_type})",
                        "details": (
                            f"Google Safe Browsing flagged this URL as '{threat_type}'. "
                            "Do NOT visit or enter any credentials on this site."
                        ),
                    }
                return {
                    "id": "threat_intel_check",
                    "name": "Threat Intelligence & Safe Browsing",
                    "status": "PASS",
                    "risk": "Low",
                    "score_impact": 0,
                    "summary": "No Safe Browsing Match",
                    "details": "Not found in local threat intelligence or Google Safe Browsing database.",
                }
        except requests.RequestException:
            return {
                "id": "threat_intel_check",
                "name": "Threat Intelligence & Safe Browsing",
                "status": "INFO",
                "risk": "Low",
                "score_impact": 0,
                "summary": "Local IOC Clear (API Offline)",
                "details": "No match in local IOC list; Google Safe Browsing API lookup timed out or was unreachable.",
            }

    return {
        "id": "threat_intel_check",
        "name": "Threat Intelligence & Safe Browsing",
        "status": "PASS",
        "risk": "Low",
        "score_impact": 0,
        "summary": "Local IOC Clear",
        "details": (
            "No match in local phishing threat intelligence list. "
            "(Optional Google Safe Browsing API key is not configured.)"
        ),
    }


def _build_recommendations(risk_classification: str, checks: List[Dict[str, Any]]) -> List[str]:
    """Generate actionable defensive cybersecurity recommendations based on findings."""
    recommendations: List[str] = []
    failed_ids = {c["id"] for c in checks if c["status"] in ("FAIL", "WARN")}

    if risk_classification == "HIGH RISK":
        recommendations.append(
            "Do NOT enter usernames, passwords, OTPs, or financial details on this website."
        )
    elif risk_classification == "SUSPICIOUS":
        recommendations.append(
            "Treat this URL with caution. Independently navigate to the official website via a bookmark or search engine instead of clicking this link."
        )
    else:
        recommendations.append(
            "A LOW RISK score is a heuristic estimate and does NOT guarantee the site is safe—always double-check the exact domain spelling before signing in."
        )

    if "https_check" in failed_ids:
        recommendations.append(
            "Never submit login credentials over unencrypted HTTP; attackers on the same network can read plaintext traffic."
        )
    if "ip_check" in failed_ids:
        recommendations.append(
            "Avoid logging into sites addressed by raw IP addresses; legitimate services use verified domain names."
        )
    if "shortener_check" in failed_ids:
        recommendations.append(
            "Expand shortened URLs with a safe link-expander preview tool before opening them, especially for login prompts."
        )
    if "keyword_check" in failed_ids or "domain_pattern_check" in failed_ids:
        recommendations.append(
            "Verify the registered domain right before the first single '/' (e.g., 'paypal.com', not 'paypal-verify.tk')."
        )
    if "characters_check" in failed_ids:
        recommendations.append(
            "Inspect the URL carefully for '@' redirects, extra hyphens, or lookalike Punycode characters."
        )

    recommendations.append(
        "Enable phishing-resistant Multi-Factor Authentication (MFA) and use a password manager, which refuses to autofill passwords on lookalike domains."
    )
    return recommendations


def analyze_url(raw_url: str) -> Dict[str, Any]:
    """
    Execute full passive phishing & fake-login heuristic analysis on a URL.
    Returns a structured report dict with score (0-100), classification, checks, and guidance.
    """
    normalized_url, meta = validate_and_normalize_url(raw_url)
    parsed = meta["parsed"]
    hostname = meta["hostname"]
    scheme_assumed = meta["scheme_assumed"]

    ip_check, ip_obj = _check_ip_address(hostname)
    if ip_obj is not None:
        registered_domain = str(ip_obj)
        subdomain = ""
        domain_label = str(ip_obj)
        tld = ""
    else:
        extracted = _TLD_EXTRACTOR(hostname)
        subdomain = extracted.subdomain
        domain_label = extracted.domain or hostname
        tld = extracted.suffix
        registered_domain = (
            getattr(extracted, "registered_domain", "")
            or (f"{domain_label}.{tld}" if tld else hostname)
        )

    checks: List[Dict[str, Any]] = [
        _check_https(parsed, scheme_assumed),
        ip_check,
        _check_keywords_and_brand_impersonation(
            normalized_url, hostname, registered_domain, subdomain, parsed
        ),
        _check_url_shortener(registered_domain),
        _check_url_structure(normalized_url, subdomain, parsed),
        _check_suspicious_characters(normalized_url, hostname, parsed),
        _check_domain_patterns(hostname, domain_label, tld, registered_domain, ip_obj),
        _check_threat_intelligence(normalized_url, hostname, registered_domain),
    ]

    raw_score = sum(c["score_impact"] for c in checks)
    risk_score = max(0, min(100, int(raw_score)))

    if risk_score >= 60:
        risk_classification = "HIGH RISK"
        risk_color = "danger"
    elif risk_score >= 30:
        risk_classification = "SUSPICIOUS"
        risk_color = "warning"
    else:
        risk_classification = "LOW RISK"
        risk_color = "success"

    check_map = {c["id"]: c for c in checks}
    recommendations = _build_recommendations(risk_classification, checks)

    return {
        "url": normalized_url,
        "hostname": hostname,
        "domain": registered_domain,
        "domain_label": domain_label,
        "subdomain": subdomain or "(none)",
        "tld": f".{tld}" if tld else "(none)",
        "scheme": parsed.scheme.upper(),
        "port": str(parsed.port) if parsed.port else "Default",
        "path": parsed.path or "/",
        "query": parsed.query or "(none)",
        "risk_score": risk_score,
        "risk_classification": risk_classification,
        "risk_color": risk_color,
        "disclaimer": (
            "Heuristic Risk Estimate: A low-risk result does not guarantee that a website is safe, "
            "and a high-risk flag is an educational warning. Always verify official domains independently."
        ),
        "https_summary": check_map["https_check"]["summary"],
        "ip_summary": check_map["ip_check"]["summary"],
        "keyword_summary": check_map["keyword_check"]["summary"],
        "structure_summary": check_map["structure_check"]["summary"],
        "checks": checks,
        "recommendations": recommendations,
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }


def extract_urls_from_text(text: str, max_urls: int = 10) -> List[str]:
    """
    Safely extract unique http(s) URLs from pasted email/SMS text without visiting them.
    """
    if not isinstance(text, str) or not text.strip():
        return []

    raw_matches = re.findall(r"https?://[^\s<>\"'\]\)]+", text, flags=re.IGNORECASE)
    unique_urls: List[str] = []
    seen: set[str] = set()
    for candidate in raw_matches:
        cleaned = candidate.rstrip(".,;:!?\"')]>")
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            unique_urls.append(cleaned)
        if len(unique_urls) >= max_urls:
            break
    return unique_urls
