"""
CyberGhost AI — Real Phishing URL Scanner (Backend)
Performs lexical URL analysis, DNS validation, SSL/TLS certificate inspection,
and SSRF-safe HTTP redirect tracing without executing downloaded content.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal
from urllib.parse import urljoin, urlparse

import certifi
import httpx

RiskLevel = Literal["safe", "low", "medium", "high", "critical"]
Verdict = Literal["Safe", "Suspicious", "High Risk"]
SignalStatus = Literal["pass", "warn", "fail"]

SUSPICIOUS_TLDS = (
    ".xyz",
    ".top",
    ".click",
    ".tk",
    ".gq",
    ".zip",
    ".support",
    ".live",
    ".work",
    ".cfd",
    ".rest",
)

PHISHING_KEYWORDS = (
    "login",
    "signin",
    "verify",
    "secure",
    "account",
    "update",
    "banking",
    "wallet",
    "suspended",
    "confirm",
    "password",
    "reset",
)

TYPOSQUAT_PATTERN = re.compile(
    r"(paypa1|micr0soft|app1e|amaz0n|g00gle|netf1ix|bank-secure|verify-id|wallet-sync)"
)

BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain"}
BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".arpa")

MAX_REDIRECTS = 5
MAX_RESPONSE_BYTES = 65_536  # 64 KB safety cap
CONNECT_TIMEOUT_SEC = 3.0
READ_TIMEOUT_SEC = 4.0


@dataclass
class SafeTarget:
    url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: list[str]


def score_to_risk(score: int) -> RiskLevel:
    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 38:
        return "medium"
    if score >= 18:
        return "low"
    return "safe"


def normalize_url(raw_input: str) -> str:
    """Ensure the URL has an explicit http/https scheme and valid structure."""
    trimmed = raw_input.strip()
    if not trimmed or len(trimmed) > 2048:
        raise ValueError("URL must be between 1 and 2048 characters.")

    if "://" not in trimmed:
        trimmed = f"https://{trimmed}"

    parsed = urlparse(trimmed)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only http and https URLs are supported.")
    if not parsed.hostname:
        raise ValueError("Invalid URL: missing hostname.")

    return trimmed


def is_public_ip(ip_str: str) -> bool:
    """
    Return True only if ip_str is a globally routable public IP address.
    Blocks loopback, private, link-local, reserved, multicast, and unspecified IPs.
    """
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    ):
        return False

    return ip_obj.is_global


def is_ip_literal(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def validate_and_resolve(url: str) -> tuple[SafeTarget | None, str | None]:
    """
    Validate hostname and resolve DNS, ensuring every resolved IP is public (SSRF guard).
    Returns (SafeTarget, None) if safe to connect, or (None, reason) if blocked/unresolvable.
    """
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None, "Blocked non-HTTP(S) URL scheme."

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        return None, "Missing hostname."

    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(BLOCKED_HOST_SUFFIXES):
        return None, "Blocked local or internal hostname (SSRF protection)."

    port = parsed.port or (443 if scheme == "https" else 80)
    if port < 1 or port > 65535:
        return None, "Invalid port number."

    # If the user entered a raw IP literal, validate it directly
    if is_ip_literal(hostname):
        if not is_public_ip(hostname):
            return None, "Blocked private, loopback, or reserved IP address (SSRF protection)."
        return SafeTarget(url=url, scheme=scheme, hostname=hostname, port=port, resolved_ips=[hostname]), None

    # Resolve DNS and validate EVERY returned IP before allowing any outbound request
    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return None, "DNS resolution failed: domain could not be resolved."
    except Exception:
        return None, "DNS lookup unavailable."

    resolved_ips: list[str] = []
    for entry in addr_info:
        sockaddr = entry[4]
        if not sockaddr:
            continue
        ip_str = sockaddr[0].split("%")[0]
        if not is_public_ip(ip_str):
            return None, "Blocked target: domain resolves to a non-public IP address (SSRF protection)."
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        return None, "DNS resolution returned no usable IP addresses."

    return SafeTarget(
        url=url,
        scheme=scheme,
        hostname=hostname,
        port=port,
        resolved_ips=resolved_ips,
    ), None


def inspect_ssl_certificate(hostname: str, resolved_ip: str, port: int = 443) -> dict:
    """
    Connect directly to the validated IP (mitigating DNS rebinding) and inspect the TLS certificate.
    Never returns fake dates or registrars.
    """
    context = ssl.create_default_context(cafile=certifi.where())
    try:
        with socket.create_connection((resolved_ip, port), timeout=CONNECT_TIMEOUT_SEC) as raw_sock:
            with context.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert()
    except ssl.SSLCertVerificationError:
        return {"available": False, "valid": False, "reason": "SSL certificate verification failed."}
    except Exception:
        return {"available": False, "valid": False, "reason": "SSL handshake unavailable or timed out."}

    if not cert:
        return {"available": False, "valid": False, "reason": "No SSL certificate presented."}

    issuer_name = "Unknown Issuer"
    for rdn in cert.get("issuer", ()):
        for key, value in rdn:
            if key in ("organizationName", "commonName"):
                issuer_name = value
                if key == "organizationName":
                    break

    not_after = cert.get("notAfter")
    valid_until = None
    if not_after:
        try:
            dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            valid_until = dt.strftime("%Y-%m-%d")
        except ValueError:
            valid_until = not_after

    return {
        "available": True,
        "valid": True,
        "issuer": issuer_name,
        "valid_until": valid_until,
    }


def trace_http_redirects(initial_target: SafeTarget) -> dict:
    """
    Trace HTTP redirects manually, validating every redirect destination against SSRF rules.
    Streams responses with a strict size limit and never executes downloaded content.
    """
    redirects = 0
    current_url = initial_target.url
    visited_hosts = [initial_target.hostname]
    final_url = initial_target.url
    status_code: int | None = None

    timeout = httpx.Timeout(
        connect=CONNECT_TIMEOUT_SEC,
        read=READ_TIMEOUT_SEC,
        write=CONNECT_TIMEOUT_SEC,
        pool=CONNECT_TIMEOUT_SEC,
    )

    try:
        with httpx.Client(
            follow_redirects=False,
            timeout=timeout,
            verify=True,
            headers={"User-Agent": "CyberGhostAI-Scanner/1.0"},
        ) as client:
            for _ in range(MAX_REDIRECTS + 1):
                parsed = urlparse(current_url)
                target, err = validate_and_resolve(current_url)
                if target is None:
                    return {
                        "available": False,
                        "redirects": redirects,
                        "final_url": final_url,
                        "cross_domain": len(set(visited_hosts)) > 1,
                        "status_code": status_code,
                        "reason": err or "Redirect target blocked.",
                    }

                # Connect to the validated IP to prevent DNS rebinding between check & request
                pinned_ip = target.resolved_ips[0]
                ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
                default_port = 443 if target.scheme == "https" else 80
                port_part = f":{target.port}" if target.port != default_port else ""
                path_part = parsed.path or "/"
                if parsed.query:
                    path_part = f"{path_part}?{parsed.query}"

                # For HTTPS, keep hostname so TLS SNI + cert verification match;
                # DNS was just validated immediately prior. For HTTP, pin IP + Host header.
                request_url = (
                    current_url
                    if target.scheme == "https"
                    else f"http://{ip_host}{port_part}{path_part}"
                )
                req_headers = {"Host": parsed.netloc} if target.scheme == "http" else {}

                with client.stream("GET", request_url, headers=req_headers) as resp:
                    status_code = resp.status_code
                    # Read only a small bounded chunk (never execute content)
                    bytes_read = 0
                    for chunk in resp.iter_bytes():
                        bytes_read += len(chunk)
                        if bytes_read >= MAX_RESPONSE_BYTES:
                            break

                    if resp.is_redirect and "location" in resp.headers:
                        if redirects >= MAX_REDIRECTS:
                            return {
                                "available": True,
                                "redirects": redirects,
                                "final_url": final_url,
                                "cross_domain": len(set(visited_hosts)) > 1,
                                "status_code": status_code,
                                "reason": f"Exceeded maximum redirect limit ({MAX_REDIRECTS}).",
                            }
                        next_url = urljoin(current_url, resp.headers["location"])
                        next_host = (urlparse(next_url).hostname or "").lower()
                        redirects += 1
                        if next_host:
                            visited_hosts.append(next_host)
                        current_url = next_url
                        final_url = next_url
                        continue

                    final_url = current_url
                    break

        return {
            "available": True,
            "redirects": redirects,
            "final_url": final_url,
            "cross_domain": len(set(visited_hosts)) > 1,
            "status_code": status_code,
            "reason": None,
        }
    except httpx.TimeoutException:
        return {
            "available": False,
            "redirects": redirects,
            "final_url": final_url,
            "cross_domain": len(set(visited_hosts)) > 1,
            "status_code": status_code,
            "reason": "HTTP request timed out.",
        }
    except httpx.HTTPError:
        return {
            "available": False,
            "redirects": redirects,
            "final_url": final_url,
            "cross_domain": len(set(visited_hosts)) > 1,
            "status_code": status_code,
            "reason": "HTTP connection failed or SSL error.",
        }


def analyze_phishing_url(raw_url: str) -> dict:
    """Run real lexical, DNS, SSL, and SSRF-safe HTTP redirect checks on a URL."""
    normalized = normalize_url(raw_url)
    parsed = urlparse(normalized)
    hostname = (parsed.hostname or "").lower().rstrip(".")
    path_and_query = f"{parsed.path}{parsed.query}".lower()
    has_ssl = parsed.scheme.lower() == "https"

    score = 5
    signals: list[dict[str, str]] = []

    # 1. HTTPS Availability (scheme)
    if not has_ssl:
        score += 22
        signals.append(
            {
                "label": "Transport Security (HTTPS)",
                "status": "fail",
                "detail": "Uses unencrypted HTTP instead of HTTPS.",
            }
        )
    else:
        signals.append(
            {
                "label": "Transport Security (HTTPS)",
                "status": "pass",
                "detail": "URL specifies HTTPS transport.",
            }
        )

    # 2. Raw IP Address Detection
    if is_ip_literal(hostname):
        score += 34
        signals.append(
            {
                "label": "IP Address Hostname",
                "status": "fail",
                "detail": "Uses a raw IP address instead of a registered domain name.",
            }
        )
    else:
        signals.append(
            {
                "label": "IP Address Hostname",
                "status": "pass",
                "detail": "Uses a domain name rather than a raw IP address.",
            }
        )

    # 3. Punycode / IDN Homograph Detection
    if "xn--" in hostname:
        score += 26
        signals.append(
            {
                "label": "Punycode / Homograph Check",
                "status": "warn",
                "detail": "Hostname contains Punycode (xn--), which can disguise lookalike characters.",
            }
        )
    else:
        signals.append(
            {
                "label": "Punycode / Homograph Check",
                "status": "pass",
                "detail": "No Punycode (xn--) encoding detected in hostname.",
            }
        )

    # 4. Suspicious TLD & Brand Typosquatting
    matched_tld = next((tld for tld in SUSPICIOUS_TLDS if hostname.endswith(tld)), None)
    if matched_tld:
        score += 20
        signals.append(
            {
                "label": "Top-Level Domain (TLD)",
                "status": "warn",
                "detail": f"Uses high-abuse TLD ({matched_tld}).",
            }
        )
    else:
        signals.append(
            {
                "label": "Top-Level Domain (TLD)",
                "status": "pass",
                "detail": "Domain extension is not on the high-abuse TLD watch list.",
            }
        )

    if TYPOSQUAT_PATTERN.search(hostname) or "--" in hostname:
        score += 30
        signals.append(
            {
                "label": "Brand Lookalike Pattern",
                "status": "fail",
                "detail": "Hostname matches a known typosquatting or lookalike pattern.",
            }
        )

    # 5. Suspicious Keywords & URL Structure
    combined = f"{hostname}{path_and_query}"
    found_keywords = [kw for kw in PHISHING_KEYWORDS if kw in combined]
    if len(found_keywords) >= 2:
        score += 18
        signals.append(
            {
                "label": "Suspicious Keywords",
                "status": "warn",
                "detail": f"Multiple credential-lure keywords found: {', '.join(found_keywords[:4])}.",
            }
        )
    elif len(found_keywords) == 1:
        score += 8
        signals.append(
            {
                "label": "Suspicious Keywords",
                "status": "warn",
                "detail": f"Sensitive keyword detected: '{found_keywords[0]}'.",
            }
        )
    else:
        signals.append(
            {
                "label": "Suspicious Keywords",
                "status": "pass",
                "detail": "No high-risk credential keywords detected.",
            }
        )

    dot_count = hostname.count(".")
    has_userinfo = bool(parsed.username or parsed.password)
    if has_userinfo or dot_count >= 3 or len(normalized) > 75:
        score += 16 if has_userinfo else 12
        reason = (
            "URL contains '@' userinfo credentials (classic obfuscation trick)."
            if has_userinfo
            else "Long URL or deeply nested subdomains can hide the real domain."
        )
        signals.append(
            {
                "label": "URL Structure Analysis",
                "status": "fail" if has_userinfo else "warn",
                "detail": reason,
            }
        )
    else:
        signals.append(
            {
                "label": "URL Structure Analysis",
                "status": "pass",
                "detail": "URL length and subdomain depth look normal.",
            }
        )

    # 6. SSRF-Safe DNS Resolution
    target, dns_err = validate_and_resolve(normalized)
    dns_resolved = target is not None
    ssl_issuer: str | None = None
    ssl_valid_until: str | None = None
    redirects: int | None = None

    if target is None:
        is_ssrf_block = bool(dns_err and "SSRF" in dns_err)
        if is_ssrf_block:
            score += 35
        else:
            score += 10
        signals.append(
            {
                "label": "DNS Resolution & SSRF Guard",
                "status": "fail" if is_ssrf_block else "warn",
                "detail": dns_err or "DNS resolution unavailable.",
            }
        )
        signals.append(
            {
                "label": "SSL Certificate Inspection",
                "status": "warn",
                "detail": "Unavailable (target blocked or DNS unresolved).",
            }
        )
        signals.append(
            {
                "label": "HTTP Redirect Analysis",
                "status": "warn",
                "detail": "Unavailable (target blocked or DNS unresolved).",
            }
        )
    else:
        signals.append(
            {
                "label": "DNS Resolution & SSRF Guard",
                "status": "pass",
                "detail": f"Resolved to {len(target.resolved_ips)} public IP address(es).",
            }
        )

        # 7. Real SSL Certificate Check (when HTTPS)
        if has_ssl:
            ssl_info = inspect_ssl_certificate(target.hostname, target.resolved_ips[0], target.port)
            if ssl_info.get("available"):
                ssl_issuer = ssl_info.get("issuer")
                ssl_valid_until = ssl_info.get("valid_until")
                signals.append(
                    {
                        "label": "SSL Certificate Inspection",
                        "status": "pass",
                        "detail": f"Valid TLS certificate issued by {ssl_issuer} (expires {ssl_valid_until or 'unknown'}).",
                    }
                )
            else:
                score += 22
                signals.append(
                    {
                        "label": "SSL Certificate Inspection",
                        "status": "fail",
                        "detail": ssl_info.get("reason", "SSL certificate check failed."),
                    }
                )
        else:
            signals.append(
                {
                    "label": "SSL Certificate Inspection",
                    "status": "warn",
                    "detail": "Skipped (URL uses plain HTTP without TLS).",
                }
            )

        # 8. Real SSRF-Safe HTTP Redirect Analysis
        http_info = trace_http_redirects(target)
        if http_info.get("available"):
            redirects = int(http_info.get("redirects", 0))
            if http_info.get("cross_domain"):
                score += 18
                signals.append(
                    {
                        "label": "HTTP Redirect Analysis",
                        "status": "warn",
                        "detail": f"{redirects} redirect(s) detected, crossing to a different domain.",
                    }
                )
            elif redirects >= 3:
                score += 12
                signals.append(
                    {
                        "label": "HTTP Redirect Analysis",
                        "status": "warn",
                        "detail": f"Multiple redirects ({redirects} hops) detected.",
                    }
                )
            else:
                signals.append(
                    {
                        "label": "HTTP Redirect Analysis",
                        "status": "pass",
                        "detail": f"Completed safely ({redirects} redirect hop(s), HTTP {http_info.get('status_code')}).",
                    }
                )
        else:
            signals.append(
                {
                    "label": "HTTP Redirect Analysis",
                    "status": "warn",
                    "detail": f"Unavailable: {http_info.get('reason', 'Connection unavailable.')}",
                }
            )

    final_score = min(100, max(0, score))
    risk = score_to_risk(final_score)
    verdict: Verdict = (
        "High Risk" if final_score >= 65 else "Suspicious" if final_score >= 35 else "Safe"
    )

    return {
        "id": f"url-{int(time.time() * 1000)}",
        "url": normalized,
        "score": final_score,
        "verdict": verdict,
        "risk": risk,
        "scannedAt": "Just now",
        "domainAgeDays": None,
        "registrar": "Unavailable (WHOIS not queried)",
        "redirects": redirects,
        "hasSsl": has_ssl,
        "sslIssuer": ssl_issuer,
        "sslValidUntil": ssl_valid_until,
        "dnsResolved": dns_resolved,
        "signals": signals,
    }
