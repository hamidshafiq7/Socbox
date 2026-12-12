"""Core, dependency-free functions for SOCbox.

The phishing helper performs local heuristics only. The port scanner accepts a
single explicitly scoped local/private IP address and never resolves arbitrary
hostnames or scans a CIDR range. The HTTP header and TLS inspector connects
only to public hosts and blocks local/private network targets.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Sequence
from urllib.parse import parse_qsl, urlsplit

MAX_PORTS = 128
MAX_WORKERS = 16
MAX_TIMEOUT_SECONDS = 1.5
MAX_HEADER_TIMEOUT_SECONDS = 10.0

HASH_ALGORITHMS = {
    "md5": hashlib.md5,
    "sha256": hashlib.sha256,
    "sha384": hashlib.sha384,
    "sha512": hashlib.sha512,
    "sha3_256": hashlib.sha3_256,
    "blake2b": hashlib.blake2b,
}

SUSPICIOUS_TERMS = {
    "account", "bank", "billing", "confirm", "login", "password",
    "secure", "signin", "support", "update", "verify", "wallet",
}


def caesar_cipher(text: str, shift: int) -> str:
    """Return *text* with ASCII letters shifted by *shift* positions."""
    if not isinstance(text, str):
        raise ValueError("Text must be a string.")
    if isinstance(shift, bool) or not isinstance(shift, int):
        raise ValueError("Shift must be an integer.")

    offset = shift % 26
    result: list[str] = []
    for char in text:
        if "a" <= char <= "z":
            result.append(chr((ord(char) - ord("a") + offset) % 26 + ord("a")))
        elif "A" <= char <= "Z":
            result.append(chr((ord(char) - ord("A") + offset) % 26 + ord("A")))
        else:
            result.append(char)
    return "".join(result)


def caesar_bruteforce(text: str) -> list[dict[str, object]]:
    """Return all 25 non-zero Caesar shifts for inspection."""
    if not isinstance(text, str):
        raise ValueError("Text must be a string.")
    return [{"shift": shift, "result": caesar_cipher(text, shift)} for shift in range(1, 26)]


def hash_text(text: str, algorithm: str = "sha256") -> str:
    """Hash UTF-8 text using one of the explicitly supported algorithms."""
    if not isinstance(text, str):
        raise ValueError("Text must be a string.")
    if algorithm not in HASH_ALGORITHMS:
        raise ValueError("Choose a supported algorithm: " + ", ".join(HASH_ALGORITHMS) + ".")
    return HASH_ALGORITHMS[algorithm](text.encode("utf-8")).hexdigest()


def _is_public_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return not (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


def _validate_public_target(url: str) -> tuple[str, str, str, int]:
    """Validate an HTTP(S) URL and ensure its host resolves only to public IPs."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Enter a URL or domain to inspect.")
    raw = url.strip()
    if any(char.isspace() or ord(char) < 33 or ord(char) == 127 for char in raw):
        raise ValueError("URL must not contain spaces or control characters.")
    if len(raw) > 2048:
        raise ValueError("URL is too long (maximum 2048 characters).")

    normalized = raw if "://" in raw else "https://" + raw
    try:
        parsed = urlsplit(normalized)
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("The URL could not be parsed. Check its format.") from exc

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError("Only http:// and https:// URLs are supported.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs with embedded credentials are not accepted.")
    if not host:
        raise ValueError("Enter a valid hostname, such as https://example.com.")

    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    if not 1 <= effective_port <= 65535:
        raise ValueError("URL port must be between 1 and 65535.")

    try:
        ip_literal = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        if not _is_public_ip(ip_literal):
            raise ValueError("Local, private, and reserved IP addresses are blocked for header/TLS inspection.")
    else:
        try:
            infos = socket.getaddrinfo(host, effective_port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ValueError(f"Could not resolve hostname: {host}.") from exc
        if not infos:
            raise ValueError(f"No DNS records found for {host}.")
        for info in infos:
            resolved_ip = ipaddress.ip_address(info[4][0])
            if not _is_public_ip(resolved_ip):
                raise ValueError("Target resolves to a non-public IP address; local and private networks are blocked.")

    return normalized, scheme, host, effective_port


def _extract_dn_fields(dn_tuples: tuple) -> dict[str, str]:
    fields: dict[str, str] = {}
    for rdn in dn_tuples or ():
        for key, value in rdn:
            fields[key] = value
    return fields


def _summarize_cert(
    cert: dict | None,
    protocol: str | None,
    cipher: tuple | None,
    verified: bool = True,
    verification_error: str | None = None,
) -> dict:
    """Format peer certificate and TLS session metadata into a clean dictionary."""
    if not cert:
        return {
            "enabled": True,
            "verified": verified,
            "protocol": protocol or "Unknown",
            "cipher": cipher[0] if cipher else "Unknown",
            "subject": "Unavailable",
            "issuer": "Unavailable",
            "not_before": "",
            "not_after": "",
            "days_remaining": None,
            "san_count": 0,
            "verification_error": verification_error,
        }

    subject_fields = _extract_dn_fields(cert.get("subject", ()))
    issuer_fields = _extract_dn_fields(cert.get("issuer", ()))
    subject = subject_fields.get("commonName") or subject_fields.get("organizationName") or "Unknown"
    issuer = issuer_fields.get("organizationName") or issuer_fields.get("commonName") or "Unknown"

    not_before = str(cert.get("notBefore", ""))
    not_after = str(cert.get("notAfter", ""))
    days_remaining: int | None = None
    if not_after:
        try:
            expiry_ts = ssl.cert_time_to_seconds(not_after)
            days_remaining = int((expiry_ts - time.time()) // 86400)
        except ValueError:
            days_remaining = None

    san_entries = cert.get("subjectAltName", ())
    return {
        "enabled": True,
        "verified": verified,
        "protocol": protocol or "Unknown",
        "cipher": cipher[0] if cipher else "Unknown",
        "subject": subject,
        "issuer": issuer,
        "not_before": not_before,
        "not_after": not_after,
        "days_remaining": days_remaining,
        "san_count": len(san_entries),
        "verification_error": verification_error,
    }


def _inspect_tls(host: str, port: int, timeout: float) -> dict:
    """Connect over TLS to inspect protocol version, cipher, and peer certificate."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                return _summarize_cert(
                    tls_sock.getpeercert(),
                    tls_sock.version(),
                    tls_sock.cipher(),
                    verified=True,
                )
    except ssl.SSLCertVerificationError as exc:
        unverified = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=timeout) as raw_sock:
                with unverified.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                    return _summarize_cert(
                        None,
                        tls_sock.version(),
                        tls_sock.cipher(),
                        verified=False,
                        verification_error=str(exc.verify_message or exc),
                    )
        except (OSError, ssl.SSLError) as inner_exc:
            raise ValueError(f"TLS handshake failed: {inner_exc}") from inner_exc
    except (OSError, ssl.SSLError) as exc:
        raise ValueError(f"TLS connection failed for {host}:{port}: {exc}") from exc


def evaluate_security_headers(headers: dict[str, str], is_https: bool = True) -> dict:
    """Score defensive HTTP response headers and flag basic server info leaks."""
    lowered = {k.lower(): v.strip() for k, v in headers.items()}
    score = 0
    results: list[dict[str, object]] = []

    # 1. Strict-Transport-Security (25 pts)
    hsts = lowered.get("strict-transport-security")
    if hsts:
        match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
        max_age = int(match.group(1)) if match else 0
        if max_age > 0:
            score += 25
            results.append({
                "name": "Strict-Transport-Security",
                "present": True,
                "status": "pass",
                "value": hsts,
                "recommendation": "HSTS enforces HTTPS connections." if max_age >= 15552000 else "HSTS is enabled; consider max-age>=31536000.",
            })
        else:
            results.append({
                "name": "Strict-Transport-Security",
                "present": True,
                "status": "warn",
                "value": hsts,
                "recommendation": "max-age is 0 or missing; browsers will not enforce HTTPS.",
            })
    else:
        results.append({
            "name": "Strict-Transport-Security",
            "present": False,
            "status": "missing",
            "value": None,
            "recommendation": "Add Strict-Transport-Security: max-age=31536000; includeSubDomains." if is_https else "Serve over HTTPS and enable HSTS.",
        })

    # 2. Content-Security-Policy (25 pts)
    csp = lowered.get("content-security-policy")
    if csp:
        score += 25
        results.append({
            "name": "Content-Security-Policy",
            "present": True,
            "status": "pass",
            "value": csp,
            "recommendation": "CSP restricts script, style, and resource origins against XSS.",
        })
    else:
        results.append({
            "name": "Content-Security-Policy",
            "present": False,
            "status": "missing",
            "value": None,
            "recommendation": "Define a Content-Security-Policy (e.g., default-src 'self').",
        })

    # 3. X-Frame-Options (15 pts; also recognize CSP frame-ancestors)
    xfo = lowered.get("x-frame-options")
    has_frame_ancestors = bool(csp and re.search(r"(^|;)\s*frame-ancestors\b", csp, re.IGNORECASE))
    if xfo:
        score += 15
        results.append({
            "name": "X-Frame-Options",
            "present": True,
            "status": "pass",
            "value": xfo,
            "recommendation": "Clickjacking protection active.",
        })
    elif has_frame_ancestors:
        score += 15
        results.append({
            "name": "X-Frame-Options",
            "present": False,
            "status": "pass",
            "value": "Covered by CSP frame-ancestors",
            "recommendation": "Clickjacking protection is enforced via CSP frame-ancestors.",
        })
    else:
        results.append({
            "name": "X-Frame-Options",
            "present": False,
            "status": "missing",
            "value": None,
            "recommendation": "Add X-Frame-Options: DENY or SAMEORIGIN to prevent clickjacking.",
        })

    # 4. X-Content-Type-Options (15 pts)
    xcto = lowered.get("x-content-type-options")
    if xcto and "nosniff" in xcto.lower():
        score += 15
        results.append({
            "name": "X-Content-Type-Options",
            "present": True,
            "status": "pass",
            "value": xcto,
            "recommendation": "MIME-type sniffing is disabled.",
        })
    elif xcto:
        results.append({
            "name": "X-Content-Type-Options",
            "present": True,
            "status": "warn",
            "value": xcto,
            "recommendation": "Set value explicitly to nosniff.",
        })
    else:
        results.append({
            "name": "X-Content-Type-Options",
            "present": False,
            "status": "missing",
            "value": None,
            "recommendation": "Add X-Content-Type-Options: nosniff.",
        })

    # 5. Referrer-Policy (10 pts)
    ref_pol = lowered.get("referrer-policy")
    if ref_pol:
        score += 10
        results.append({
            "name": "Referrer-Policy",
            "present": True,
            "status": "pass",
            "value": ref_pol,
            "recommendation": "Referrer leakage is controlled.",
        })
    else:
        results.append({
            "name": "Referrer-Policy",
            "present": False,
            "status": "missing",
            "value": None,
            "recommendation": "Add Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
        })

    # 6. Permissions-Policy (10 pts)
    perm_pol = lowered.get("permissions-policy")
    if perm_pol:
        score += 10
        results.append({
            "name": "Permissions-Policy",
            "present": True,
            "status": "pass",
            "value": perm_pol,
            "recommendation": "Browser feature access is restricted.",
        })
    else:
        results.append({
            "name": "Permissions-Policy",
            "present": False,
            "status": "missing",
            "value": None,
            "recommendation": "Add Permissions-Policy to restrict camera, microphone, and geolocation APIs.",
        })

    info_leaks: list[str] = []
    for leak_key, label in (("server", "Server"), ("x-powered-by", "X-Powered-By")):
        if lowered.get(leak_key):
            info_leaks.append(f"{label}: {lowered[leak_key]}")

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 35:
        grade = "D"
    else:
        grade = "F"

    return {
        "score": score,
        "grade": grade,
        "headers": results,
        "info_leaks": info_leaks,
    }


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Ensure every HTTP redirect target also passes public-IP SSRF checks."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _validate_public_target(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def inspect_security_headers(url: str, timeout: float = 6.0) -> dict:
    """Fetch response headers and TLS details for a public HTTP/HTTPS target."""
    normalized_url, scheme, host, port = _validate_public_target(url)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("Timeout must be a number of seconds.")
    timeout_value = min(max(float(timeout), 1.0), MAX_HEADER_TIMEOUT_SECONDS)

    opener = urllib.request.build_opener(_SafeRedirectHandler())
    request = urllib.request.Request(
        normalized_url,
        headers={"User-Agent": "SOCbox-HeaderAudit/3.0", "Accept": "text/html,*/*;q=0.8"},
        method="GET",
    )

    try:
        with opener.open(request, timeout=timeout_value) as response:
            status_code = int(getattr(response, "status", 200))
            final_url = str(response.geturl())
            raw_headers = dict(response.headers.items())
    except urllib.error.HTTPError as exc:
        status_code = int(exc.code)
        final_url = str(exc.geturl() or normalized_url)
        raw_headers = dict(exc.headers.items()) if exc.headers else {}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ValueError(f"Could not reach target {host}: {exc}") from exc

    final_parts = urlsplit(final_url)
    final_scheme = final_parts.scheme.lower()
    final_host = final_parts.hostname or host
    final_port = final_parts.port or (443 if final_scheme == "https" else 80)

    if final_scheme == "https":
        tls_info = _inspect_tls(final_host, final_port, timeout_value)
    else:
        tls_info = {
            "enabled": False,
            "verified": False,
            "protocol": "None (HTTP)",
            "cipher": "Unencrypted",
            "subject": final_host,
            "issuer": "None",
            "not_before": "",
            "not_after": "",
            "days_remaining": None,
            "san_count": 0,
            "verification_error": "Target responded over plain HTTP without TLS encryption.",
        }

    evaluation = evaluate_security_headers(raw_headers, is_https=(final_scheme == "https"))
    return {
        "url": normalized_url,
        "final_url": final_url,
        "status_code": status_code,
        "score": evaluation["score"],
        "grade": evaluation["grade"],
        "tls": tls_info,
        "headers": evaluation["headers"],
        "info_leaks": evaluation["info_leaks"],
        "disclaimer": "Inspects HTTP response headers and the TLS certificate presented by the server. Header presence alone does not validate full policy strength.",
    }


def scan_phishing_url(url: str) -> dict:
    """Score suspicious URL indicators locally; this is not a reputation lookup."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Enter a URL to inspect.")
    raw = url.strip()
    if any(char.isspace() or ord(char) < 33 or ord(char) == 127 for char in raw):
        raise ValueError("URL must not contain spaces or control characters; percent-encode spaces.")
    if len(raw) > 4096:
        raise ValueError("URL is too long (maximum 4096 characters).")

    candidate = raw if "://" in raw else "//" + raw
    try:
        parsed = urlsplit(candidate)
        host = parsed.hostname
        _ = parsed.port
    except ValueError as exc:
        raise ValueError("The URL could not be parsed. Check its format.") from exc
    if not host:
        raise ValueError("Enter a URL with a hostname, such as https://example.com.")

    score = 0
    reasons: list[str] = []

    def flag(points: int, message: str) -> None:
        nonlocal score
        if message not in reasons:
            score += points
            reasons.append(message)

    scheme = parsed.scheme.lower()
    if scheme and scheme not in {"http", "https"}:
        flag(35, "The link uses a non-web URL scheme.")
    elif scheme == "http":
        flag(20, "The link uses HTTP rather than encrypted HTTPS.")
    elif not scheme:
        flag(5, "No URL scheme was supplied; verify the destination before opening it.")

    if parsed.username is not None or parsed.password is not None:
        flag(40, "The URL embeds user information before the hostname, a common deception pattern.")

    normalized_host = host.lower().rstrip(".")
    if "xn--" in normalized_host:
        flag(25, "The hostname contains a punycode label that may disguise look-alike characters.")
    if any(ord(char) > 127 for char in host):
        flag(15, "The hostname contains non-ASCII characters; check for look-alike letters.")

    try:
        ipaddress.ip_address(normalized_host.strip("[]"))
        flag(25, "The destination is an IP address instead of a recognizable domain name.")
    except ValueError:
        pass

    labels = [label for label in normalized_host.split(".") if label]
    if len(labels) >= 6:
        flag(10, "The hostname has many subdomain labels.")
    if normalized_host.count("-") >= 3:
        flag(10, "The hostname contains several hyphens.")
    matched_terms = sorted(term for term in SUSPICIOUS_TERMS if term in labels)
    if matched_terms:
        shown = ", ".join(matched_terms[:3])
        flag(min(21, 7 * min(len(matched_terms), 3)), f"The hostname includes sensitive-action wording: {shown}.")

    if len(raw) > 160:
        flag(8, "The URL is unusually long.")
    redirect_keys = {"redirect", "redirect_url", "return", "continue", "next", "url"}
    try:
        query_keys = {key.lower() for key, _value in parse_qsl(parsed.query, keep_blank_values=True)}
    except ValueError:
        query_keys = set()
    if query_keys & redirect_keys:
        flag(8, "The URL has a redirect-style query parameter; inspect where it leads.")

    score = min(score, 100)
    if score >= 60:
        risk = "High"
    elif score >= 30:
        risk = "Elevated"
    elif score >= 15:
        risk = "Caution"
    else:
        risk = "Low signal"
    if not reasons:
        reasons.append("No obvious indicators were found by these basic checks.")

    return {
        "url": raw,
        "hostname": host,
        "score": score,
        "risk": risk,
        "reasons": reasons,
        "disclaimer": "Heuristic only: no website was contacted and no threat-intelligence or reputation service was queried. A low signal does not prove a link is safe.",
    }


def parse_port_spec(spec: str | Sequence[int]) -> list[int]:
    """Parse a comma-separated port list/ranges, capped at 128 unique ports."""
    values: list[int] = []
    if isinstance(spec, str):
        tokens = [token.strip() for token in spec.split(",") if token.strip()]
        if not tokens:
            raise ValueError("Enter at least one port (for example: 22,80,443).")
        for token in tokens:
            if "-" in token:
                parts = token.split("-")
                if len(parts) != 2 or not all(part.strip().isdigit() for part in parts):
                    raise ValueError(f"Invalid port range: {token}.")
                start, end = (int(part.strip()) for part in parts)
                if start > end:
                    raise ValueError(f"Port range must increase: {token}.")
                if end - start + 1 > MAX_PORTS:
                    raise ValueError(f"Each scan is limited to {MAX_PORTS} ports.")
                values.extend(range(start, end + 1))
            else:
                if not token.isdigit():
                    raise ValueError(f"Invalid port number: {token}.")
                values.append(int(token))
            if len(set(values)) > MAX_PORTS:
                raise ValueError(f"Each scan is limited to {MAX_PORTS} unique ports.")
    elif isinstance(spec, (list, tuple)):
        values = list(spec)
        if not values:
            raise ValueError("Enter at least one port.")
        if len(values) > MAX_PORTS:
            raise ValueError(f"Each scan is limited to {MAX_PORTS} ports.")
    else:
        raise ValueError("Ports must be a comma-separated string or a list of integers.")

    ports: list[int] = []
    for port in values:
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("Ports must be integers from 1 through 65535.")
        if port not in ports:
            ports.append(port)
    if not ports:
        raise ValueError("Enter at least one port.")
    if len(ports) > MAX_PORTS:
        raise ValueError(f"Each scan is limited to {MAX_PORTS} unique ports.")
    return ports


def _authorized_address(target: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if not isinstance(target, str) or not target.strip():
        raise ValueError("Enter a single localhost or private-network IP address.")
    value = target.strip()
    if value.lower() == "localhost":
        value = "127.0.0.1"
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError("Only IP literals or the name localhost are accepted; DNS names and CIDR ranges are not scanned.") from exc

    if address.is_multicast or address.is_unspecified or address.is_reserved:
        raise ValueError("That address is not an eligible scan target.")
    if address.is_loopback or address.is_link_local:
        return address
    if isinstance(address, ipaddress.IPv4Address):
        private_ranges = (
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"),
        )
        if any(address in network for network in private_ranges):
            return address
    elif address in ipaddress.ip_network("fc00::/7"):
        return address
    raise ValueError("Target must be localhost or a private/link-local IP address; public addresses are blocked.")


def _probe(address: ipaddress.IPv4Address | ipaddress.IPv6Address, port: int, timeout: float) -> bool:
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    endpoint = (str(address), port, 0, 0) if address.version == 6 else (str(address), port)
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex(endpoint) == 0


def scan_ports(target: str, ports: str | Sequence[int], timeout: float = 0.5) -> dict:
    """TCP-connect scan a single private/local IP for at most 128 requested ports."""
    address = _authorized_address(target)
    parsed_ports = parse_port_spec(ports)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("Timeout must be a number of seconds.")
    timeout_value = min(max(float(timeout), 0.1), MAX_TIMEOUT_SECONDS)

    with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(parsed_ports))) as executor:
        states = list(executor.map(lambda port: _probe(address, port, timeout_value), parsed_ports))
    open_ports = [port for port, is_open in zip(parsed_ports, states) if is_open]
    return {
        "target": str(address),
        "checked": len(parsed_ports),
        "open_ports": open_ports,
        "closed_or_filtered": len(parsed_ports) - len(open_ports),
        "scope": "Single local/private IP only; no DNS resolution or CIDR scanning.",
    }
