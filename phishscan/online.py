"""Optional network checks: SSL certificate, domain age (RDAP) and Google Safe Browsing reputation.

All of them are off unless the caller asks for `online=True`, and they refuse to connect to private,
loopback or otherwise non-public addresses (so the API can't be used to probe an internal network).
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone
from ipaddress import ip_address

TIMEOUT = float(os.getenv("PHISHSCAN_TIMEOUT", 5))
USER_AGENT = "phishscan/2.0 (+https://github.com/asmithprabhav-commits/LINK-ANALYZER)"


class BlockedTarget(Exception):
    """The host resolves to a non-public address."""


def resolve_public(host: str, port: int = 443) -> list[str]:
    """Resolve host and make sure every address is public. Returns the addresses."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise LookupError(f"DNS lookup failed for {host}") from exc
    addrs = sorted({info[4][0] for info in infos})
    if os.getenv("PHISHSCAN_ALLOW_PRIVATE") != "1":
        for a in addrs:
            if not ip_address(a.split("%")[0]).is_global:
                raise BlockedTarget(f"{host} resolves to a non-public address ({a}); online checks skipped")
    return addrs


def inspect_certificate(host: str, port: int = 443, now: datetime | None = None) -> dict:
    """Connect with full verification; on failure, report why. Never sends any HTTP request."""
    now = now or datetime.now(timezone.utc)
    addr = resolve_public(host, port)[0]
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # TLS 1.0/1.1 are obsolete; offering only those is itself a red flag
    try:
        with socket.create_connection((addr, port), timeout=TIMEOUT) as sock, \
                ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
            version = tls.version()
    except ssl.SSLCertVerificationError as exc:
        return {"valid": False, "error": exc.verify_message or str(exc)}
    except (ssl.SSLError, OSError) as exc:
        return {"valid": False, "error": f"TLS connection failed: {type(exc).__name__}"}
    not_before = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notBefore"]), timezone.utc)
    not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    return {
        "valid": True,
        "issuer": issuer.get("organizationName") or issuer.get("commonName", ""),
        "not_before": not_before.date().isoformat(),
        "not_after": not_after.date().isoformat(),
        "age_days": (now - not_before).days,
        "days_left": (not_after - now).days,
        "tls_version": version,
    }


def _get_json(url: str, data: dict | None = None) -> dict:
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, method="POST" if body else "GET",
                                 headers={"User-Agent": USER_AGENT, "Accept": "application/json, application/rdap+json",
                                          **({"Content-Type": "application/json"} if body else {})})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as res:  # noqa: S310 (https endpoints only)
        return json.loads(res.read().decode("utf-8"))


def domain_age(registrable: str, now: datetime | None = None) -> dict:
    """Registration date from RDAP (the IANA-run successor to WHOIS, via rdap.org; no API key)."""
    now = now or datetime.now(timezone.utc)
    try:
        data = _get_json(f"https://rdap.org/domain/{registrable}")
    except urllib.error.HTTPError as exc:
        return {"available": False, "error": f"RDAP returned HTTP {exc.code}"}
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return {"available": False, "error": f"RDAP lookup failed: {type(exc).__name__}"}
    for ev in data.get("events", []):
        if ev.get("eventAction") == "registration" and ev.get("eventDate"):
            created = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            return {"available": True, "registered": created.date().isoformat(), "age_days": (now - created).days}
    return {"available": False, "error": "no registration date in RDAP record"}


def safe_browsing(url: str, api_key: str | None = None) -> dict:
    """Google Safe Browsing v4 lookup. Needs GOOGLE_SAFE_BROWSING_KEY; otherwise reports 'not configured'."""
    key = api_key or os.getenv("GOOGLE_SAFE_BROWSING_KEY")
    if not key:
        return {"configured": False}
    payload = {
        "client": {"clientId": "phishscan", "clientVersion": "2.0"},
        "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                       "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                       "threatEntries": [{"url": url}]},
    }
    try:
        data = _get_json(f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}", payload)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return {"configured": True, "error": f"lookup failed: {type(exc).__name__}"}
    matches = data.get("matches", [])
    return {"configured": True, "listed": bool(matches), "threats": sorted({m["threatType"] for m in matches})}
