"""TLS certificate inspection utilities."""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional


@dataclass(frozen=True)
class CertInfo:
    hostname: str
    issuer: str
    not_after: datetime
    days_remaining: int
    subject: str


def _parse_cert_date(value: str) -> datetime:
    # OpenSSL returns dates like 'Jan  1 12:00:00 2026 GMT'
    return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)


def check_certificate(hostname: str, port: int = 443, timeout: float = 10.0) -> CertInfo:
    """Fetch and parse the peer certificate for a hostname."""
    context = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as tls:
            cert = tls.getpeercert()

    not_after = _parse_cert_date(cert["notAfter"])
    now = datetime.now(timezone.utc)
    days_remaining = (not_after - now).days

    issuer_parts = cert.get("issuer", ())
    issuer = ", ".join(f"{k}={v}" for part in issuer_parts for k, v in part)
    subject_parts = cert.get("subject", ())
    subject = ", ".join(f"{k}={v}" for part in subject_parts for k, v in part)

    return CertInfo(
        hostname=hostname,
        issuer=issuer,
        not_after=not_after,
        days_remaining=days_remaining,
        subject=subject,
    )


def is_expiring_soon(cert: CertInfo, warn_days: int) -> bool:
    return cert.days_remaining <= warn_days


def is_expired(cert: CertInfo) -> bool:
    return cert.days_remaining < 0
