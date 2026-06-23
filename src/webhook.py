"""Webhook alert delivery."""

from __future__ import annotations

import json
from typing import Any, Dict, Optional

import requests

from .checker import CertInfo


def build_alert_payload(cert: CertInfo, level: str, message: str) -> Dict[str, Any]:
    return {
        "level": level,
        "message": message,
        "hostname": cert.hostname,
        "issuer": cert.issuer,
        "not_after": cert.not_after.isoformat(),
        "days_remaining": cert.days_remaining,
    }


def send_webhook(
    url: str,
    cert: CertInfo,
    level: str,
    message: str,
    timeout: float = 10.0,
    session: Optional[requests.Session] = None,
) -> requests.Response:
    payload = build_alert_payload(cert, level, message)
    client = session or requests
    response = client.post(
        url,
        data=json.dumps(payload),
        headers={"Content-Type": "application/json"},
        timeout=timeout,
    )
    response.raise_for_status()
    return response
