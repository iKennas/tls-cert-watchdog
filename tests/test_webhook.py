from datetime import datetime, timezone
from unittest.mock import MagicMock

from src.checker import CertInfo
from src.webhook import build_alert_payload, send_webhook


def test_build_alert_payload():
    cert = CertInfo(
        hostname="api.example.com",
        issuer="CN=Let's Encrypt",
        not_after=datetime(2026, 12, 1, tzinfo=timezone.utc),
        days_remaining=14,
        subject="CN=api.example.com",
    )
    payload = build_alert_payload(cert, "warning", "expires soon")
    assert payload["hostname"] == "api.example.com"
    assert payload["level"] == "warning"
    assert payload["days_remaining"] == 14


def test_send_webhook_posts_json():
    cert = CertInfo(
        hostname="api.example.com",
        issuer="CN=CA",
        not_after=datetime(2026, 12, 1, tzinfo=timezone.utc),
        days_remaining=7,
        subject="CN=api.example.com",
    )
    session = MagicMock()
    response = MagicMock()
    response.raise_for_status.return_value = None
    session.post.return_value = response

    send_webhook("https://hooks.example/alert", cert, "warning", "low TTL", session=session)

    session.post.assert_called_once()
    kwargs = session.post.call_args.kwargs
    assert kwargs["headers"]["Content-Type"] == "application/json"
