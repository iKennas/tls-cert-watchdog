from datetime import datetime, timedelta, timezone

from src.checker import CertInfo, is_expired, is_expiring_soon


def _cert(days: int) -> CertInfo:
    return CertInfo(
        hostname="test.example",
        issuer="CN=Test CA",
        not_after=datetime.now(timezone.utc) + timedelta(days=days),
        days_remaining=days,
        subject="CN=test.example",
    )


def test_expiring_soon_within_threshold():
    assert is_expiring_soon(_cert(10), warn_days=30) is True


def test_not_expiring_soon():
    assert is_expiring_soon(_cert(90), warn_days=30) is False


def test_expired():
    assert is_expired(_cert(-1)) is True
    assert is_expired(_cert(5)) is False
