"""TLS certificate watchdog — periodic domain checks with webhook alerts."""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from pathlib import Path
from typing import List

from .checker import CertInfo, check_certificate, is_expired, is_expiring_soon
from .webhook import send_webhook

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("tls-cert-watchdog")


def load_domains(path: Path) -> List[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    domains = data.get("domains", data)
    if not isinstance(domains, list):
        raise ValueError("domains config must be a list or {domains: [...]}")
    return [str(d).strip() for d in domains if str(d).strip()]


def evaluate_cert(cert: CertInfo, warn_days: int) -> tuple[str, str] | None:
    if is_expired(cert):
        return "critical", f"Certificate for {cert.hostname} expired {abs(cert.days_remaining)} days ago"
    if is_expiring_soon(cert, warn_days):
        return "warning", f"Certificate for {cert.hostname} expires in {cert.days_remaining} days"
    return None


def run_check(domains: List[str], warn_days: int, webhook_url: str | None) -> int:
    exit_code = 0
    for domain in domains:
        try:
            cert = check_certificate(domain)
            log.info(
                "%s: %d days remaining (expires %s)",
                cert.hostname,
                cert.days_remaining,
                cert.not_after.date(),
            )
            alert = evaluate_cert(cert, warn_days)
            if alert:
                level, message = alert
                log.warning(message)
                exit_code = 1
                if webhook_url:
                    send_webhook(webhook_url, cert, level, message)
        except OSError as exc:
            log.error("Failed to check %s: %s", domain, exc)
            exit_code = 1
    return exit_code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Monitor TLS certificate expiry for a list of domains.")
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("domains.json"),
        help="JSON file with domain list",
    )
    parser.add_argument("--warn-days", type=int, default=30, help="Alert when cert expires within N days")
    parser.add_argument("--webhook", type=str, default=None, help="Webhook URL for alerts")
    parser.add_argument("--interval", type=int, default=0, help="Re-check every N seconds (0 = once)")
    return parser


def main(argv: List[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    domains = load_domains(args.config)
    if not domains:
        log.error("No domains configured")
        return 2

    while True:
        code = run_check(domains, args.warn_days, args.webhook)
        if args.interval <= 0:
            return code
        time.sleep(args.interval)


if __name__ == "__main__":
    sys.exit(main())
