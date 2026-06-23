# tls-cert-watchdog

A small Python service that checks TLS certificate expiry for a list of domains and fires webhook alerts when certs are close to expiring.

I built this after one too many "why is the site down?" incidents that turned out to be an expired cert nobody noticed until users complained.

## Features

- Batch-check multiple hostnames from a JSON config
- Configurable warning threshold (default: 30 days)
- Optional webhook alerts with structured JSON payloads
- Docker image for cron-style or long-running deployments

## Quick start

```bash
pip install -r requirements.txt
python -m src.main --config domains.json --warn-days 30
```

With webhook:

```bash
python -m src.main --config domains.json --webhook https://hooks.example.com/cert-alerts
```

## Docker

```bash
docker compose up --build
```

Set `WEBHOOK_URL` in your environment or `.env` file for alert delivery.

## Config format

`domains.json`:

```json
{
  "domains": ["api.example.com", "www.example.com"]
}
```

## Webhook payload

```json
{
  "level": "warning",
  "message": "Certificate for api.example.com expires in 12 days",
  "hostname": "api.example.com",
  "issuer": "CN=Let's Encrypt",
  "not_after": "2026-07-01T12:00:00+00:00",
  "days_remaining": 12
}
```

## Development

```bash
pip install -r requirements-dev.txt
pytest tests/ -v
```

## License

MIT
