# AegisBank

**A defensive banking telemetry correlation and threat-triage prototype, built in Rust.**

AegisBank ingests offline JSON Lines security events and correlates signals that may indicate account takeover, credential stuffing, payment abuse, endpoint threats, bulk data export, or coordinated beneficiary networks.

It is a local defensive analytics prototype: it does not connect to bank systems, execute attacks, or automatically block customers or transactions.

## Detection rules

| Rule | Initial trigger |
|---|---|
| Account credential stuffing | 5+ failed logins for one account |
| IP authentication spray | 8+ failed logins from one IP |
| Account takeover sequence | Password reset → new device → payment |
| Reset then new device | Password reset followed by device enrollment |
| High-value transfer | Payment/transfer >= 10,000 |
| Shared beneficiary network | 3+ distinct sending accounts |\n| Rapid transfer burst | 3+ transfers totaling at least 5,000 within 10 minutes (RFC3339 timestamps) |
| Bulk data export | Export of 1,000+ records |
| Endpoint threat indicator | Malware/endpoint detection event |

Thresholds are intentionally visible in code and should be calibrated to the environment. These are triage signals, not proof of malicious activity.

## Quick start

```bash
cargo run --release -- sample-data/banking-events.jsonl
cargo run --release -- sample-data/banking-events.jsonl --json
cargo test
```

## Event format

One JSON object per line. Supported fields:

```json
{"timestamp":"2026-01-01T10:00:00Z","event_type":"login_failed","account_id":"acct-1001","actor_id":"customer","ip":"203.0.113.10","device_id":"browser-1","amount":0,"beneficiary_id":"","records":0}
```

Recognized event types include `login_failed`, `auth_failure`, `password_reset`, `device_enrolled`, `new_device`, `payment`, `transfer`, `data_export`, `bulk_export`, `malware_alert`, and `endpoint_detection`.

Missing fields default to empty/zero. Timestamps are parsed as RFC3339 for the 10-minute rapid-transfer rule. Other sequence rules still use input order. Invalid or missing timestamps are ignored by time-window detection.

## Architecture

- **Ingestion:** JSONL parser with line-specific error reporting.
- **Normalization:** stable event schema with optional fields.
- **Correlation:** account, IP, device, payment and beneficiary pivots.
- **Risk triage:** explainable rule, severity, score and event-index evidence.
- **Output:** readable terminal report or JSON for downstream case tooling.

## Security and privacy

- Run locally on sanitized or synthetic telemetry.
- Do not upload customer records, credentials, payment data, or personal information to public repositories.
- Treat IP addresses and account identifiers as sensitive data.
- Alerts require analyst review and corroboration.
- Never use these prototype rules as the sole basis for denying service, freezing funds, or taking other consequential action.

## Roadmap

- Time-windowed correlation and late/out-of-order event handling
- Configurable rules and per-institution thresholds
- Graph-based entity relationships and case timelines
- Threat-intelligence enrichment with source provenance
- Streaming ingestion adapters and SIEM integrations
- RBAC, audit trails, retention controls and analyst workflow

MIT licensed.
