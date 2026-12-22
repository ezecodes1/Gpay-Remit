# Uptime Monitoring — Gpay-Remit

> Issue [#280](https://github.com/parkerwinner/Gpay-Remit/issues/280) — External uptime monitoring via UptimeRobot

## Prometheus alerts

Prometheus rules are defined in `monitoring/alerts.yml`, and delivery routing
is configured in `monitoring/alertmanager.yml`.

| Severity | Meaning | Examples |
|---|---|---|
| `critical` | Immediate production impact or likely outage | 5xx error rate, Redis unavailable |
| `warning` | Degraded service or approaching capacity | Database pool usage, webhook failures, API latency |

The rules fire for:

- HTTP 5xx error ratio above 5% for 5 minutes
- Database connection usage above 80% for 5 minutes
- Redis unavailable for 1 minute
- Stellar Horizon unreachable for 1 minute (`monitoring/stellar-horizon-alerts.yml`)
- Webhook failure ratio above 20% for 5 minutes
- API p99 latency above 1 second for 5 minutes

Alertmanager receivers are intentionally empty placeholders; configure real
Slack, PagerDuty, email, or webhook integrations before production use.

## Status

| Monitor | Status |
|---|---|
| Overall | [![Uptime Robot status](https://img.shields.io/uptimerobot/status/REPLACE_WITH_MONITOR_ID?label=Overall&style=flat-square)](https://status.gpay-remit.example.com) |
| Health Check | [![Uptime Robot ratio](https://img.shields.io/uptimerobot/ratio/REPLACE_WITH_HEALTH_MONITOR_ID?style=flat-square&label=Health)](https://status.gpay-remit.example.com) |
| Frontend | [![Uptime Robot ratio](https://img.shields.io/uptimerobot/ratio/REPLACE_WITH_FRONTEND_MONITOR_ID?style=flat-square&label=Frontend)](https://status.gpay-remit.example.com) |
| API | [![Uptime Robot ratio](https://img.shields.io/uptimerobot/ratio/REPLACE_WITH_API_MONITOR_ID?style=flat-square&label=API)](https://status.gpay-remit.example.com) |

Replace each `REPLACE_WITH_*_MONITOR_ID` badge URL parameter with the numeric
monitor ID from your UptimeRobot dashboard after running the setup script.

Public status page: https://status.gpay-remit.example.com

---

## Overview

All critical Gpay-Remit endpoints are monitored every **5 minutes** from
UptimeRobot's global probe network. Downtime triggers alerts via multiple
channels to ensure fast response times.

### Monitored Endpoints

| Endpoint | Type | Expected Response | Criticality |
|---|---|---|---|
| `GET /health` | Health | `200 OK` | Critical |
| `GET /health/ready` | Health | `200 OK` | Critical |
| `GET /health/live` | Health | `200 OK` | Critical |
| `GET /health/contracts` | Contracts | `200 OK` (`503` when paused/unreadable) | Critical |
| `POST /api/v1/auth/login` | Auth | `400/422` (reachability) | Critical |
| `GET /api/v1/remittances` | API | `401` (service up) | Critical |
| `GET /api/v1/fees/calculate` | API | `401` (service up) | Critical |
| `GET /api/v1/exchange-rates` | API | `401` (service up) | Critical |
| `GET /api/docs` | Docs | `200 OK` | Normal |
| `GET /api/docs/openapi.yaml` | Docs | `200 OK` + `openapi:` keyword | Normal |
| `GET /` | Frontend | `200 OK` | Critical |

### Alert Channels

| Channel | Triggers on | Escalation |
|---|---|---|
| Email (`ops-team@`) | All monitors | Manager after 15 min |
| Slack `#infra-alerts` | All monitors | `#incidents` for critical |
| PagerDuty webhook | All monitors | Auto-resolve on recovery |
| SMS (on-call) | Critical monitors only | After 5 min downtime |

---

## Setup

### Prerequisites

- UptimeRobot account (free tier supports up to 50 monitors at 5-min intervals)
- API key from: Settings → API Settings → Main API Key
- `curl` and `jq` installed

### 1. Set environment variables

```bash
export UPTIMEROBOT_API_KEY="your-main-api-key"
export EMAIL_ALERT_ADDRESS="ops-team@your-company.com"
export SLACK_WEBHOOK_URL="https://hooks.slack.com/services/T.../B.../..."
export PAGERDUTY_WEBHOOK_URL="https://events.pagerduty.com/v2/enqueue"
export SMS_PHONE_NUMBER="+1XXXXXXXXXX"
```

### 2. Run the setup script

```bash
# Preview (no API calls made)
DRY_RUN=true ./scripts/setup_monitoring.sh

# Apply
./scripts/setup_monitoring.sh
```

The script will:
1. Create alert contacts for each channel
2. Create 10 monitors covering all critical endpoints
3. Print the monitor IDs to update the badges above

### 3. (Optional) Set up a GitHub Actions secret

Store `UPTIMEROBOT_API_KEY` as a repository secret so the CI workflow can
validate the monitoring configuration on every PR.

---

## Configuration Files

| File | Purpose |
|---|---|
| `monitoring/uptimerobot.yml` | Declarative monitor definitions (IaC) |
| `monitoring/alerting.yml` | Alert channel configuration |
| `scripts/setup_monitoring.sh` | Provisioning script (UptimeRobot API v2) |
| `.github/workflows/monitoring-validation.yml` | CI: lint + content checks |

---

## CI Validation

The GitHub Actions workflow `.github/workflows/monitoring-validation.yml`
runs on every PR that touches the `monitoring/` directory and verifies:

- YAML syntax is valid (`yamllint`)
- All monitors use a 5-minute (300s) interval
- All monitors have at least one alert contact
- All required critical endpoints are present
- Setup script passes `shellcheck`
- Setup script executes successfully in `DRY_RUN` mode

---

## Runbook: Responding to Alerts

### Monitor goes DOWN

1. Check the UptimeRobot alert email/Slack for the failing URL
2. Verify manually: `curl -I https://gpay-remit.example.com/health`
3. Check pod logs: `kubectl logs -l app=gpay-remit-backend --tail=100`
4. Check k8s deployment status: `kubectl get pods -l app=gpay-remit-backend`
5. If the database is unreachable, check PostgreSQL pod status
6. Escalate to on-call if not resolved within 15 minutes

### Monitor comes back UP

UptimeRobot sends a recovery alert automatically. PagerDuty incidents are
auto-resolved. Document the incident in the team log.

### False positive (monitor shows DOWN but service is up)

1. Check UptimeRobot probe locations for network issues
2. If localised, add a comment to the incident: "False positive — regional probe issue"
3. Consider adding a second monitoring service (e.g. Freshping) for cross-validation

---

## Updating Monitors

Edit `monitoring/uptimerobot.yml` then re-run the setup script. The script
creates new monitors; to delete old ones use the UptimeRobot dashboard or
`deleteMonitor` API endpoint.

---

## Grafana Metrics Dashboard

Prometheus metrics exported by `backend/metrics/metrics.go` are visualized via the Grafana dashboard located at:
`monitoring/grafana/dashboards/gpay_remit_dashboard.json`.

### Dashboard Visualizations
- **Request Rate & Latency**: HTTP requests per second by endpoint and status code, plus median (p50), p95, and p99 latency histograms.
- **Error Rates**: 4xx client errors and 5xx server errors by endpoint, alongside system error rates by component.
- **Database Connection Pool**: Open, active in-use, and idle connection counts, as well as connection wait duration and count.
- **Redis Cache**: Cache hit ratio gauge and hits vs. misses throughput rates.
- **Webhook Deliveries**: Delivery outcomes (success vs failure) and retry/dead-letter rates.

### Provisioning
Provisioning configuration files are provided in:
- `monitoring/grafana/provisioning/dashboards/dashboards.yml`
- `monitoring/grafana/provisioning/datasources/datasources.yml`

To run Grafana locally with Prometheus:
```bash
docker compose up -d grafana
```
The dashboard is automatically provisioned and accessible at `http://localhost:3200` (or `:3000`).

## Distributed Tracing and Error Reporting

Set `OTEL_EXPORTER_OTLP_ENDPOINT` to the OTLP/HTTP endpoint exposed by Jaeger
or Tempo (for example `http://tempo:4318`) to export API, database, Redis, and
Stellar spans. Leave it empty to disable trace export. Configure
`SENTRY_DSN` to enable backend exception and panic reporting; request bodies,
cookies, authorization headers, API keys, and URL query strings are excluded
from Sentry events. Keep both values in the deployment secret/configuration
store rather than committing production values.
