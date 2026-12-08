# Optional Prometheus / Grafana monitoring

DocuSense exposes a small, aggregate-only Prometheus endpoint at `/internal/metrics`.
It returns service-wide counts and latency only; it does not expose user names,
queries, document names, filenames, extracted passages, or PHI/financial content.

## Configure the metrics token

1. Generate a high-entropy token (at least 32 random bytes):
   `python -c "import secrets; print(secrets.token_urlsafe(48))"`
2. Store the exact token as `METRICS_BEARER_TOKEN` in AWS Secrets Manager.
3. Store the same token in `secrets/metrics_bearer_token.txt` with file permissions
   restricted to the monitoring operator. Do not commit it.
4. The monitoring job must reach `app:8000` over a private network only. Do not
   publish the app port or expose the metrics endpoint through an internet-facing
   proxy without a separate network access policy.
5. Mount `monitoring/prometheus.yml` and the token file into Prometheus, then use
   this config as the Prometheus configuration file.

## Metric names

- `docusense_documents_total`: currently indexed documents.
- `docusense_queries_24h_total`: queries during the last 24 hours.
- `docusense_failed_uploads_24h_total`: failed upload attempts during the last 24 hours.
- `docusense_query_latency_ms_24h`: mean query latency during the last 24 hours.

These are operational gauges sampled at scrape time. For detailed authorised
analytics, use the in-app Analytics & Tracking dashboard, which scopes data to
an individual user or tenant role.

## Grafana dashboard panels

Create panels with these PromQL expressions:

- Indexed documents: `docusense_documents_total`
- Queries (24h): `docusense_queries_24h_total`
- Failed uploads (24h): `docusense_failed_uploads_24h_total`
- Average query latency (24h): `docusense_query_latency_ms_24h`

Grafana and Prometheus are intentionally not bundled as public-facing services in
this reference Compose stack. Deploy them behind your organisation's private
monitoring network, with SSO, RBAC and their own secrets management.
