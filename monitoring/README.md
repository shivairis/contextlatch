# SessionLock Monitoring Stack

Complete observability stack for SessionLock Enterprise using Prometheus, Grafana, and Alertmanager.

## Architecture

```
┌─────────────────┐     ┌──────────────────┐     ┌─────────────────┐
│   Prometheus    │────▶│    Alertmanager  │────▶│  Notification   │
│  (Metrics &     │     │   (Routing &     │     │  (Slack, Email, │
│   Alerting)     │     │   Deduplication) │     │   PagerDuty)    │
└─────────────────┘     └──────────────────┘     └─────────────────┘
         │
         ▼
┌─────────────────┐
│    Grafana      │
│  (Dashboards)   │
└─────────────────┘
```

## Components

### Prometheus
- **Config**: `prometheus/prometheus.yaml`
- **Rules**: `prometheus/rules/sessionlock-alerts.yaml`
- **ServiceMonitors**: `prometheus/servicemonitors.yaml`
- **Retention**: 30d (configurable)
- **Storage**: 50Gi PVC (configure in Prometheus Operator)

### Alertmanager
- **Config**: `alertmanager/config.yaml`
- **Routes**: By severity (critical/warning) and team (security/ml/compliance/platform)
- **Receivers**: Slack, Email, PagerDuty
- **Inhibition**: Critical alerts suppress warning alerts for same issue

### Grafana
- **Dashboards**: `grafana/dashboards/`
  - `sessionlock-overview.json` - General health & session metrics
  - `sessionlock-ml.json` - ML model performance & drift
  - `sessionlock-security.json` - Threat intel, device fingerprinting, WebAuthn
  - `sessionlock-infrastructure.json` - Kubernetes, DB, Redis, resources
  - `sessionlock-compliance.json` - Compliance frameworks, audit logs, policies
- **Datasource**: Prometheus (auto-provisioned)

## Deployment

### Prerequisites
```bash
# Add Helm repos
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts
helm repo add grafana https://grafana.github.io/helm-charts
helm repo update
```

### Install Prometheus Stack
```bash
# Create namespace
kubectl create namespace monitoring

# Install kube-prometheus-stack (includes Prometheus, Alertmanager, Grafana, node-exporter, kube-state-metrics)
helm install prometheus prometheus-community/kube-prometheus-stack \
  -n monitoring \
  -f monitoring/prometheus/values.yaml \
  --set prometheus.prometheusSpec.retention=30d \
  --set prometheus.prometheusSpec.storageSpec.volumeClaimTemplate.spec.resources.requests.storage=50Gi \
  --set alertmanager.alertmanagerSpec.storage.volumeClaimTemplate.spec.resources.requests.storage=10Gi \
  --set grafana.persistence.enabled=true \
  --set grafana.persistence.size=10Gi

# Apply custom configs
kubectl apply -f monitoring/prometheus/prometheus.yaml
kubectl apply -f monitoring/prometheus/rules/
kubectl apply -f monitoring/prometheus/servicemonitors.yaml
kubectl apply -f monitoring/alertmanager/alertmanager.yaml
```

### Import Grafana Dashboards
```bash
# Dashboards are auto-discovered via ConfigMap labels
# Or import manually via Grafana UI:
# 1. Go to Dashboards > Import
# 2. Upload JSON files from monitoring/grafana/dashboards/
```

### Verify Deployment
```bash
# Check Prometheus
kubectl port-forward -n monitoring svc/prometheus-kube-prometheus-prometheus 9090:9090
# Open http://localhost:9090

# Check Alertmanager
kubectl port-forward -n monitoring svc/prometheus-kube-prometheus-alertmanager 9093:9093
# Open http://localhost:9093

# Check Grafana
kubectl port-forward -n monitoring svc/prometheus-grafana 3000:80
# Open http://localhost:3000 (admin / prom-operator)
```

## Key Metrics

### Session Metrics
| Metric | Type | Description |
|--------|------|-------------|
| `sessionlock_sessions_active` | Gauge | Currently active sessions |
| `sessionlock_sessions_created_total` | Counter | Total sessions created |
| `sessionlock_sessions_revoked_total` | Counter | Sessions revoked (with reason label) |
| `sessionlock_sessions_risk_total` | Counter | Sessions by risk level (low/medium/high/critical) |
| `sessionlock_decisions_total` | Counter | Policy decisions (ALLOW/STEP_UP/RESTRICT/REVOKE) |
| `sessionlock_session_risk_score` | Gauge | Risk score per session |

### API Metrics
| Metric | Type | Description |
|--------|------|-------------|
| `sessionlock_http_requests_total` | Counter | HTTP requests (handler, method, status labels) |
| `sessionlock_http_request_duration_seconds` | Histogram | Request latency |
| `up` | Gauge | Service availability |

### ML Metrics
| Metric | Type | Description |
|--------|------|-------------|
| `sessionlock_ml_inference_duration_seconds` | Histogram | Model inference latency |
| `sessionlock_ml_predictions_total` | Counter | Predictions by decision |
| `sessionlock_ml_model_drift_score` | Gauge | Data drift detection (0-1) |
| `sessionlock_ml_feature_importance` | Gauge | SHAP feature importance |
| `sessionlock_ml_model_accuracy_advisory` | Gauge | Advisory accuracy (no guarantees) |

### Security Metrics
| Metric | Type | Description |
|--------|------|-------------|
| `sessionlock_threat_intel_indicator_matches_total` | Counter | Threat indicator matches |
| `sessionlock_threat_intel_feed_status` | Gauge | Feed health (1=healthy) |
| `sessionlock_device_fingerprint_anomalies_total` | Counter | Device anomalies by type |
| `sessionlock_device_trust_score` | Gauge | Device trust score (0-100) |
| `sessionlock_webauthn_*` | Counter | WebAuthn registrations/authentications/failures |

### Infrastructure Metrics
| Metric | Type | Description |
|--------|------|-------------|
| `container_cpu_usage_seconds_total` | Counter | CPU usage per container |
| `container_memory_working_set_bytes` | Gauge | Memory usage per container |
| `pg_stat_database_numbackends` | Gauge | PostgreSQL connections |
| `redis_memory_used_bytes` | Gauge | Redis memory usage |
| `kube_hpa_status_desired_replicas` | Gauge | HPA desired replicas |

## Alerting

### Critical Alerts (page immediately)
- `SessionlockAPIDown` - API unavailable
- `SessionlockHighRiskSessions` - >10 high-risk sessions/sec
- `SessionlockThreatIntelIndicatorMatch` - Known threat indicator matched
- `SessionlockSessionRevocationsSpike` - Unusual revocation rate

### Warning Alerts (notify within 5m)
- `SessionlockAPIHighErrorRate` - >5% 5xx errors
- `SessionlockAPIHighLatency` - p95 > 2s
- `SessionlockMLModelDrift` - Drift score > 0.3
- `SessionlockWorkerQueueBacklog` - >1000 jobs queued
- `SessionlockDatabaseConnectionsHigh` - >80% connections used
- `SessionlockRedisMemoryHigh` - >85% memory used

### Team Routing
| Team | Slack Channel | PagerDuty |
|------|---------------|-----------|
| security | #sessionlock-security | Yes (critical) |
| ml | #sessionlock-ml | No |
| compliance | #sessionlock-compliance | No |
| platform | #sessionlock-platform | Yes (critical) |

## Troubleshooting

### Prometheus not scraping
```bash
# Check service monitors
kubectl get servicemonitor -n monitoring

# Check pod annotations
kubectl get pods -n sessionlock -o yaml | grep prometheus.io

# Check Prometheus targets
curl http://localhost:9090/api/v1/targets
```

### Alerts not firing
```bash
# Check Alertmanager config
kubectl get configmap alertmanager-config -n monitoring -o yaml

# Check alert rules
kubectl get prometheusrule -n monitoring

# View Alertmanager logs
kubectl logs -n monitoring alertmanager-0
```

### High cardinality
```bash
# Check metric cardinality
curl http://localhost:9090/api/v1/label/__name__/values | jq '.data | length'

# Reduce label cardinality in code
# Avoid: user_id, session_id, ip_address as labels
# Use: risk_level, decision, handler, status_code
```

## Maintenance

### Upgrade Prometheus Stack
```bash
helm upgrade prometheus prometheus-community/kube-prometheus-stack -n monitoring -f monitoring/prometheus/values.yaml
```

### Backup Grafana Dashboards
```bash
# Export via API
curl -H "Authorization: Bearer $GRAFANA_API_KEY" \
  http://localhost:3000/api/search\?type\=dash-db | jq '.[] | .uri' | xargs -I {} curl -H "Authorization: Bearer $GRAFANA_API_KEY" http://localhost:3000/api/dashboards{} > dashboards-backup.json
```

### Rotate Alertmanager Secrets
```bash
kubectl create secret generic alertmanager-secrets \
  --from-literal=slack_webhook_url=$SLACK_WEBHOOK_URL \
  --from-literal=pagerduty_service_key=$PAGERDUTY_SERVICE_KEY \
  --from-literal=smtp_password=$SMTP_PASSWORD \
  -n monitoring --dry-run=client -o yaml | kubectl apply -f -
```