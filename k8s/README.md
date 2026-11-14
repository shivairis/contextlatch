# SessionLock Kubernetes Deployment

Kubernetes manifests for deploying SessionLock Enterprise on EKS/GKE/AKS.

## Structure

```
k8s/
├── base/                    # Base configuration
│   ├── namespace.yaml
│   ├── configmap.yaml
│   ├── secret.yaml
│   ├── rbac.yaml
│   ├── deployment-api.yaml
│   ├── deployment-worker.yaml
│   ├── deployment-frontend.yaml
│   ├── service.yaml
│   ├── ingress.yaml
│   ├── hpa.yaml
│   └── kustomization.yaml
├── overlays/
│   ├── dev/                 # Development environment
│   │   └── kustomization.yaml
│   ├── staging/             # Staging environment
│   │   └── kustomization.yaml
│   └── prod/                # Production environment
│       ├── kustomization.yaml
│       ├── ingress-patch.yaml
│       ├── network-policy.yaml
│       └── pod-disruption-budget.yaml
└── README.md
```

## Prerequisites

- Kubernetes 1.28+
- kubectl configured
- kustomize (built into kubectl)
- Helm 3.x (for dependencies)
- cert-manager for TLS
- NGINX Ingress Controller
- External DNS (optional)

## Quick Start

### Development

```bash
# Apply development overlay
kubectl apply -k k8s/overlays/dev

# Check status
kubectl get all -n sessionlock-dev

# View logs
kubectl logs -n sessionlock-dev -l app=sessionlock-api -f
```

### Staging

```bash
kubectl apply -k k8s/overlays/staging
kubectl get all -n sessionlock-staging
```

### Production

```bash
# Review and update secrets first!
kubectl apply -k k8s/overlays/prod

# Verify deployment
kubectl get all -n sessionlock
kubectl get hpa -n sessionlock
kubectl get pdb -n sessionlock
kubectl get networkpolicy -n sessionlock
```

## Configuration

### Secrets

Update `k8s/base/secret.yaml` with production values:

```bash
# Generate secure secrets
openssl rand -base64 64  # SESSIONLOCK_SECRET_KEY
openssl rand -base64 32  # SESSIONLOCK_ENCRYPTION_KEY
openssl rand -base64 48  # SESSIONLOCK_JWT_SECRET
```

### External Dependencies

Deploy required infrastructure:

```bash
# PostgreSQL (use Cloud SQL / RDS / managed service)
helm repo add bitnami https://charts.bitnami.com/bitnami
helm install postgresql bitnami/postgresql -n sessionlock

# Redis (use ElastiCache / Memorystore / managed service)
helm install redis bitnami/redis -n sessionlock

# cert-manager for TLS
kubectl apply -f https://github.com/cert-manager/cert-manager/releases/download/v1.13.0/cert-manager.yaml

# NGINX Ingress
helm repo add ingress-nginx https://kubernetes.github.io/ingress-nginx
helm install ingress-nginx ingress-nginx/ingress-nginx -n ingress-nginx
```

### GeoIP Databases

Mount MaxMind databases as volume:

```yaml
# In deployment-api.yaml
volumeMounts:
  - name: geoip-data
    mountPath: /data
    readOnly: true
volumes:
  - name: geoip-data
    configMap:
      name: geoip-databases
```

## Multi-Region Deployment

For multi-region active-active:

1. Deploy to each region with region-specific overlays
2. Use Global Load Balancer (AWS Global Accelerator, Cloudflare, GCP Global LB)
3. Configure PostgreSQL multi-region (Cloud SQL, Aurora Global Database)
4. Use Redis Cluster with cross-region replication
5. Set `SESSIONLOCK_DATA_RESIDENCY` per region

## Monitoring

Deploy Prometheus Operator and ServiceMonitors:

```bash
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts
helm install prometheus prometheus-community/kube-prometheus-stack -n monitoring
```

ServiceMonitors are auto-discovered via annotations.

## Scaling

HPA configured for:
- CPU > 70% → scale up
- Memory > 80% → scale up
- Custom metrics (queue depth, request latency) can be added

## Security

- All containers run as non-root (UID 1000)
- Network policies restrict inter-pod communication
- Pod disruption budgets ensure availability
- Secrets managed via Kubernetes Secrets (consider Vault/Sealed Secrets)
- TLS termination at ingress
- Rate limiting at ingress level

## Updates

```bash
# Update image tags
cd k8s/overlays/prod
kustomize edit set image sessionlock/api=sessionlock/api:v1.0.1
kustomize edit set image sessionlock/worker=sessionlock/worker:v1.0.1
kustomize edit set image sessionlock/frontend=sessionlock/frontend:v1.0.1

# Apply
kubectl apply -k .
```

## Rollback

```bash
kubectl rollout undo deployment/sessionlock-api -n sessionlock
kubectl rollout undo deployment/sessionlock-frontend -n sessionlock
kubectl rollout undo deployment/sessionlock-worker -n sessionlock
```

## Troubleshooting

```bash
# Check pod status
kubectl describe pod -n sessionlock -l app=sessionlock-api

# Check events
kubectl get events -n sessionlock --sort-by='.lastTimestamp'

# Check logs
kubectl logs -n sessionlock -l app=sessionlock-api --tail=100 -f

# Check metrics
kubectl port-forward -n sessionlock svc/sessionlock-api 9090:9090
curl localhost:9090/metrics
```