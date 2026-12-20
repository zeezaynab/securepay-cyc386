# Kubernetes manifests & Helm charts — owner: P3

Images from P1: `securepay/transfer-service`, `securepay/audit-consumer` (port 8000, probes `/healthz` and `/readyz`, runs as UID 10001, needs a writable `/tmp` emptyDir).
