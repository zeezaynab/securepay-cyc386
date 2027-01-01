# Kubernetes (P3)
Run everything with `./scripts/p3.sh` (it prints the order of the stages).

- `kind-config.yaml`: local one-node cluster
- `charts/securepay/`: Helm chart with all six workloads, 8 NetworkPolicies, RBAC, RuntimeClass
- `policies/`: Kyverno policies (enforced in the `securepay` namespace)
- `tests/`: pods that must be rejected, and the intruder pod for the network test
