# Terraform + Vault (P3)
`./scripts/p3.sh iac` installs Vault (dev mode) and applies this folder.

- `kubernetes.tf`: namespaces with Pod Security "restricted", secrets filled from Vault
- `tls.tf`: internal CA and TLS certificates for Postgres, Redis, Kafka
- `vault.tf`: KV v2, dynamic PostgreSQL users, AES-256-GCM transit key with rotation, policy, audit log

`terraform.tfstate` contains secrets. It is gitignored: never commit or share it.
Vault dev mode forgets everything when its pod restarts. Run `./scripts/p3.sh iac` again after a reboot.
