# ---------- 1. static secrets (KV v2, versioned) ----------
resource "random_password" "app" {
  for_each = toset(["POSTGRES_PASSWORD", "REDIS_PASSWORD", "KC_BOOTSTRAP_ADMIN_PASSWORD", "GRAFANA_ADMIN_PASSWORD"])
  length   = 32
  special  = false # used inside connection URLs
}

resource "vault_mount" "kv" {
  path    = "securepay"
  type    = "kv"
  options = { version = "2" }
}

resource "vault_kv_secret_v2" "app" {
  mount     = vault_mount.kv.path
  name      = "app"
  data_json = jsonencode({ for k, v in random_password.app : k => v.result })
}

# ---------- 2. dynamic secrets: short-lived PostgreSQL users ----------
resource "vault_mount" "database" {
  path = "database"
  type = "database"
}

resource "vault_database_secret_backend_connection" "postgres" {
  backend           = vault_mount.database.path
  name              = "securepay"
  allowed_roles     = ["securepay-readonly"]
  verify_connection = false # Postgres is deployed after this step

  postgresql {
    connection_url = "postgresql://{{username}}:{{password}}@postgres.securepay.svc:5432/securepay?sslmode=require"
    username       = "securepay"
    password       = random_password.app["POSTGRES_PASSWORD"].result
  }
}

resource "vault_database_secret_backend_role" "readonly" {
  backend = vault_mount.database.path
  name    = "securepay-readonly"
  db_name = vault_database_secret_backend_connection.postgres.name
  creation_statements = [
    "CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';",
    "GRANT SELECT ON ALL TABLES IN SCHEMA public TO \"{{name}}\";",
  ]
  default_ttl = 3600
  max_ttl     = 14400
}

# ---------- 3. encryption as a service with key rotation (AES-256-GCM) ----------
resource "vault_mount" "transit" {
  path = "transit"
  type = "transit"
}

resource "vault_transit_secret_backend_key" "app" {
  backend            = vault_mount.transit.path
  name               = "securepay"
  type               = "aes256-gcm96"
  auto_rotate_period = 2592000 # 30 days
  deletion_allowed   = true    # lab cluster
}

# ---------- 4. least-privilege policy and audit log ----------
resource "vault_policy" "auditor" {
  name   = "securepay-auditor"
  policy = <<-EOT
    # may only ask for a short-lived read-only database user
    path "database/creds/securepay-readonly" {
      capabilities = ["read"]
    }
  EOT
}

resource "vault_audit" "stdout" {
  type    = "file"
  options = { file_path = "stdout" }
}
