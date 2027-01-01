# Namespaces. The labels switch on Pod Security Standards "restricted" (enforced by the API server).
locals {
  pss_restricted = {
    "pod-security.kubernetes.io/enforce" = "restricted"
    "pod-security.kubernetes.io/warn"    = "restricted"
    "pod-security.kubernetes.io/audit"   = "restricted"
  }
}

resource "kubernetes_namespace_v1" "this" {
  for_each = toset(["securepay", "monitoring"])
  metadata {
    name   = each.key
    labels = local.pss_restricted
  }
}

# The app's secret is filled from Vault, which is the source of truth.
resource "kubernetes_secret_v1" "app" {
  metadata {
    name      = "securepay-secrets"
    namespace = kubernetes_namespace_v1.this["securepay"].metadata[0].name
  }
  data = {
    POSTGRES_PASSWORD           = jsondecode(vault_kv_secret_v2.app.data_json)["POSTGRES_PASSWORD"]
    REDIS_PASSWORD              = jsondecode(vault_kv_secret_v2.app.data_json)["REDIS_PASSWORD"]
    KC_BOOTSTRAP_ADMIN_PASSWORD = jsondecode(vault_kv_secret_v2.app.data_json)["KC_BOOTSTRAP_ADMIN_PASSWORD"]
  }
}

resource "kubernetes_secret_v1" "grafana" {
  metadata {
    name      = "grafana-admin"
    namespace = kubernetes_namespace_v1.this["monitoring"].metadata[0].name
  }
  data = {
    GF_SECURITY_ADMIN_PASSWORD = jsondecode(vault_kv_secret_v2.app.data_json)["GRAFANA_ADMIN_PASSWORD"]
  }
}
