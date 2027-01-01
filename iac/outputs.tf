output "namespaces" {
  value = [for n in kubernetes_namespace_v1.this : n.metadata[0].name]
}

output "vault_paths" {
  value = {
    static_secrets  = "${vault_mount.kv.path}/app"
    dynamic_db_user = "${vault_mount.database.path}/creds/${vault_database_secret_backend_role.readonly.name}"
    encryption_key  = "${vault_mount.transit.path}/keys/${vault_transit_secret_backend_key.app.name}"
  }
}

output "tls_certificates" {
  value = { for k, c in tls_locally_signed_cert.server : k => "valid until ${c.validity_end_time}" }
}
