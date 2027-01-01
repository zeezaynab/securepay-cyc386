# Internal CA plus one server certificate for each data store (TLS 1.3 in transit).
resource "tls_private_key" "ca" {
  algorithm = "RSA"
  rsa_bits  = 4096
}

resource "tls_self_signed_cert" "ca" {
  private_key_pem       = tls_private_key.ca.private_key_pem
  is_ca_certificate     = true
  validity_period_hours = 8760
  allowed_uses          = ["cert_signing", "crl_signing", "digital_signature"]
  subject {
    common_name = "SecurePay Internal CA"
  }
}

resource "tls_private_key" "server" {
  for_each  = toset(["postgres", "redis", "kafka"])
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_cert_request" "server" {
  for_each        = tls_private_key.server
  private_key_pem = each.value.private_key_pem
  dns_names       = [each.key, "${each.key}.securepay.svc", "localhost"]
  subject {
    common_name = each.key
  }
}

resource "tls_locally_signed_cert" "server" {
  for_each              = tls_cert_request.server
  cert_request_pem      = each.value.cert_request_pem
  ca_private_key_pem    = tls_private_key.ca.private_key_pem
  ca_cert_pem           = tls_self_signed_cert.ca.cert_pem
  validity_period_hours = 2160 # 90 days; "terraform apply" rotates it in the last 30
  early_renewal_hours   = 720
  allowed_uses          = ["digital_signature", "key_encipherment", "server_auth"]
}

resource "kubernetes_secret_v1" "tls" {
  for_each = tls_locally_signed_cert.server
  metadata {
    name      = "${each.key}-tls"
    namespace = kubernetes_namespace_v1.this["securepay"].metadata[0].name
  }
  data = {
    "ca.crt"  = tls_self_signed_cert.ca.cert_pem
    "tls.crt" = "${each.value.cert_pem}${tls_self_signed_cert.ca.cert_pem}"
    "tls.key" = tls_private_key.server[each.key].private_key_pem
    # Kafka reads one PEM file: PKCS#8 key followed by the chain
    "keystore.pem" = "${tls_private_key.server[each.key].private_key_pem_pkcs8}${each.value.cert_pem}${tls_self_signed_cert.ca.cert_pem}"
  }
}

resource "kubernetes_config_map_v1" "ca" {
  metadata {
    name      = "securepay-ca"
    namespace = kubernetes_namespace_v1.this["securepay"].metadata[0].name
  }
  data = { "ca.crt" = tls_self_signed_cert.ca.cert_pem }
}
