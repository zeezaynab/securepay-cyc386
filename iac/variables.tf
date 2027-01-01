variable "kubeconfig" {
  type    = string
  default = "~/.kube/config"
}

variable "kube_context" {
  type    = string
  default = "kind-securepay"
}

variable "vault_addr" {
  type    = string
  default = "http://127.0.0.1:8200" # kubectl port-forward, loopback only
}

variable "vault_token" {
  type      = string
  sensitive = true
}
