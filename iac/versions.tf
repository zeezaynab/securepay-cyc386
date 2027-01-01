terraform {
  required_version = ">= 1.6"
  required_providers {
    kubernetes = { source = "hashicorp/kubernetes", version = "2.38.0" }
    vault      = { source = "hashicorp/vault", version = "5.7.0" }
    random     = { source = "hashicorp/random", version = "3.7.2" }
    tls        = { source = "hashicorp/tls", version = "4.1.0" }
  }
}

provider "kubernetes" {
  config_path    = pathexpand(var.kubeconfig)
  config_context = var.kube_context
}

provider "vault" {
  address          = var.vault_addr
  token            = var.vault_token
  skip_child_token = true
}
