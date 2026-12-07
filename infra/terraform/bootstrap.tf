# Everything here is machine-specific, so it can't live in Git:
# the CA cert-manager signs with, the Sealed Secrets key pair, and the DNS
# rewrite that lets pods reach the gateway by its public name.

locals {
  secrets_dir = abspath(var.secrets_dir)

  intermediate_ca_cert = "${local.secrets_dir}/intermediate-ca.pem"
  intermediate_ca_key  = "${local.secrets_dir}/intermediate-ca-key.pem"
  root_ca_cert         = "${local.secrets_dir}/root-ca.pem"
  sealing_cert         = "${local.secrets_dir}/sealed-secrets.crt"
  sealing_key          = "${local.secrets_dir}/sealed-secrets.key"

  required_files = [
    local.intermediate_ca_cert,
    local.intermediate_ca_key,
    local.root_ca_cert,
    local.sealing_cert,
    local.sealing_key,
  ]
}

resource "terraform_data" "keys_present" {
  lifecycle {
    precondition {
      condition     = alltrue([for f in local.required_files : fileexists(f)])
      error_message = "Missing keys in ${local.secrets_dir}. Run scripts/bootstrap-keys.sh first."
    }
  }
}

# cert-manager's CA: an intermediate signed by your mkcert root, limited by
# name constraints to the lab's domain. The mkcert root key never enters the cluster.
resource "kubernetes_namespace_v1" "cert_manager" {
  metadata {
    name = "cert-manager"
  }
  depends_on = [terraform_data.keys_present]
}

resource "kubernetes_secret_v1" "lab_ca" {
  metadata {
    name      = "authscope-ca"
    namespace = kubernetes_namespace_v1.cert_manager.metadata[0].name
  }
  type = "kubernetes.io/tls"
  data = {
    "tls.crt" = file(local.intermediate_ca_cert)
    "tls.key" = file(local.intermediate_ca_key)
    "ca.crt"  = file(local.root_ca_cert)
  }
}

# Sealed Secrets: bring our own key so the sealed files in Git stay readable
# after the cluster is rebuilt from scratch.
resource "kubernetes_secret_v1" "sealing_key" {
  metadata {
    name      = "sealed-secrets-bootstrap-key"
    namespace = "kube-system"
    labels = {
      "sealedsecrets.bitnami.com/sealed-secrets-key" = "active"
    }
  }
  type = "kubernetes.io/tls"
  data = {
    "tls.crt" = file(local.sealing_cert)
    "tls.key" = file(local.sealing_key)
  }
  depends_on = [terraform_data.keys_present]
}

# The app reaches Keycloak through the gateway by its public name, so issuer
# URLs match inside and outside the cluster. Pods need the root CA to trust it.
resource "kubernetes_namespace_v1" "authscope" {
  metadata {
    name = "authscope"
    labels = {
      "authscope.dev/policy" = "enforced"
    }
  }
  lifecycle {
    ignore_changes = [metadata[0].labels, metadata[0].annotations]
  }
}

resource "kubernetes_config_map_v1" "root_ca" {
  metadata {
    name      = "lab-root-ca"
    namespace = kubernetes_namespace_v1.authscope.metadata[0].name
  }
  data = {
    "root-ca.pem" = file(local.root_ca_cert)
  }
}

# Point *.authscope.localtest.me at the Envoy service from inside the cluster.
# Outside, the same names resolve to 127.0.0.1 and reach Envoy through kind's port mapping.
resource "kubernetes_config_map_v1_data" "coredns" {
  metadata {
    name      = "coredns"
    namespace = "kube-system"
  }
  force = true
  data = {
    Corefile = templatefile("${path.module}/templates/Corefile.tftpl", {
      domain_regex = replace(var.base_domain, ".", "\\.")
      gateway_fqdn = "envoy-authscope.envoy-gateway-system.svc.cluster.local"
    })
  }
  depends_on = [kind_cluster.this]
}
