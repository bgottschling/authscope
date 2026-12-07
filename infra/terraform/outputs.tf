output "kubeconfig_context" {
  value = "kind-${var.cluster_name}"
}

output "urls" {
  value = {
    app      = "https://${var.base_domain}"
    keycloak = "https://idp.${var.base_domain}"
    argocd   = "https://argocd.${var.base_domain}"
    grafana  = "https://grafana.${var.base_domain}"
  }
}

output "argocd_admin_password" {
  description = "Read it with: kubectl -n argocd get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d"
  value       = "see description"
}
