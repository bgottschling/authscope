# Argo CD is the only thing Terraform installs with Helm. From here on,
# Argo CD installs everything else from gitops/apps in this repository.
resource "helm_release" "argocd" {
  name             = "argocd"
  namespace        = "argocd"
  create_namespace = true
  repository       = "https://argoproj.github.io/argo-helm"
  chart            = "argo-cd"
  version          = var.argocd_chart_version
  wait             = true
  timeout          = 600

  values = [yamlencode({
    global = {
      domain = "argocd.${var.base_domain}"
    }
    configs = {
      params = {
        # TLS ends at the gateway; Argo CD serves plain HTTP inside the cluster.
        "server.insecure" = true
      }
      cm = {
        "timeout.reconciliation" = "60s"
        # Let sync waves wait for child Applications to become healthy
        # (app-of-apps ordering).
        "resource.customizations.health.argoproj.io_Application" = file("${path.module}/templates/application-health.lua")
      }
      repositories = {
        envoy-gateway = {
          type      = "helm"
          name      = "envoy-gateway"
          url       = "docker.io/envoyproxy"
          enableOCI = "true"
        }
      }
    }
    dex           = { enabled = false }
    notifications = { enabled = false }
    controller = {
      resources = { requests = { cpu = "100m", memory = "256Mi" }, limits = { cpu = "1", memory = "1Gi" } }
    }
    repoServer = {
      resources = { requests = { cpu = "50m", memory = "128Mi" }, limits = { cpu = "1", memory = "512Mi" } }
    }
    server = {
      resources = { requests = { cpu = "50m", memory = "64Mi" }, limits = { cpu = "500m", memory = "256Mi" } }
    }
    redis = {
      resources = { requests = { cpu = "50m", memory = "64Mi" }, limits = { cpu = "250m", memory = "128Mi" } }
    }
  })]

  depends_on = [
    kubernetes_secret_v1.sealing_key,
    kubernetes_secret_v1.lab_ca,
    kubernetes_config_map_v1_data.coredns,
  ]
}

# The root Application (app of apps). Everything else is a child of this one.
resource "helm_release" "root_app" {
  name       = "argocd-root"
  namespace  = "argocd"
  repository = "https://argoproj.github.io/argo-helm"
  chart      = "argocd-apps"
  version    = var.argocd_apps_chart_version

  values = [yamlencode({
    applications = {
      root = {
        namespace  = "argocd"
        project    = "default"
        finalizers = ["resources-finalizer.argocd.argoproj.io"]
        source = {
          repoURL        = var.repo_url
          targetRevision = var.repo_revision
          path           = "gitops/apps"
          directory      = { recurse = false }
        }
        destination = {
          server    = "https://kubernetes.default.svc"
          namespace = "argocd"
        }
        syncPolicy = {
          automated = { prune = true, selfHeal = true }
          retry = {
            limit   = 10
            backoff = { duration = "10s", factor = 2, maxDuration = "3m" }
          }
        }
      }
    }
  })]

  depends_on = [helm_release.argocd]
}
