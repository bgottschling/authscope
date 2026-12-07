variable "cluster_name" {
  description = "Name of the kind cluster."
  type        = string
  default     = "authscope"
}

variable "node_image" {
  description = "kindest/node image, pinned by digest (from the kind v0.33.0 release notes)."
  type        = string
  default     = "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"
}

variable "base_domain" {
  description = "Public name of the lab. *.localtest.me resolves to 127.0.0.1."
  type        = string
  default     = "authscope.localtest.me"
}

variable "repo_url" {
  description = "Git repository Argo CD syncs from. Point it at your fork."
  type        = string
  default     = "https://github.com/bgottschling/authscope.git"
}

variable "repo_revision" {
  description = "Branch, tag or commit Argo CD tracks."
  type        = string
  default     = "main"
}

variable "secrets_dir" {
  description = "Folder holding the keys made by scripts/bootstrap-keys.sh. Never committed."
  type        = string
  default     = "../../.secrets"
}

variable "mkcert_caroot" {
  description = "mkcert's folder (mkcert -CAROOT). scripts/bootstrap-keys.sh writes it to local.auto.tfvars."
  type        = string
}

variable "https_port" {
  description = "Host port for HTTPS into the gateway."
  type        = number
  default     = 443
}

variable "http_port" {
  description = "Host port for plain HTTP (redirects to HTTPS)."
  type        = number
  default     = 80
}

variable "argocd_chart_version" {
  type    = string
  default = "10.20.4"
}

variable "argocd_apps_chart_version" {
  type    = string
  default = "2.0.10"
}
