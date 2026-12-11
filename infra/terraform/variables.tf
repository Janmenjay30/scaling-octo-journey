variable "project_id" {
  description = "Google Cloud Project ID"
  type        = string
}

variable "region" {
  description = "GCP region for Cloud Run and Artifact Registry"
  type        = string
  default     = "us-central1"
}

variable "service_name" {
  description = "Cloud Run service and Artifact Registry repository name"
  type        = string
  default     = "octovault"
}

variable "container_image" {
  description = "Container image URI to deploy to Cloud Run"
  type        = string
}

variable "github_repo" {
  description = "GitHub repository in owner/repo format for Workload Identity Federation"
  type        = string
  default     = "Janmenjay30/scaling-octo-journey"
}
