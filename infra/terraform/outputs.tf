output "cloud_run_url" {
  description = "Live HTTPS URL of the OctoVault Cloud Run service"
  value       = google_cloud_run_v2_service.octovault.uri
}

output "workload_identity_provider" {
  description = "Workload Identity Provider resource name for GitHub Actions"
  value       = google_iam_workload_identity_pool_provider.github_provider.name
}

output "github_deployer_email" {
  description = "Service account email for GitHub Actions"
  value       = google_service_account.github_deployer.email
}
