resource "hcloud_volume" "core_data" {
  name      = "crawler-${var.environment}-platform"
  size      = var.core_volume_size_gb
  server_id = hcloud_server.platform.id
  automount = false
}

locals {
  artifact_storage = {
    bucket   = var.artifact_bucket_name
    endpoint = var.artifact_bucket_endpoint
  }
}
