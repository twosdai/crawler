resource "hcloud_server" "hive" {
  name         = "crawler-${var.environment}-hive"
  server_type  = local.core.hive.server_type
  location     = var.core_location
  backups      = local.core.hive.backups
  firewall_ids = [hcloud_firewall.core.id]
  user_data    = local.cloud_init.hive
  image        = var.server_image
  ssh_keys     = [for key in hcloud_ssh_key.operator : key.id]
  labels       = { role = "hive", environment = var.environment }

  public_net {
    ipv4_enabled = true
    ipv6_enabled = false
  }

  network {
    network_id = hcloud_network.core.id
    ip         = local.core.hive.private_ip
  }

  depends_on = [hcloud_network_subnet.core]
}

resource "hcloud_server" "platform" {
  name         = "crawler-${var.environment}-platform"
  server_type  = local.core.platform.server_type
  location     = var.core_location
  backups      = local.core.platform.backups
  firewall_ids = [hcloud_firewall.core.id]
  user_data    = local.cloud_init.platform
  image        = var.server_image
  ssh_keys     = [for key in hcloud_ssh_key.operator : key.id]
  labels       = { role = "platform", environment = var.environment }

  public_net {
    ipv4_enabled = true
    ipv6_enabled = false
  }

  network {
    network_id = hcloud_network.core.id
    ip         = local.core.platform.private_ip
  }

  depends_on = [hcloud_network_subnet.core]
}

resource "hcloud_server" "worker" {
  name         = "crawler-${var.environment}-worker"
  server_type  = local.core.worker.server_type
  location     = var.core_location
  backups      = local.core.worker.backups
  firewall_ids = [hcloud_firewall.core.id]
  user_data    = local.cloud_init.worker
  image        = var.server_image
  ssh_keys     = [for key in hcloud_ssh_key.operator : key.id]
  labels       = { role = "worker", environment = var.environment }

  public_net {
    ipv4_enabled = true
    ipv6_enabled = false
  }

  network {
    network_id = hcloud_network.core.id
    ip         = local.core.worker.private_ip
  }

  depends_on = [hcloud_network_subnet.core]
}

resource "hcloud_server" "sensors" {
  for_each     = var.sensors
  name         = "crawler-${var.environment}-${each.key}"
  server_type  = each.value.server_type
  location     = each.value.location
  firewall_ids = [hcloud_firewall.sensor[each.key].id]
  user_data    = local.cloud_init[each.key]
  image        = var.server_image
  ssh_keys     = [for key in hcloud_ssh_key.operator : key.id]
  labels       = { role = "sensor", environment = var.environment }

  lifecycle {
    ignore_changes = [user_data]
  }

  public_net {
    ipv4_enabled = true
    ipv6_enabled = false
  }
}
