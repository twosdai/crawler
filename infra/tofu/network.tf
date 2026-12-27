resource "hcloud_ssh_key" "operator" {
  for_each   = var.ssh_public_keys
  name       = "crawler-${var.environment}-${each.key}"
  public_key = each.value
}

resource "hcloud_network" "core" {
  name     = "crawler-${var.environment}-core"
  ip_range = var.private_network_cidr
}

resource "hcloud_network_subnet" "core" {
  network_id   = hcloud_network.core.id
  type         = "cloud"
  network_zone = "eu-central"
  ip_range     = var.core_subnet_cidr
}
