locals {
  core = {
    hive     = { server_type = "cax41", arch = "arm64", backups = true, wg_ip = cidrhost(var.wireguard_cidr, 2), private_ip = cidrhost(var.core_subnet_cidr, 10) }
    platform = { server_type = "cax31", arch = "arm64", backups = true, wg_ip = cidrhost(var.wireguard_cidr, 3), private_ip = cidrhost(var.core_subnet_cidr, 20) }
    worker   = { server_type = "cx43", arch = "amd64", backups = false, wg_ip = cidrhost(var.wireguard_cidr, 4), private_ip = cidrhost(var.core_subnet_cidr, 30) }
  }

  sensor_ingress_enabled = {
    for name in keys(var.sensors) : name => lookup(var.sensor_ingress_overrides, name, var.enable_sensor_ingress)
  }
  sensor_ingress_rules = concat(
    [for port in var.sensor_public_tcp_ports : { protocol = "tcp", port = port }],
    [for port in var.sensor_public_udp_ports : { protocol = "udp", port = port }],
  )

  sensor_egress_rules = {
    wireguard = { protocol = "udp", port = "51820", cidrs = ["0.0.0.0/0"] }
    dns_udp   = { protocol = "udp", port = "53", cidrs = var.sensor_dns_cidrs }
    dns_tcp   = { protocol = "tcp", port = "53", cidrs = var.sensor_dns_cidrs }
    ntp       = { protocol = "udp", port = "123", cidrs = var.sensor_ntp_cidrs }
    https     = { protocol = "tcp", port = "443", cidrs = var.sensor_https_cidrs }
  }

  cloud_init_hosts = merge(local.core, var.sensors)
  cloud_init = {
    for name, host in local.cloud_init_hosts : name => templatefile("${path.module}/cloud-init/base.yaml.tftpl", {
      ssh_keys     = values(var.ssh_public_keys)
      admin_cidrs  = var.admin_wireguard_cidrs
      wg_ip        = host.wg_ip
      admin_peer   = var.wireguard_admin_peer
      sensor       = contains(keys(var.sensors), name)
      egress_rules = local.sensor_egress_rules
      apt_mirror   = contains(keys(var.sensors), name) ? var.sensor_apt_mirror : ""
    })
  }
}
