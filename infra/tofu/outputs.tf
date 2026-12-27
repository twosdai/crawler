locals {
  core_servers = {
    hive     = hcloud_server.hive
    platform = hcloud_server.platform
    worker   = hcloud_server.worker
  }

  core_hosts = {
    for name, server in local.core_servers : name => merge(local.core[name], {
      id        = server.id
      location  = var.core_location
      public_ip = server.ipv4_address
    })
  }

  sensor_hosts = {
    for name, server in hcloud_server.sensors : name => merge(var.sensors[name], {
      id                     = server.id
      public_ip              = server.ipv4_address
      public_ingress_enabled = local.sensor_ingress_enabled[name]
    })
  }

  ansible_inventory = {
    all = {
      vars = {
        crawler_admin_cidrs         = var.admin_wireguard_cidrs
        crawler_admin_peer          = var.wireguard_admin_peer
        crawler_sensor_tcp_ports    = sort(tolist(var.sensor_public_tcp_ports))
        crawler_sensor_udp_ports    = sort(tolist(var.sensor_public_udp_ports))
        crawler_sensor_egress_rules = values(local.sensor_egress_rules)
        crawler_api_lb_private_ip   = length(hcloud_load_balancer.api) > 0 ? cidrhost(var.core_subnet_cidr, 40) : null
        crawler_hive_wg_ip          = local.core.hive.wg_ip
        crawler_platform_wg_ip      = local.core.platform.wg_ip
        crawler_artifact_storage    = local.artifact_storage
      }
      children = merge(
        {
          for name, host in local.core_hosts : "${name}_nodes" => {
            hosts = {
              (name) = merge(host, {
                ansible_host = host.wg_ip
                crawler_role = name
              }, name == "platform" ? { crawler_data_device = hcloud_volume.core_data.linux_device } : {})
            }
          }
        },
        {
          sensors = {
            vars = { crawler_apt_mirror = var.sensor_apt_mirror }
            hosts = {
              for name, host in local.sensor_hosts : name => merge(host, {
                ansible_host = host.wg_ip
                crawler_role = "sensor"
              })
            }
          }
        }
      )
    }
  }
}

output "core_hosts" {
  value = local.core_hosts
}

output "sensors" {
  value = local.sensor_hosts
}

output "core_volume" {
  value = {
    id           = hcloud_volume.core_data.id
    size_gb      = hcloud_volume.core_data.size
    linux_device = hcloud_volume.core_data.linux_device
  }
}

output "api_load_balancer" {
  value = var.enable_api_load_balancer ? {
    public_ipv4      = hcloud_load_balancer.api[0].ipv4
    private_ip       = hcloud_load_balancer_network.api[0].ip
    listener_enabled = length(hcloud_load_balancer_service.api) > 0
  } : null
}

output "artifact_storage" {
  value = local.artifact_storage
}

output "ansible_inventory" {
  description = "Machine-readable inventory for Ansible; contains public addresses and no private keys."
  value       = local.ansible_inventory
}
