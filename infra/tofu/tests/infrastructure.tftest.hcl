mock_provider "hcloud" {
  mock_resource "hcloud_network" {
    defaults = { id = "100" }
  }

  mock_resource "hcloud_firewall" {
    defaults = { id = "200" }
  }

  mock_resource "hcloud_server" {
    defaults = { id = "300" }
  }

  mock_resource "hcloud_load_balancer" {
    defaults = { id = "400" }
  }
}

run "fleet_bootstrap_keeps_ssh_private_and_user_data_sensitive" {
  command = plan

  variables {
    wireguard_admin_peer = {
      public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
      endpoint   = "192.0.2.1:51820"
      wg_ip      = "10.20.0.1"
    }
    wireguard_node_private_keys = {
      platform = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA="
      worker   = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA="
    }
  }

  assert {
    condition = (
      issensitive(hcloud_server.platform.user_data) &&
      strcontains(hcloud_server.platform.user_data, var.wireguard_node_private_keys["platform"]) &&
      !strcontains(hcloud_server.platform.user_data, var.wireguard_node_private_keys["worker"]) &&
      strcontains(hcloud_server.platform.user_data, "ListenAddress 10.20.0.3") &&
      !issensitive(output.ansible_inventory)
    )
    error_message = "Bootstrap must scope private keys to their node, redact user data, and keep inventory public-key only."
  }
}

run "option_b_default_is_closed" {
  command = plan

  assert {
    condition = tomap({ for name, host in output.sensors : name => "${host.location}/${host.server_type}/${host.arch}" }) == tomap({
      eu-fsn1 = "fsn1/cpx32/amd64"
      eu-hel1 = "hel1/cpx32/amd64"
      us-ash  = "ash/cpx31/amd64"
      us-hil  = "hil/cpx31/amd64"
      ap-sin  = "sin/cpx32/amd64"
    })
    error_message = "Option B must have the five approved AMD64 sensors in their planned locations."
  }

  assert {
    condition = (
      hcloud_server.hive.server_type == "cpx62" && hcloud_server.hive.backups &&
      hcloud_server.platform.server_type == "cpx42" && hcloud_server.platform.backups &&
      hcloud_server.worker.server_type == "cpx42" && !hcloud_server.worker.backups &&
      alltrue([for host in output.core_hosts : host.location == "fsn1" && host.arch == "amd64"])
    )
    error_message = "Core hosts must be AMD64 in fsn1, with the planned sizes and backup policy."
  }

  assert {
    condition = !var.enable_sensor_ingress && alltrue([
      for name, firewall in hcloud_firewall.sensor :
      !output.sensors[name].public_ingress_enabled &&
      toset([for rule in firewall.rule : "${rule.protocol}/${rule.port}" if rule.direction == "in"]) == toset(["udp/51820"])
    ])
    error_message = "Only WireGuard may be reachable from the public internet before rollout."
  }

  assert {
    condition     = output.ansible_inventory.all.children.sensors.vars.crawler_apt_mirror == ""
    error_message = "Without a custom mirror, Ansible must leave the existing Apt sources untouched."
  }
}

run "global_rollout_opens_only_configured_ports" {
  command = plan

  variables {
    enable_sensor_ingress = true
  }

  assert {
    condition = alltrue([
      for name, firewall in hcloud_firewall.sensor :
      output.sensors[name].public_ingress_enabled &&
      toset([for rule in firewall.rule : "${rule.protocol}/${rule.port}" if rule.direction == "in"]) == toset(concat(
        ["udp/51820"],
        [for port in var.sensor_public_tcp_ports : "tcp/${port}"],
        [for port in var.sensor_public_udp_ports : "udp/${port}"],
      ))
    ])
    error_message = "Global rollout must open precisely the configured TCP/UDP ports on each sensor."
  }
}

run "per_sensor_rollout_opens_one_sensor" {
  command = plan

  variables {
    sensor_ingress_overrides = { eu-fsn1 = true }
  }

  assert {
    condition = alltrue([
      for name, firewall in hcloud_firewall.sensor :
      output.sensors[name].public_ingress_enabled == (name == "eu-fsn1") &&
      toset([for rule in firewall.rule : "${rule.protocol}/${rule.port}" if rule.direction == "in"]) == (
        name == "eu-fsn1" ? toset(concat(
          ["udp/51820"],
          [for port in var.sensor_public_tcp_ports : "tcp/${port}"],
          [for port in var.sensor_public_udp_ports : "udp/${port}"],
        )) : toset(["udp/51820"])
      )
    ])
    error_message = "The override must open precisely the selected sensor."
  }
}

run "empty_port_sets_keep_sensor_closed" {
  command = plan

  variables {
    enable_sensor_ingress   = true
    sensor_public_tcp_ports = []
    sensor_public_udp_ports = []
  }

  assert {
    condition = alltrue([
      for firewall in hcloud_firewall.sensor :
      toset([for rule in firewall.rule : "${rule.protocol}/${rule.port}" if rule.direction == "in"]) == toset(["udp/51820"])
    ])
    error_message = "The global switch must not invent listeners."
  }
}

run "reject_admin_ports_and_unknown_overrides" {
  command = plan

  variables {
    sensor_public_tcp_ports  = ["5432", "1-65535"]
    sensor_public_udp_ports  = ["51820", "00053"]
    sensor_ingress_overrides = { unknown = true }
  }

  expect_failures = [
    var.sensor_public_tcp_ports,
    var.sensor_public_udp_ports,
    hcloud_firewall.core,
  ]
}

run "sensor_egress_updates_do_not_change_bootstrap" {
  command = plan

  variables {
    sensor_apt_mirror           = "https://mirror.example.net/ubuntu/"
    sensor_https_cidrs          = ["192.0.2.55/32"]
    sensor_artifact_https_cidrs = ["192.0.2.56/32"]
  }

  assert {
    condition     = output.ansible_inventory.all.children.sensors.vars.crawler_apt_mirror == var.sensor_apt_mirror
    error_message = "Ansible inventory must carry the approved sensor mirror for in-place rotation."
  }

  assert {
    condition = alltrue([
      for name, sensor in hcloud_server.sensors :
      !strcontains(sensor.user_data, "192.0.2.55") &&
      anytrue([
        for rule in hcloud_firewall.sensor[name].rule :
        rule.direction == "out" && rule.protocol == "tcp" && rule.port == "443" &&
        contains(rule.destination_ips, "192.0.2.55/32")
      ])
    ])
    error_message = "HTTPS egress changes belong in the firewall, not the sensor bootstrap configuration."
  }

  assert {
    condition = alltrue([
      for name, firewall in hcloud_firewall.sensor :
      !strcontains(hcloud_server.sensors[name].user_data, "192.0.2.56") &&
      anytrue([
        for rule in firewall.rule :
        rule.direction == "out" && rule.protocol == "tcp" && rule.port == "443" &&
        contains(rule.destination_ips, "192.0.2.56/32")
      ]) && length([for rule in firewall.rule : rule if rule.direction == "in"]) == 1
      ]) && anytrue([
      for rule in output.ansible_inventory.all.vars.crawler_sensor_egress_rules :
      rule.protocol == "tcp" && rule.port == "443" && contains(rule.cidrs, "192.0.2.56/32")
    ])
    error_message = "Artifact storage must use the limited HTTPS egress allowlist without changing sensor ingress."
  }
}
