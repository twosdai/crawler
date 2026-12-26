resource "hcloud_firewall" "sensor" {
  for_each = var.sensors
  name     = "crawler-${var.environment}-sensor-${each.key}"

  rule {
    direction  = "in"
    protocol   = "udp"
    port       = "51820"
    source_ips = ["0.0.0.0/0"]
  }

  dynamic "rule" {
    for_each = local.sensor_ingress_enabled[each.key] ? local.sensor_ingress_rules : []
    content {
      direction  = "in"
      protocol   = rule.value.protocol
      port       = rule.value.port
      source_ips = ["0.0.0.0/0"]
    }
  }

  dynamic "rule" {
    for_each = { for name, egress in local.sensor_egress_rules : name => egress if length(egress.cidrs) > 0 }
    content {
      direction       = "out"
      protocol        = rule.value.protocol
      port            = rule.value.port
      destination_ips = rule.value.cidrs
    }
  }
}

resource "hcloud_firewall" "core" {
  name = "crawler-${var.environment}-core"

  rule {
    direction  = "in"
    protocol   = "udp"
    port       = "51820"
    source_ips = ["0.0.0.0/0"]
  }

  lifecycle {
    precondition {
      condition     = alltrue([for name in keys(var.sensor_ingress_overrides) : contains(keys(var.sensors), name)])
      error_message = "Sensor ingress override keys must match configured sensor names."
    }
  }
}
