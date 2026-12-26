resource "hcloud_load_balancer" "api" {
  count              = var.enable_api_load_balancer ? 1 : 0
  name               = "crawler-${var.environment}-api"
  load_balancer_type = var.api_lb_type
  location           = var.core_location
}

resource "hcloud_load_balancer_network" "api" {
  count            = length(hcloud_load_balancer.api)
  load_balancer_id = hcloud_load_balancer.api[count.index].id
  subnet_id        = hcloud_network_subnet.core.id
  ip               = cidrhost(var.core_subnet_cidr, 40)
}

resource "hcloud_load_balancer_target" "api" {
  count            = length(hcloud_load_balancer.api)
  type             = "server"
  load_balancer_id = hcloud_load_balancer.api[count.index].id
  server_id        = hcloud_server.platform.id
  use_private_ip   = true

  depends_on = [hcloud_load_balancer_network.api]
}

resource "hcloud_load_balancer_service" "api" {
  count            = var.enable_api_load_balancer && length(var.api_lb_certificate_ids) > 0 ? 1 : 0
  load_balancer_id = hcloud_load_balancer.api[count.index].id
  protocol         = "https"
  listen_port      = 443
  destination_port = 8080

  http {
    certificates = var.api_lb_certificate_ids
  }

  health_check {
    protocol = "http"
    port     = 8080
    interval = 15
    timeout  = 5
    retries  = 3
    http {
      path = "/healthz"
    }
  }
}
