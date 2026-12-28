variable "environment" {
  type    = string
  default = "prod"
}

variable "server_image" {
  type    = string
  default = "ubuntu-24.04"
}

variable "ssh_public_keys" {
  description = "Operator public SSH keys; private keys never enter OpenTofu."
  type        = map(string)
  default     = {}
}

variable "admin_wireguard_cidrs" {
  description = "Overlay source CIDRs allowed to use SSH."
  type        = list(string)
  default     = ["10.20.0.0/24"]
}

variable "wireguard_cidr" {
  type    = string
  default = "10.20.0.0/24"
}

variable "wireguard_admin_peer" {
  description = "Optional bootstrap peer. The nodes generate their own private keys locally."
  type = object({
    public_key = string
    endpoint   = string
    wg_ip      = string
  })
  default = null
}

variable "wireguard_node_private_keys" {
  description = "Optional fleet-managed bootstrap keys. Cloud-init and remote state must remain private."
  type        = map(string)
  sensitive   = true
  default     = {}

  validation {
    condition     = alltrue([for key in values(var.wireguard_node_private_keys) : can(regex("^[A-Za-z0-9+/]{43}=$", key))])
    error_message = "Node WireGuard keys must be base64-encoded 32-byte keys."
  }
}

variable "enable_sensor_ingress" {
  description = "Open designated honeypot listeners after private verification."
  type        = bool
  default     = false
}

variable "sensor_ingress_overrides" {
  description = "Per-sensor ingress decisions, which take precedence over the global switch."
  type        = map(bool)
  default     = {}

}

variable "sensor_public_tcp_ports" {
  description = "Individual public TCP port numbers permitted on sensors after rollout."
  type        = set(string)
  default     = ["22", "23", "80", "443", "445", "1433", "3306", "5900", "9200"]

  validation {
    condition = alltrue([
      for port in var.sensor_public_tcp_ports :
      can(regex("^[1-9][0-9]{0,4}$", port)) &&
      try(tonumber(port) <= 65535, false) &&
      !contains(["2375", "2376", "3000", "3100", "5432", "6379", "8080", "9090", "9100", "51820", "64294", "64295", "64296", "64297"], port)
    ])
    error_message = "Specify individual TCP ports from 1 to 65535; administration and observability ports are forbidden."
  }
}

variable "sensor_public_udp_ports" {
  description = "Individual public UDP port numbers permitted on sensors after rollout."
  type        = set(string)
  default     = ["53", "123", "161", "1900"]

  validation {
    condition = alltrue([
      for port in var.sensor_public_udp_ports :
      can(regex("^[1-9][0-9]{0,4}$", port)) &&
      try(tonumber(port) <= 65535, false) &&
      !contains(["2375", "2376", "3000", "3100", "5432", "6379", "8080", "9090", "9100", "51820", "64294", "64295", "64296", "64297"], port)
    ])
    error_message = "Specify individual UDP ports from 1 to 65535; administration and observability ports are forbidden."
  }
}

variable "sensors" {
  type = map(object({
    location    = string
    server_type = string
    arch        = string
    wg_ip       = string
  }))
  default = {
    eu-fsn1 = { location = "fsn1", server_type = "cpx32", arch = "amd64", wg_ip = "10.20.0.11" }
    eu-hel1 = { location = "hel1", server_type = "cpx32", arch = "amd64", wg_ip = "10.20.0.12" }
    us-ash  = { location = "ash", server_type = "cpx31", arch = "amd64", wg_ip = "10.20.0.13" }
    us-hil  = { location = "hil", server_type = "cpx31", arch = "amd64", wg_ip = "10.20.0.14" }
    ap-sin  = { location = "sin", server_type = "cpx32", arch = "amd64", wg_ip = "10.20.0.15" }
  }
}

variable "core_location" {
  type    = string
  default = "fsn1"
}

variable "private_network_cidr" {
  type    = string
  default = "10.10.0.0/16"
}

variable "core_subnet_cidr" {
  type    = string
  default = "10.10.1.0/24"
}

variable "core_volume_size_gb" {
  type    = number
  default = 200
}

variable "artifact_bucket_name" {
  type    = string
  default = "crawler-artifacts"
}

variable "artifact_bucket_endpoint" {
  type    = string
  default = "https://fsn1.your-objectstorage.com"
}

variable "enable_api_load_balancer" {
  type    = bool
  default = true
}

variable "api_lb_type" {
  type    = string
  default = "lb11"
}

variable "api_lb_certificate_ids" {
  description = "Existing Hetzner TLS certificate IDs. With none supplied the load balancer has no public listener."
  type        = list(number)
  default     = []
}

variable "sensor_dns_cidrs" {
  description = "Approved public resolver IPv4 CIDRs."
  type        = list(string)
  default     = ["1.1.1.1/32", "1.0.0.1/32"]
}

variable "sensor_ntp_cidrs" {
  description = "Approved public NTP peer IPv4 CIDRs."
  type        = list(string)
  default     = []
}

variable "sensor_https_cidrs" {
  description = "Approved IPv4 CIDRs for the Ubuntu mirror and image registry or their proxy."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for cidr in var.sensor_https_cidrs : can(cidrnetmask(cidr)) && try(tonumber(split("/", cidr)[1]) >= 24, false)])
    error_message = "Supply approved IPv4 HTTPS mirror ranges as /24 or narrower prefixes."
  }
}

variable "sensor_artifact_https_cidrs" {
  description = "Approved IPv4 /32 addresses for the HTTPS artifact storage endpoint."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for cidr in var.sensor_artifact_https_cidrs : can(cidrnetmask(cidr)) && endswith(cidr, "/32")])
    error_message = "Supply approved artifact storage IPv4 addresses as /32 prefixes."
  }
}

variable "sensor_apt_mirror" {
  description = "Optional approved HTTPS Ubuntu mirror supporting the provisioned architectures."
  type        = string
  default     = ""
}
