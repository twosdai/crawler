variable "sensor_locations" {
  description = "Hetzner Cloud locations for the Option B distributed sensor topology."
  type        = set(string)
  default     = ["fsn1", "hel1"]
}

variable "sensor_server_type" {
  description = "Default server type for sensors in locations with available Arm64 capacity."
  type        = string
  default     = "cax11"
}

variable "enable_sensor_ingress" {
  description = "Allow the future rollout to open designated public sensor listeners after verification."
  type        = bool
  default     = false
}
