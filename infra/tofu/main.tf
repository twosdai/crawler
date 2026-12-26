locals {
  sensor_defaults = {
    for location in var.sensor_locations : location => {
      server_type            = var.sensor_server_type
      public_ingress_enabled = var.enable_sensor_ingress
    }
  }
}
