# Sensor provisioning

This directory is reserved for Ansible inventory and roles for deploying T-Pot and the artifact shipper. No hosts are configured by this foundation.

Future roles must support Arm64 where upstream images and dependencies allow it. The OpenTofu rollout must deny all public ingress to sensors by default; after verification, `enable_sensor_ingress = true` must open only the designated sensor listeners, never administrative endpoints.
