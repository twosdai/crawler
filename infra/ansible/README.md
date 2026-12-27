# Crawler infrastructure

OpenTofu defines the Option B fleet and Ansible configures it. Sensors are
closed by default: the only public inbound service allowed by the cloud
firewall is authenticated WireGuard on UDP 51820. SSH, the Hive UI, metrics,
dashboards, databases and the queue are never public sensor listeners.

## Verify locally (no credentials or cloud resources)

From the repository root, with OpenTofu 1.10.8, Ansible Core and ansible-lint:

```sh
make tofu-fmt
make tofu-validate
tofu -chdir=infra/tofu test
export ANSIBLE_CONFIG="$PWD/infra/ansible/ansible.cfg"
ansible-playbook -i infra/ansible/inventory/hosts.example.yml --syntax-check \
  infra/ansible/playbooks/site.yml infra/ansible/playbooks/tpot-hive.yml \
  infra/ansible/playbooks/tpot-sensor.yml infra/ansible/playbooks/platform.yml
ansible-lint infra/ansible
```

The OpenTofu tests use a mock provider. The example inventory contains
documentation-only public addresses; it is not a deployment inventory.

## Prepare a future deployment

- Prepare separate private Hetzner Object Storage buckets for state and
  artifacts. Keep versioning on for state, and set retention/lifecycle rules
  for artifacts. The buckets and DNS are operator-managed: the hcloud
  provider does not create the S3 buckets in this configuration.
- Copy `infra/tofu/backend.hcl.example` and
  `infra/tofu/terraform.tfvars.example` to non-committed operator files.
  For a real deployment, initialize the backend with
  `tofu init -reconfigure -backend-config=/secure/path/backend.hcl`
  from `infra/tofu`. Use environment credentials for the state backend and
  hcloud provider, and handle them independently of application credentials.
- Set `ssh_public_keys` and the public `wireguard_admin_peer` of your
  reachable controller or management gateway. Use one distinct /32 per
  peer. Supply trusted resolver/NTP destinations and narrow HTTPS
  destinations for the sensor package mirror and approved registry or
  reverse proxy. Configure the matching HTTPS Apt mirror before first
  boot: the closed defaults intentionally permit no HTTPS destinations on
  sensors. Include the sensor image's bootstrap resolvers in the DNS
  allowlist. The cloud firewall controls bootstrap egress, and Ansible
  applies the host egress allowlist. After changing the allowlist,
  regenerate the inventory and run the sensor playbook; the change does
  not replace existing servers. Pre-stage images or allow the required
  registry endpoints and redirects; approve private artifact storage
  HTTPS destinations separately if the Go shipper uses them. Do not
  allow general web access.
- To rotate the mirror on existing sensors, first add the new mirror IPs
  to the cloud and host HTTPS allowlists while keeping the old IPs
  allowed. Then update `sensor_apt_mirror` and regenerate the Ansible
  inventory, or set `crawler_apt_mirror` for the sensor hosts directly.
  Run the sensor playbook; it updates the Ubuntu package and security
  sources before installing packages. Remove the old IPs after verifying
  the new mirror. An unset or empty mirror leaves existing sources
  untouched, and no server replacement is required.
- Confirm quota, location/server-type availability, image manifests for
  both CPU architectures, and the RGW/S3 backend's conditional lockfile
  behavior with your real account before relying on it. The load balancer
  has no public listener until existing TLS certificate IDs are supplied.
  Supply any DNS records separately, and configure API authentication
  before activating a public API listener.

## Provision over WireGuard

1. Use the generated inventory after reviewed provisioning:
   `tofu -chdir=infra/tofu output -json ansible_inventory > /secure/path/hosts.json`.
   The nodes generate their private WireGuard keys locally. Read each
   public key from first-boot cloud-init console output, verify its
   identity and configure the operator's WireGuard peers. Ansible
   connects to the overlay addresses, not the public addresses. Keep a
   trusted out-of-band recovery channel; no public SSH bootstrap is used.
2. Provide a controller vars file (encrypted with Ansible Vault if it
   contains secrets). Set `crawler_wireguard_public_keys` to a mapping
   from every inventory hostname to its verified public key; the
   existing bootstrap key on each host is reused. Supply unique
   `crawler_postgres_password`, `crawler_redis_password` and
   `crawler_grafana_password` using at least 24 characters from
   `A–Z, a–z, 0–9, _, -`.
3. On the platform host, verify the identity of the 200 GB attached volume
   against the inventory's `crawler_data_device` and prepare an ext4
   filesystem **only if the volume is new and empty**. The role never
   formats disks. It mounts the data volume at `/srv/crawler` before
   starting TimescaleDB, Redis, Prometheus, Loki and Grafana.
4. Optionally supply controller paths under `crawler_go_binaries`, keyed
   by architecture (`arm64` or `amd64`) and app name (`sessionizer`,
   `shipper`, `api`, `worker`). Pass application-specific settings as
   systemd environment-file text under `crawler_go_environment` keyed
   by app name. The API listens on loopback port 8080 behind the existing
   private proxy. The API, sessionizer and worker need `DATABASE_URL` for
   the platform's WireGuard PostgreSQL address.
   The sessionizer polls its state directory by default; set
   `crawler_sessionizer_spool_dir` for an existing read-only Cowrie input
   directory. The shipper reads the local Cowrie downloads directory and
   stores objects in its own state directory without deleting the originals.
   Provide the separate transfer/ingestion path between hosts; these roles
   do not upload to S3 or forward Cowrie JSONL to the sessionizer. Set
   `crawler_worker_artifacts_dir` and `crawler_worker_tty_dir` if the
   worker has existing read-only local inputs. Ensure each service can
   read its configured inputs. Prometheus scrapes sessionizer, worker and
   shipper via WireGuard on ports 9102, 9103 and 9104 respectively.
5. Run from the repository root:
   `ansible-playbook -i /secure/path/hosts.json infra/ansible/playbooks/site.yml -e @/secure/path/vault.yml --ask-vault-pass`.
   When supplying the Go worker binary, preload the version-pinned
   Ghidra, Rizin, JADX and YARA images from `make sandbox-images` on
   the worker. The Go runner calls Docker directly and does not pull
   images. Its systemd unit grants access to the Docker group, which is
   equivalent to root on that host; run it only on the isolated worker.
   The separate root-only wrapper configured by `crawler_analysis_image`
   is not used by the Go service.

## Verify before considering sensor rollout

- Confirm WireGuard peer handshakes and SSH over the tunnel; verify SSH and
  administrative workloads are unreachable from outside it.
- Check the cloud and host firewalls, including Docker-forwarded traffic:
  containers on sensors cannot initiate outbound connections. Sensor
  processes can send events to the Hive Logstash endpoint on
  `64305/tcp` and system logs to Loki over WireGuard.
- Use a synthetic Cowrie log fixture to verify the private Hive path and
  check Node Exporter, cAdvisor and journal data from the platform:
  Prometheus on `:9090` and Grafana on `:3000` are WireGuard-only.
  The WireGuard listener on `:3100` accepts only Loki log writes; Loki
  queries are local to the platform. The Hive's Kibana UI is `:64297`
  on the overlay.
- The bundled Arm64 profile runs Cowrie; the x86 profile adds ElasticPot.
  The port sets are firewall allowlists, not a list of enabled
  honeypots. Only the matching Compose services can listen; narrow the
  configured allowlists to match the verified profile before rollout.
- After approvals and verification, the global `enable_sensor_ingress`
  or a `sensor_ingress_overrides` entry controls the cloud firewall. Produce
  a fresh inventory and apply the sensor playbook to synchronize the
  host firewall; both layers must permit traffic. Closing the cloud
  firewall does not require waiting for Ansible. No sensor was deployed
  or enabled as part of local verification.
