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
   To enable the **Attack Session Lineage** dashboard, also supply an
   independent vaulted `crawler_grafana_postgres_password` using the
   same character and length rules. The attack tables must exist (the Go
   services apply their migrations). Ansible uses the existing Grafana admin
   login to provision a TimescaleDB datasource with the restricted
   `grafana_lineage` database login. Grafana retains its WireGuard address and
   connects to the Compose database through a host-loopback-only port.
   To enable the native T-Pot landing page and Live Attack Map on Hive,
   set `crawler_tpot_web_htpasswd` to a vaulted Apache htpasswd file's
   contents (use bcrypt hashes, e.g. `htpasswd -nB <username>`; do not
   commit the hashes). Set `crawler_tpot_web_tls_cert_path` and
   `crawler_tpot_web_tls_key_path` to absolute paths to existing files on
   Hive. Use a certificate trusted by operator browsers and valid for the
   Hive WireGuard address. The UI replaces the direct HTTP Kibana listener
   with authenticated HTTPS on the same WireGuard address and port
   (`https://<hive-wg-ip>:64297/`, `/map/`, and `/kibana/`). No other
   native UI ports or Elasticsearch routes are published. Without these
   opt-in settings, direct VPN-only Kibana remains available.
   The Hive role restarts its Compose stack when its configuration changes,
   so schedule the rollout for a brief Logstash intake interruption.
3. On the platform host, verify the identity of the 200 GB attached volume
   against the inventory's `crawler_data_device` and prepare an ext4
   filesystem **only if the volume is new and empty**. The role never
   formats disks. It mounts the data volume at `/srv/crawler` before
   starting TimescaleDB, Redis, Prometheus, Loki and Grafana.
4. Optionally supply controller paths under `crawler_go_binaries`, keyed
   by architecture (`arm64` or `amd64`) and app name (`sessionizer`,
   `shipper`, `api`, `worker`, `browser`). Pass application-specific settings as
   systemd environment-file text under `crawler_go_environment` keyed
   by app name. The API listens on loopback port 8080 behind the existing
   private proxy. The API, browser, sessionizer and worker need `DATABASE_URL` for
   the platform's WireGuard PostgreSQL address.
   Sensors forward Cowrie to Hive's existing private Logstash HTTP input.
   Hive writes Cowrie events to `hive/forwarded-cowrie/cowrie.jsonl` beneath
   `crawler_root`; the sessionizer follows it with a persistent
   checkpoint. Set `crawler_sessionizer_spool_dir` only to override that
   input. Include the forwarded file in the host's log retention policy.
   Set `crawler_worker_artifacts_dir` and `crawler_worker_tty_dir` for
   optional local inputs. The worker uses mock AI by default. To enable
   remote AI, explicitly set `crawler_worker_mock_ai: false` and supply
   `crawler_worker_llm_api_key` in the operator vault. The worker role
   encrypts that key on the worker and loads it as a systemd credential.
   Override `crawler_worker_llm_endpoint` (default
   `https://openrouter.ai/api/v1`), `crawler_worker_llm_model` (default
   `openai/gpt-4o-mini`), and `crawler_worker_ai_daily_token_budget` (default
   `100000`) as needed. Choose a model supporting JSON object output and
   confirm the provider is approved to receive trimmed attack telemetry
   before opting in. The token budget is per running worker, not an
   account-wide billing limit.
   Prometheus scrapes sessionizer, worker and shipper via WireGuard on ports
   9102, 9103 and 9104 respectively.

   To enable encrypted artifact transfer, approve the S3 endpoint's current
   IPv4 addresses as `sensor_artifact_https_cidrs` (/32s) in OpenTofu and
   regenerate the inventory. Both the cloud and host firewalls use these
   addresses for outbound TCP/443 only. Keep the list current if the
   endpoint's DNS changes. No sensor ingress changes are needed.
   Set `crawler_artifacts_s3_enabled: true` for the shipper and worker;
   defaults are `https://fsn1.your-objectstorage.com`, signing region
   `fsn1`, and bucket `crawler-artifacts`.
   Provision the three host-encrypted systemd credentials generated with
   `systemd-creds encrypt`, with names `s3-access-key`, `s3-secret-key`,
   and `shipper-key`, at
   `/etc/credstore.encrypted/crawler-<service>-<name>` (service is
   `shipper` or `worker`). Feed the plaintext credentials through stdin
   rather than saving them in a file. Use the same 64-character hex
   encryption key on all shippers and the worker. Use bucket-scoped S3
   credentials allowed to check and write objects on the sensors and read
   objects on the worker; missing objects must return 404.
   For standalone CLI use, the corresponding environment variables are
   `CRAWLER_S3_ACCESS_KEY`, `CRAWLER_S3_SECRET_KEY`, and
   `CRAWLER_SHIPPER_KEY_HEX`. The shipper retains source files and uses local
   storage when S3 is disabled. The worker checks local files first and waits
   briefly on a missing remote object to allow the next shipper scan.
5. Run from the repository root:
   `ansible-playbook -i /secure/path/hosts.json infra/ansible/playbooks/site.yml -e @/secure/path/vault.yml --ask-vault-pass`.
   When supplying the Go worker binary, preload the version-pinned
   Ghidra, Rizin, JADX and YARA images from `make sandbox-images` on
   the worker. The Go runner calls Docker directly and does not pull
   images. Its systemd unit grants access to the Docker group, which is
   equivalent to root on that host; run it only on the isolated worker.
   The separate root-only wrapper configured by `crawler_analysis_image`
   is not used by the Go service.

## Malware browser

Supplying a `browser` binary runs `crawler-browser` on the platform host at
`http://<platform-wg-ip>:8090/`, reachable only by the admin and
`dashboard_vpn_peers` addresses. Set `crawler_go_environment.browser` to the
`DATABASE_URL` line used by the API. Sign in with the Grafana login `daniel`
(create that user in Grafana first); no other login is accepted.

AI questions are off until `crawler_browser_ai_enabled: true` and
`crawler_browser_llm_api_key` are in the operator vault. The key is stored only
as a host-encrypted systemd credential. Override
`crawler_browser_llm_endpoint`, `crawler_browser_llm_model` and
`crawler_browser_ai_daily_token_budget` as needed (the endpoint must be HTTPS
on `openrouter.ai`). Per-function AI notes are generated only on request, share
the browser's daily cap with questions, and are cached by function code and
model. Functions classified as Go standard library are labelled but can still
get notes on demand. AI suggestions are
shown separately and never replace recovered symbols. The browser's cap is
kept in the database and is separate from the worker's.

Recovered Go names, packages and locations need the
`crawler/sandbox-ghidra:12.2-4` image on the worker. Build it from the release
checkout with
`docker build --platform linux/amd64 --target ghidra -t crawler/sandbox-ghidra:12.2-4 sandbox`.
If building off-host, transfer it with
`docker save crawler/sandbox-ghidra:12.2-4` and `docker load` on the worker.
Build the matching binaries with `go build -o bin/worker ./cmd/worker` and
`go build -o bin/browser ./cmd/browser`, then update the existing
`crawler_go_binaries` paths and run the site playbook for the worker and
platform. It restarts `crawler-worker` and `crawler-browser` when their binaries
change; service startup applies database migrations.

To index unindexed binaries, run once on the worker with its usual
`DATABASE_URL`, S3 flags and credentials:

```sh
systemd-run --wait --pipe -p DynamicUser=yes -p SupplementaryGroups=docker \
  -p RuntimeDirectory=crawler-backfill -p Environment=TMPDIR=/run/crawler-backfill \
  -p EnvironmentFile=/etc/crawler/worker.env \
  -p LoadCredentialEncrypted=s3-access-key:/etc/credstore.encrypted/crawler-worker-s3-access-key \
  -p LoadCredentialEncrypted=s3-secret-key:/etc/credstore.encrypted/crawler-worker-s3-secret-key \
  -p LoadCredentialEncrypted=shipper-key:/etc/credstore.encrypted/crawler-worker-shipper-key \
  /usr/local/bin/crawler-worker -sandbox -backfill-functions -s3-endpoint=<endpoint> -s3-region=fsn1 -s3-bucket=crawler-artifacts
```

To refresh an already indexed binary, repeat the command with
`-function-payload-prefix=<unique 12–64 character SHA-256 prefix>`. For the
captured Go miners, run it once with `-function-payload-prefix=552effeb9483`
and once with `-function-payload-prefix=ef1ef1954560`. The previous index
stays available if the sandbox cannot export replacement functions.

## Verify before considering sensor rollout

For dashboard-only VPN access, set `dashboard_vpn_peers` in the operator
vars file passed to Ansible. It defaults to an empty list. Supply a
`name`, a WireGuard `public_key`, and an unused IPv4 overlay `ip` (without
a CIDR suffix) for each operator. Use keys and addresses distinct from all
other peers, including the admin and mesh hosts. Keep actual peer entries
out of the repository. Ansible configures these peers on Platform and Hive
only. They can reach Grafana and the malware browser on Platform and Kibana on Hive, but not the
other overlay services. Changing the WireGuard configuration uses the
existing WireGuard restart handler.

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
