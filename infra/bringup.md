# Bring up the Hetzner fleet from scratch

Start from a clean checkout and an empty Hetzner project. No previous state,
bucket, inventory, keys or data is required. The commands below run from the
repo root unless noted. Do not enable public sensor ingress until the private
fleet works.

## 1. Prepare the controller and create fresh buckets

Use a Linux controller with a reachable UDP WireGuard endpoint and OpenTofu,
AWS CLI, Go (see [go.mod](../go.mod)), Docker with amd64 builds, Ansible,
WireGuard, OpenSSH and jq. Check Hetzner quota and the availability of the
server types in the configured locations.

Load the following from a password manager or secret store, not from the repo:
`HCLOUD_TOKEN` (project API), `HETZNER_S3_ACCESS_KEY` and
`HETZNER_S3_SECRET_KEY` (Object Storage). For optional OpenRouter features use
`OPENROUTER_API_KEY`. For Daniel's Grafana/browser login use
`CRAWLER_GRAFANA_DANIEL_PASSWORD` or `CRAWLER_DASHBOARD_PASSWORD_CHOSEN`.
Never commit the values or paste them into commands, logs or inventory.

```sh
umask 077
export FLEET="$HOME/crawler-operator"
mkdir -m 700 "$FLEET"
ssh-keygen -t ed25519 -f "$FLEET/deploy"
wg genkey > "$FLEET/admin-wg.key"
wg pubkey < "$FLEET/admin-wg.key" > "$FLEET/admin-wg.pub"
export AWS_ACCESS_KEY_ID="$HETZNER_S3_ACCESS_KEY"
export AWS_SECRET_ACCESS_KEY="$HETZNER_S3_SECRET_KEY"
s3() { aws --region fsn1 --endpoint-url https://fsn1.your-objectstorage.com s3api "$@"; }
s3 create-bucket --bucket crawler-tofu-state
s3 put-bucket-versioning --bucket crawler-tofu-state --versioning-configuration Status=Enabled
s3 create-bucket --bucket crawler-artifacts
cp infra/tofu/backend.hcl.example "$FLEET/backend.hcl"
cp infra/tofu/terraform.tfvars.example "$FLEET/fleet.tfvars"
```

Keep both buckets private; set artifact retention as appropriate. If a bucket
name is unavailable, choose a fresh one and edit the matching backend or artifact
setting. The new state bucket starts empty; retain it only for managing this
deployment, and delete it after a future destroy if nothing should remain.

## 2. Create the private fleet

In `fleet.tfvars`, set `ssh_public_keys.operator` to the contents of
`deploy.pub`, and fill `wireguard_admin_peer` with the new admin public key,
reachable UDP endpoint and overlay IP (defaults below assume `10.20.0.1`).
Set `sensor_apt_mirror` to an approved HTTPS Ubuntu mirror, and configure
`sensor_dns_cidrs`, `sensor_ntp_cidrs`, `sensor_https_cidrs` and
`sensor_artifact_https_cidrs` for the required bootstrap and S3 endpoints.
Allow only approved destinations; pre-stage images if registry egress is
not approved. Leave `enable_sensor_ingress = false` and leave the API load
balancer without certificates unless separately approving public API access.

```sh
tofu -chdir=infra/tofu init -reconfigure -backend-config="$FLEET/backend.hcl"
tofu -chdir=infra/tofu plan -var-file="$FLEET/fleet.tfvars"
tofu -chdir=infra/tofu apply -var-file="$FLEET/fleet.tfvars"
tofu -chdir=infra/tofu output -json ansible_inventory > "$FLEET/hosts.json"
```

Each node creates its own WireGuard private key at first boot. From the
trusted Hetzner console collect the `Crawler WireGuard public key` for each
node and verify its identity. Create the controller's WireGuard interface with
`Address = 10.20.0.1/32`, the new admin private key and the advertised
`ListenPort`. Add one peer per inventory host: verified node public key,
`AllowedIPs = <wg_ip>/32`, and `Endpoint = <public_ip>:51820`. Bring it up with
`sudo wg-quick up <controller-config-path>`. Pin each SSH host key using its
verified console fingerprint in `$FLEET/known_hosts`; do not open public
management SSH.

## 3. Build and configure the services

```sh
mkdir -p "$FLEET/bin"
for app in api browser sessionizer shipper worker; do
  GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o "$FLEET/bin/$app" "./cmd/$app"
done
make sandbox-images
```

On Platform, identify the attached data device from `hosts.json` against the
Hetzner volume before formatting it as ext4. Only format a **new, empty** volume;
the playbook never formats disks. On Worker, load the sandbox images built by
`make sandbox-images`, including Ghidra `crawler/sandbox-ghidra:12.2-4`:

```sh
docker save crawler/sandbox-ghidra:12.2-4 crawler/sandbox-rizin:0.9.1-1 \
  crawler/sandbox-jadx:1.5.7-1 crawler/sandbox-yara:4.2.3-1 |
  ssh -o UserKnownHostsFile="$FLEET/known_hosts" -o StrictHostKeyChecking=yes \
    -i "$FLEET/deploy" crawler@10.20.0.4 'sudo -n docker load'
```

Create a new `$FLEET/vault.yml` with `ansible-vault create`. Include:

- `crawler_wireguard_public_keys`: map each inventory hostname to its verified
  node key. For Daniel's optional dashboard-only WireGuard peer, generate a
  separate key on his device and add `dashboard_vpn_peers` with `name`,
  `public_key` and an unused overlay `ip`, e.g. `10.20.0.20`.
- `crawler_postgres_password`, `crawler_redis_password` and
  `crawler_grafana_password`: fresh independent, URL-safe passwords of at least
  24 characters. Optionally add `crawler_grafana_postgres_password` for the
  lineage dashboard.
- `crawler_go_binaries.amd64`: map all five app names to the absolute built
  paths. Under `crawler_go_environment`, set a `DATABASE_URL` environment-file
  line for `api`, `browser`, `sessionizer` and `worker` using
  `postgres://crawler:<vaulted-password>@10.20.0.3:5432/crawler?sslmode=disable`
  over WireGuard. Generate a Query API key with `openssl rand -hex 24` in a
  private session and save it in the secret store. In the same vaulted
  `crawler_go_environment.api` block, add
  `API_KEYS=operator:<generated-key>:read`. Use the key as a bearer token for
  private Query API requests; do not put it in a URL.
- `crawler_artifacts_s3_enabled: true`. Provision the host-encrypted credentials
  below before running the playbooks. Use least-privilege bucket credentials.
- Leave remote AI off by default. If approved, enable
  `crawler_browser_ai_enabled` and/or disable `crawler_worker_mock_ai`, and set
  the corresponding vaulted LLM keys from `OPENROUTER_API_KEY`. The roles install
  them as host-encrypted systemd credentials.

```sh
export ANSIBLE_CONFIG="$PWD/infra/ansible/ansible.cfg"
export ANSIBLE_PRIVATE_KEY_FILE="$FLEET/deploy"
export ANSIBLE_SSH_COMMON_ARGS="-o UserKnownHostsFile=$FLEET/known_hosts -o StrictHostKeyChecking=yes"
```

Generate a shared shipper key once (requires OpenSSL). From the secret store,
load sensor credentials into `ARTIFACT_S3_ACCESS_KEY` and
`ARTIFACT_S3_SECRET_KEY` (object existence checks and writes), and separate
read-only credentials into `WORKER_S3_ACCESS_KEY` and `WORKER_S3_SECRET_KEY`
(object reads). Scope both to the artifact bucket and ensure missing objects
return HTTP 404. Do not enable shell tracing. Use the same shipper key
everywhere; store it securely if you want to decrypt data from this deployment
later.

```sh
SHIPPER_KEY=$(openssl rand -hex 32)
install_credential() {
  ssh -o UserKnownHostsFile="$FLEET/known_hosts" -o StrictHostKeyChecking=yes \
    -i "$FLEET/deploy" "crawler@$1" \
    "sudo -n install -d -m 0700 /etc/credstore.encrypted &&
     sudo -n systemd-creds encrypt --name=$3 - /etc/credstore.encrypted/crawler-$2-$3"
}
for target in 10.20.0.11 10.20.0.12 10.20.0.13 10.20.0.14 10.20.0.15; do
  printf '%s' "$ARTIFACT_S3_ACCESS_KEY" | install_credential "$target" shipper s3-access-key
  printf '%s' "$ARTIFACT_S3_SECRET_KEY" | install_credential "$target" shipper s3-secret-key
  printf '%s' "$SHIPPER_KEY" | install_credential "$target" shipper shipper-key
done
printf '%s' "$WORKER_S3_ACCESS_KEY" | install_credential 10.20.0.4 worker s3-access-key
printf '%s' "$WORKER_S3_SECRET_KEY" | install_credential 10.20.0.4 worker s3-secret-key
printf '%s' "$SHIPPER_KEY" | install_credential 10.20.0.4 worker shipper-key
unset SHIPPER_KEY ARTIFACT_S3_ACCESS_KEY ARTIFACT_S3_SECRET_KEY \
  WORKER_S3_ACCESS_KEY WORKER_S3_SECRET_KEY
```

Run the playbooks (adjust the addresses above if you changed the defaults):

```sh
fleet_play() {
  ansible-playbook -i "$FLEET/hosts.json" "infra/ansible/playbooks/$1.yml" \
    -e "@$FLEET/vault.yml" --ask-vault-pass
}
fleet_play platform
fleet_play tpot-hive
fleet_play tpot-sensor
```

## 4. Verify privately, then enable sensor ingress

Confirm all WireGuard handshakes, private SSH, platform/worker health, and
running Compose services on the five sensors. In Grafana create the user
`daniel` with the chosen dashboard password; verify his peer can sign in to
`http://10.20.0.3:3000/` and `http://10.20.0.3:8090/`.

```sh
curl -fsS http://10.20.0.3:8090/healthz
curl -fsS http://10.20.0.3:9090/api/v1/targets |
  jq -e '[.data.activeTargets[].health] | length == 24 and all(. == "up")'
```

Set `enable_sensor_ingress = true` in `fleet.tfvars`, then apply the cloud
rules and reapply the sensor host rules using the refreshed inventory:

```sh
tofu -chdir=infra/tofu plan -var-file="$FLEET/fleet.tfvars"
tofu -chdir=infra/tofu apply -var-file="$FLEET/fleet.tfvars"
tofu -chdir=infra/tofu output -json ansible_inventory > "$FLEET/hosts.json"
fleet_play tpot-sensor
```

From outside the tunnel, verify only approved honeypot listeners answer and
that administrative SSH, databases, dashboards and metrics remain private.
Verify a harmless Cowrie upload reaches `crawler-artifacts` and matches its
original size and SHA-256 after decryption. Recheck Prometheus after rollout.
