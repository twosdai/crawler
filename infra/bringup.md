# Bring the Hetzner fleet up or down

## Handoff: fleet off; do not run

The previous fleet and both S3 buckets were torn down under TASK-34. TASK-35
preserves the automation for a future operator; it is not authorization to
recreate the fleet. No live run of this CLI was performed. Do not run
`fleet up` or `fleet down` until the owner explicitly requests a live operation.

Before using the CLI, review the outstanding findings from
[PR #38](https://github.com/twosdai/crawler/pull/38):

- Keep the Query API on loopback behind the existing private systemd socket
  proxy. The proxy already listens on `10.20.0.3:8080`; binding the Go API to
  that same address would conflict. Verify the full path on an authorized run.
- Grafana can report an existing Daniel account as HTTP 412. Also, when no
  optional dashboard password is supplied, the current CLI only creates
  credentials for Grafana's admin account.
- Teardown checks for the state bucket, not the current state object
  (`prod/crawler.tfstate`). Do not purge the buckets when state is missing or
  unreadable until the project inventory has been independently verified.
  Also review graceful OpenTofu cancellation so it can release its S3 lock.
- If a node is replaced at the same overlay IP, its pinned SSH key can go
  stale. Refresh only after confirming the replacement and its authenticated
  WireGuard peer; don't disable host-key checks globally.
- Keep the deployment's S3 credentials off the nodes. Supply separate scoped
  sensor and worker credentials if artifact transfer is needed.

## Commands for an authorized future deployment

Run these commands from the repository root on a Linux controller with Go, Make,
OpenTofu, AWS CLI, Ansible, Docker with Buildx, OpenSSH, curl, and WireGuard.
The controller needs noninteractive `sudo` for WireGuard and a publicly
reachable UDP/51820 endpoint (forward it if behind NAT). SSH stays on WireGuard
from first boot.

Load `HCLOUD_TOKEN`, `HETZNER_S3_ACCESS_KEY` and `HETZNER_S3_SECRET_KEY` from
your secret store. Use an empty, dedicated Hetzner project. Set
`FLEET_WG_ENDPOINT` to the controller's reachable `host:51820`. Set
`FLEET_SENSOR_APT_MIRROR` to an approved HTTPS Ubuntu mirror, and
`FLEET_SENSOR_HTTPS_CIDRS` and `FLEET_SENSOR_ARTIFACT_CIDRS` to space-separated
IPv4 CIDRs for the mirror/registry and artifact S3 endpoint, respectively.
Include image registry redirects; use /24 or narrower for mirror/registry
and /32 for artifact S3. Set `FLEET_SENSOR_DNS_CIDRS` and
`FLEET_SENSOR_NTP_CIDRS` to approved /32 endpoints as needed. See
[Ansible networking prerequisites](ansible/README.md) for bootstrap details.

Optional secrets:

- Enable encrypted artifact transfer with both scoped credential pairs:
  `ARTIFACT_S3_ACCESS_KEY` / `ARTIFACT_S3_SECRET_KEY` for sensor HEAD/PUT
  (missing objects must return 404), and `WORKER_S3_ACCESS_KEY` /
  `WORKER_S3_SECRET_KEY` for read-only access. Do not give nodes backend
  credentials. Without both pairs, the artifact bucket is created but
  transfer is disabled.
- Set `CRAWLER_DASHBOARD_PASSWORD` (or `CRAWLER_GRAFANA_DANIEL_PASSWORD`) to
  create Daniel's private Grafana/browser login. Otherwise use the generated
  Grafana admin credentials from the vault. Supply `OPENROUTER_API_KEY` only
  if the deployment is approved to use remote AI.

```sh
make fleet-up FLEET_FLAGS=--dry-run
make fleet-up
# Opt in to public honeypot listeners after private health checks:
make fleet-up FLEET_FLAGS=--open-sensors
```

No previous state is needed. The CLI creates the two buckets, an encrypted
Ansible vault, a deploy SSH key, and nine WireGuard keypairs. It passes each
node its key through sensitive OpenTofu cloud-init, then pins SSH host keys on
the authenticated tunnel. No console step is needed. Keep
`~/.crawler-fleet` (or `--state-dir /absolute/path`) outside the checkout.
Protect both the workspace and state bucket: sensitive values are redacted in
plans but node keys are present in cloud-init user data and remote state.
Reuse the same workspace to retry or tear down. Recover the generated admin
password and read-scoped Query API key from the Ansible vault in a private session.

On the controller's WireGuard tunnel, Grafana, the malware browser and Query
API are at `10.20.0.3` on ports `3000`, `8090` and `8080`, respectively.

```sh
make fleet-down FLEET_FLAGS=--dry-run
make fleet-down CONFIRM=1
```

Teardown destroys the tracked fleet, permanently removes both managed buckets
including all versions and pending uploads, and deletes the local workspace.
It stops before bucket deletion if infrastructure destruction fails. Neither
dry run invokes tools or creates a workspace.
