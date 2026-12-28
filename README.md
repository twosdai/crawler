# crawler

Crawler is a Go foundation for a distributed T-Pot honeypot platform. The local demo ships synthetic Cowrie logs, groups them into sessions, analyzes them, and serves attack data from TimescaleDB. It does not deploy a sensor.

## Repository layout

| Path | Purpose |
| --- | --- |
| `cmd/api`, `internal/api` | Query API for attacks, timelines, analysis, payloads and trends |
| `cmd/sessionizer`, `cmd/worker`, `internal/pipeline` | Cowrie session grouping, persistent queue, replay and analysis |
| `cmd/browser`, `internal/browser` | VPN-only malware browser: functions, call navigation and AI questions |
| `cmd/shipper`, `internal/shipper` | Artifact shipping and local object storage |
| `internal/observability`, `observability` | Structured logs, metrics, scrape configs and Grafana dashboards |
| `infra/tofu`, `infra/ansible` | Hetzner Cloud configuration and sensor provisioning scaffolds |

## Local end-to-end run

From the repository root with Docker and Compose:

```sh
docker compose up -d --build
curl -fsS -H "Authorization: Bearer ${CRAWLER_LOCAL_API_KEY:-local-demo}" \
  http://127.0.0.1:8080/v1/attacks
curl -fsS -H "Authorization: Bearer ${CRAWLER_LOCAL_API_KEY:-local-demo}" \
  http://127.0.0.1:8080/v1/attacks/sess-wave-01/analysis
```

After startup, retry the first request until `total` is `2` and it lists
`sess-wave-01` and `sess-wave-02`. The shipper copies the synthetic Cowrie fixture
to a shared object store, the sessionizer enqueues both sessions, and the worker
uses the bundled synthetic artifact and offline mock analysis. The API reads the
results from TimescaleDB, not from demo seed data.

- [Prometheus targets](http://127.0.0.1:9090/targets): all four `crawler-*` jobs should
  be **UP**. Try `crawler_ingestion_events_total` or `crawler_dedup_lookups_total`.
- [Grafana](http://127.0.0.1:3000) (local default `admin` / `admin`): open the
  **Crawler** dashboards for metrics, or select **Loki** in **Explore** and query
  `{job="crawler",service=~"crawler-(api|worker|shipper|sessionizer)"}` for logs.
  Allow a few seconds for Prometheus scrapes and Promtail file discovery.
- [Malware browser](http://127.0.0.1:8090): create a Grafana user named `daniel`
  (Administration → Users), then sign in with it. AI questions stay off without
  an `llm-api-key` systemd credential. **Sessions** groups captured files by
  attack session; highlight code, or click a line number (shift-click for a
  range), to ask about just those lines.
- [Alertmanager](http://127.0.0.1:9093) shows local alert state; no notifications are configured.

The stack publishes only loopback ports, creates no cloud resources, and leaves
`enable_sensor_ingress = false`. To remove the stack and its local data, run
`docker compose down -v`.

## Infrastructure defaults

See [Bring up the Hetzner fleet from scratch](infra/bringup.md) to deploy without
restoring any previous infrastructure state, keys or data.

The OpenTofu scaffold models Option B: an AMD64 fleet with distributed sensors across multiple Hetzner Cloud locations. It creates no cloud resources. Future deployments must block all public sensor ingress by default (`enable_sensor_ingress = false`). After verifying the private setup and controls, enable public access to the designated sensor listeners explicitly with `enable_sensor_ingress = true`; this setting must not expose administrative or observability endpoints.

## Analysis sandbox and sessionizer checkpoint

`worker -sandbox` analyzes payloads in local x86-64 images built from [sandbox/](sandbox/):
Ghidra headless (falling back to rizin disassembly), jadx and YARA. Bases are pinned by
digest, tool downloads by SHA-256 and apt packages by Debian snapshot. Containers run
with `--network=none`, `--pull=never` and the worker's uid; nothing is published to a registry.

```sh
make sandbox-images  # Build the images and the harmless test binaries
make test-sandbox    # Also run the worker against those binaries
```

When changing `sandbox/`, bump the image tag in both the `Makefile` and `DefaultSandboxConfig`
so cached analyses are invalidated.

`sessionizer -cowrie <file> -once=false` checkpoints its offset and open sessions to
`<file>.sessionizer-state` (override with `-state-file`), so a restart resumes where it
stopped. Delivery is at least once: a crash before the checkpoint re-reads the last batch.

## Development and CI

Install Go 1.24, golangci-lint v2 and OpenTofu. Run:

```sh
make lint           # Go lint and formatting checks
make test           # Unit tests with the race detector
make build          # Compile all Go packages and commands
make tofu-fmt       # Check OpenTofu formatting
make tofu-validate  # Initialize without a backend, then validate
make check          # All of the above
```

OpenTofu validation downloads the provider but does not need Hetzner credentials. For local observability, see [observability/README.md](observability/README.md).

GitHub Actions runs the `lint`, `test` and `sandbox` jobs automatically for pull requests targeting `main` and pushes to `main`. In the GitHub ruleset or branch protection settings for `main`, require both job checks to pass before merging.
