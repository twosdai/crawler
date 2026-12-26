# crawler

Crawler is a Go foundation for a distributed T-Pot honeypot platform. The planned layers are sensor collection and artifact shipping, post-capture processing and analysis, and a query API for attack timelines and trends. This repository does not yet deploy sensors, process artifacts or serve attack data.

## Repository layout

| Path | Purpose |
| --- | --- |
| `cmd/api`, `internal/api` | Loopback HTTP API with health and metrics endpoints |
| `cmd/worker`, `internal/pipeline` | Worker entry point, stage interfaces and command-sequence deduplication helper |
| `cmd/shipper`, `internal/shipper` | Shipper entry point, configuration and artifact digest helper |
| `internal/observability`, `observability` | Structured logging, metrics and a local Prometheus scrape config |
| `infra/tofu`, `infra/ansible` | Hetzner Cloud configuration and sensor provisioning scaffolds |

## Infrastructure defaults

The OpenTofu scaffold models Option B: distributed sensors across multiple Hetzner Cloud locations, using Arm64 where available and supported by the workloads. It creates no cloud resources. Future deployments must block all public sensor ingress by default (`enable_sensor_ingress = false`). After verifying the private setup and controls, enable public access to the designated sensor listeners explicitly with `enable_sensor_ingress = true`; this setting must not expose administrative or observability endpoints.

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

GitHub Actions runs the `lint` and `test` jobs automatically for pull requests targeting `main` and pushes to `main`. In the GitHub ruleset or branch protection settings for `main`, require both job checks to pass before merging.
