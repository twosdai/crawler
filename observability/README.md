# Observability

## Run locally

For the full synthetic shipper-to-API flow, use the [root Compose demo](../README.md#local-end-to-end-run).
Use this directory for the observability-only stack and optional standalone API.

From this directory, on a Linux Docker host with Compose v2 and systemd:

```sh
docker compose --profile demo up -d
docker compose --profile demo exec demo-api curl -fsS http://127.0.0.1:8080/healthz
docker compose --profile demo exec demo-api curl -fsS http://127.0.0.1:8080/metrics
```

The demo runs the existing Go API in Prometheus's network namespace so that
Prometheus can scrape the API's loopback listener without publishing an API port.
The first run compiles Go inside the container; if the API is still starting,
retry the request. The health check increments `crawler_health_checks_total`,
and the API startup JSON log is collected by Promtail. The optional demo profile
does not start sensors, workers or exporters. Use `docker compose up -d` without
the profile to start only the observability services; the demo target will show
as down. No services are published outside the host's loopback interface.
Loki has no published host port; use Grafana to query logs.

- [Prometheus targets](http://127.0.0.1:9090/targets): verify the demo API is up,
  then query `crawler_health_checks_total` after the next scrape.
- [Grafana](http://127.0.0.1:3000): sign in with the local-only default
  `admin`/`admin` and open the **Crawler** folder. **Crawler Overview** shows
  scrape status, **Crawler API and Logs** shows health-check counts and
  structured logs, and **Crawler Analysis Pipeline** shows worker metrics when
  a worker is connected. The other panels remain empty without their producers.
- [Alertmanager](http://127.0.0.1:9093): inspect alert state. No notifications are
  sent by the checked-in receivers.

Stop with `docker compose --profile demo down`; add `-v` only if you want to
delete stored metrics, logs, positions and Grafana state.

To validate the configuration using the same tools shipped by the containers:

```sh
docker compose --profile demo config --quiet
docker compose run --rm --no-deps --entrypoint promtool prometheus check config /etc/prometheus/prometheus.yml
docker compose run --rm --no-deps --entrypoint amtool alertmanager check-config /etc/alertmanager/alertmanager.yml
docker compose run --rm --no-deps loki -config.file=/etc/loki/config.yml -verify-config=true
docker compose run --rm --no-deps promtail -config.file=/etc/promtail/config.yml -check-syntax
```

## Connect real producers

- Put Prometheus file-discovery YAML in `targets/`. Use filenames ending in
  `.local.yml` (gitignored) and beginning with `crawler-api`, `crawler-worker`,
  `crawler-shipper`, `crawler-sessionizer`, `node-exporter` or `cadvisor`. One target group per sensor lets you attach
  a stable sensor ID, region, and monitored interface to its node exporter:

  ```yaml
  # targets/node-exporter-sensors.local.yml
  - targets: ["10.88.0.11:9100"]
    labels:
      role: sensor
      sensor: sensor-example
      region: example-region
      sensor_egress_device: eth0
  ```

  Replace the address and device with the private WireGuard address and actual
  outbound interface. The node-down alert detects loss of exporter reachability
  over that path; it does not distinguish a failed exporter from tunnel failure.
  Use the same `sensor` and `region` when recording heartbeats. Include node
  exporter and cAdvisor targets for the Hive, worker and API as well. Deploy
  exporters separately and verify the Prometheus container can route to each
  private target. Remove the demo static target from the production config.
- Go services should use `internal/observability.NewServiceLogger` for JSON logs,
  `HTTPMiddleware` for named route templates (not concrete paths as metric labels),
  and the registry recording methods at their ingestion, shipping, analysis and
  heartbeat call sites. The local demo wires these into the API, worker, shipper
  and sessionizer.
- Promtail reads `/var/log/crawler/*.jsonl` and keeps the original JSON log line
  for Loki queries. Set `service` in each log or name the file
  `crawler-api.jsonl`, `crawler-worker.jsonl`, `crawler-shipper.jsonl`, or `crawler-sessionizer.jsonl`.
  For host log files, replace the read-only `crawler-logs` volume mount with the
  host log directory. For systemd, edit the allowed units in `promtail.yml`.
  Kernel nftables drops must use a matching prefix such as `crawler-egress-drop`.
  Configure remote agents to send logs to Loki over a secured private endpoint;
  do not send raw honeypot payloads here. Promtail is end-of-life; migrate the
  scrape stages to a supported collector before production deployment.
- Before production, configure private/VPN access, Grafana credentials, and
  Alertmanager webhook/Slack secrets as mounted files. Adjust alert thresholds
  to the observed baseline, and size persistent storage for retention (15 days
  of Prometheus metrics, 7 days of Loki logs here). No cloud resources are
  provisioned by this stack.
