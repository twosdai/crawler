package observability

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func readConfig(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "observability", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestObservabilityConfigs(t *testing.T) {
	for _, name := range []string{
		"prometheus.yml", "prometheus.compose.yml", "alertmanager.yml", "loki.yml", "promtail.yml",
		"targets/crawler-sessionizer.yml",
		"grafana/provisioning/datasources/datasources.yml",
		"grafana/provisioning/dashboards/dashboards.yml",
	} {
		if len(strings.TrimSpace(string(readConfig(t, name)))) == 0 {
			t.Errorf("%s is empty", name)
		}
	}
	rules := readConfig(t, "alerts/crawler-alerts.yml")
	for _, alert := range []string{
		"SensorHeartbeatSilence", "SensorNodeDown", "SensorOutboundTrafficSpike",
		"AnalysisQueueBacklog", "DecompilationFailureSpike", "HostDiskUsageHigh",
		"HostDiskUsageCritical", "APIHighErrorRate", "APIHighLatencyP95",
	} {
		if !regexp.MustCompile(`(?m)^\s*- alert: ` + alert + `\s*$`).Match(rules) {
			t.Errorf("missing alert %s", alert)
		}
	}
}

func TestProvisionedDashboards(t *testing.T) {
	for _, name := range []string{"crawler-overview", "crawler-pipeline", "crawler-api-logs"} {
		data := readConfig(t, "grafana/dashboards/"+name+".json")
		var dashboard struct {
			UID, Title string
			Panels     []json.RawMessage
		}
		if err := json.Unmarshal(data, &dashboard); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if dashboard.UID != name || dashboard.Title == "" || len(dashboard.Panels) == 0 {
			t.Errorf("%s requires a matching UID, title and panels", name)
		}
	}
}

func TestComposePublishLoopbackOnly(t *testing.T) {
	for _, name := range []string{"docker-compose.yml", "../docker-compose.yml"} {
		t.Run(name, func(t *testing.T) {
			checkLoopbackPorts(t, readConfig(t, name))
		})
	}
}

func checkLoopbackPorts(t *testing.T, config []byte) {
	t.Helper()
	var ports, inPorts int
	loopback := regexp.MustCompile(`^-\s+"127\.0\.0\.1:[0-9]+:[0-9]+"$`)
	for _, line := range strings.Split(string(config), "\n") {
		value := strings.TrimSpace(line)
		if value == "" || strings.HasPrefix(value, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if inPorts > 0 {
			if indent > inPorts {
				ports++
				if !loopback.MatchString(value) {
					t.Errorf("expected a loopback-only published port, got %q", value)
				}
				continue
			}
			inPorts = 0
		}
		if strings.HasPrefix(value, "ports:") {
			if value != "ports:" {
				t.Errorf("expected a block list for published ports, got %q", value)
			}
			inPorts = indent
		}
	}
	if ports == 0 {
		t.Error("no published ports found")
	}
}
