package fleet

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	region       = "fsn1"
	endpoint     = "https://fsn1.your-objectstorage.com"
	stateBucket  = "crawler-tofu-state"
	objectBucket = "crawler-artifacts"
)

var nodes = []string{"hive", "platform", "worker", "eu-fsn1", "eu-hel1", "us-ash", "us-hil", "ap-sin"}
var apps = []string{"api", "browser", "sessionizer", "shipper", "worker"}
var dnsName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]*$`)

type config struct {
	action, root, dir, adminEndpoint string
	dry, open                        bool
	cloud, access, secret            string
	sensorAccess, sensorSecret       string
	workerAccess, workerSecret       string
	openRouter, dashboard            string
	mirror                           string
	https, dns, ntp, artifacts       []string
}

func parse(args []string, env func(string) string) (config, error) {
	var c config
	if len(args) == 0 || (args[0] != "up" && args[0] != "down") {
		return c, errors.New("usage: fleet up|down [--state-dir PATH] [--dry-run] [--open-sensors (up) | --yes (down)]")
	}
	c.action = args[0]
	home, err := os.UserHomeDir()
	if err != nil {
		return c, err
	}
	flags := flag.NewFlagSet(c.action, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&c.dir, "state-dir", filepath.Join(home, ".crawler-fleet"), "private deployment workspace")
	flags.BoolVar(&c.dry, "dry-run", false, "preview without network or privileged commands")
	var yes bool
	if c.action == "up" {
		flags.BoolVar(&c.open, "open-sensors", false, "enable public sensor ingress after provisioning")
	} else {
		flags.BoolVar(&yes, "yes", false, "approve destructive teardown")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return c, err
	}
	if flags.NArg() != 0 {
		return c, errors.New("unexpected positional argument")
	}
	if c.action == "down" && !c.dry && !yes {
		return c, errors.New("fleet down destroys infrastructure and all bucket data; pass --yes")
	}
	c.root, err = os.Getwd()
	if err != nil {
		return c, err
	}
	c.dir, err = filepath.Abs(c.dir)
	if err != nil {
		return c, err
	}
	for _, path := range []string{c.root, c.dir} {
		if strings.ContainsAny(path, "\r\n\t ") {
			return c, errors.New("checkout and workspace paths must not contain whitespace")
		}
	}
	c.cloud = env("HCLOUD_TOKEN")
	c.access, c.secret = env("HETZNER_S3_ACCESS_KEY"), env("HETZNER_S3_SECRET_KEY")
	c.sensorAccess, c.sensorSecret = env("ARTIFACT_S3_ACCESS_KEY"), env("ARTIFACT_S3_SECRET_KEY")
	c.workerAccess, c.workerSecret = env("WORKER_S3_ACCESS_KEY"), env("WORKER_S3_SECRET_KEY")
	if !c.dry && (c.cloud == "" || c.access == "" || c.secret == "") {
		return c, errors.New("set HCLOUD_TOKEN, HETZNER_S3_ACCESS_KEY and HETZNER_S3_SECRET_KEY")
	}
	if c.action == "down" {
		return c, nil
	}
	c.openRouter = env("OPENROUTER_API_KEY")
	c.dashboard = env("CRAWLER_DASHBOARD_PASSWORD")
	if c.dashboard == "" {
		c.dashboard = env("CRAWLER_GRAFANA_DANIEL_PASSWORD")
	}
	if c.dashboard != "" && (len(c.dashboard) < 24 || strings.ContainsAny(c.dashboard, "\r\n")) {
		return c, errors.New("dashboard password must contain at least 24 characters and no newlines")
	}
	if (c.workerAccess == "") != (c.workerSecret == "") || (c.sensorAccess == "") != (c.sensorSecret == "") {
		return c, errors.New("provide both values of each optional S3 credential pair")
	}
	if c.workerAccess != "" && (c.workerAccess == c.sensorAccess || c.workerAccess == c.access) {
		return c, errors.New("worker S3 credentials must be separate and read-only")
	}
	c.adminEndpoint, c.mirror = env("FLEET_WG_ENDPOINT"), env("FLEET_SENSOR_APT_MIRROR")
	c.https = strings.Fields(env("FLEET_SENSOR_HTTPS_CIDRS"))
	c.dns = strings.Fields(env("FLEET_SENSOR_DNS_CIDRS"))
	c.ntp = strings.Fields(env("FLEET_SENSOR_NTP_CIDRS"))
	c.artifacts = strings.Fields(env("FLEET_SENSOR_ARTIFACT_CIDRS"))
	if c.dry && c.adminEndpoint == "" {
		c.adminEndpoint = "192.0.2.1:51820"
	}
	host, port, splitErr := net.SplitHostPort(c.adminEndpoint)
	addr, addrErr := netip.ParseAddr(host)
	validHost := addrErr == nil && addr.Is4() || dnsName.MatchString(host)
	if splitErr != nil || port != "51820" || !validHost {
		return c, errors.New("set FLEET_WG_ENDPOINT to the controller's reachable public host:51820")
	}
	if !c.dry && (!strings.HasPrefix(c.mirror, "https://") || len(c.https) == 0 || len(c.artifacts) == 0) {
		return c, errors.New("set FLEET_SENSOR_APT_MIRROR, FLEET_SENSOR_HTTPS_CIDRS and FLEET_SENSOR_ARTIFACT_CIDRS")
	}
	for _, group := range []struct {
		cidrs []string
		bits  int
	}{{c.https, 24}, {c.artifacts, 32}, {c.dns, 32}, {c.ntp, 32}} {
		for _, cidr := range group.cidrs {
			p, err := netip.ParsePrefix(cidr)
			if err != nil || !p.Addr().Is4() || p.Bits() < group.bits {
				return c, fmt.Errorf("sensor allowlists require narrow IPv4 prefixes (minimum /%d)", group.bits)
			}
		}
	}
	return c, nil
}
