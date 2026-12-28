package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type host struct {
	ID      json.Number `json:"id"`
	Address string      `json:"wg_ip"`
	Public  string      `json:"public_ip"`
	Device  string      `json:"crawler_data_device"`
}

var volumePath = regexp.MustCompile(`^/dev/disk/by-id/scsi-0HC_Volume_[0-9]+$`)

func readInventory(data []byte) (map[string]host, error) {
	var inventory struct {
		All struct {
			Children map[string]struct{ Hosts map[string]host } `json:"children"`
		}
	}
	if err := json.Unmarshal(data, &inventory); err != nil {
		return nil, errors.New("invalid OpenTofu inventory")
	}
	hosts := make(map[string]host)
	for _, group := range inventory.All.Children {
		for name, h := range group.Hosts {
			hosts[name] = h
		}
	}
	seen := make(map[string]bool)
	for _, name := range nodes {
		h := hosts[name]
		overlay, e1 := netip.ParseAddr(h.Address)
		public, e2 := netip.ParseAddr(h.Public)
		id, idErr := h.ID.Int64()
		if idErr != nil || id <= 0 || e1 != nil || e2 != nil || !public.Is4() || !netip.MustParsePrefix("10.20.0.0/24").Contains(overlay) || h.Address == "10.20.0.1" || seen[h.Address] {
			return nil, fmt.Errorf("invalid or missing inventory address for %s", name)
		}
		seen[h.Address] = true
	}
	if hosts["platform"].Address != "10.20.0.3" || !volumePath.MatchString(hosts["platform"].Device) {
		return nil, errors.New("invalid platform address or attached device")
	}
	return hosts, nil
}

func (w workspace) refreshInventory(ctx context.Context) (map[string]host, error) {
	b, err := w.tofu(ctx, "Read fleet inventory", "output", "-json", "ansible_inventory")
	if err != nil {
		return nil, err
	}
	hosts, err := readInventory(b)
	if err != nil {
		return nil, err
	}
	if err := w.refreshPins(ctx, hosts); err != nil {
		return nil, err
	}
	return hosts, w.write("hosts.json", b)
}

func (w workspace) refreshPins(ctx context.Context, hosts map[string]host) error {
	if !w.exists("known_hosts") {
		return nil
	}
	b, err := w.read("hosts.json")
	if err != nil {
		return err
	}
	previous, err := readInventory(b)
	if err != nil {
		return err
	}
	oldIDs := make(map[string]json.Number)
	for _, name := range nodes {
		h := previous[name]
		oldIDs[h.Address] = h.ID
	}
	for _, name := range nodes {
		h := hosts[name]
		if id, ok := oldIDs[h.Address]; ok && id != h.ID {
			if _, err := w.step(ctx, "Remove old SSH pin for replaced "+name, command{name: "ssh-keygen",
				args: []string{"-R", h.Address, "-f", w.path("known_hosts")}}); err != nil {
				return err
			}
		}
	}
	// The next SSH connection still uses the authenticated WireGuard interface.
	return nil
}

const tunnel = "crawler-fleet"

func (w workspace) wireGuard(ctx context.Context, keys map[string]identity, hosts map[string]host) error {
	var conf strings.Builder
	fmt.Fprintf(&conf, "[Interface]\nAddress = 10.20.0.1/32\nListenPort = 51820\nPrivateKey = %s\n", keys["operator"].Private)
	for _, name := range nodes {
		h := hosts[name]
		fmt.Fprintf(&conf, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\nEndpoint = %s:51820\n", keys[name].Public, h.Address, h.Public)
	}
	if _, err := os.Stat("/sys/class/net/" + tunnel); err == nil {
		if !w.exists("tunnel-owned") {
			return errors.New("crawler-fleet interface already exists and is not owned by this workspace")
		}
		if _, err := w.step(ctx, "Refresh operator WireGuard interface", command{name: "sudo", args: []string{"-n", "wg-quick", "down", w.path(tunnel + ".conf")}}); err != nil {
			return err
		}
	}
	if err := w.write(tunnel+".conf", []byte(conf.String())); err != nil {
		return err
	}
	if err := w.write("tunnel-owned", nil); err != nil {
		return err
	}
	_, err := w.step(ctx, "Start operator WireGuard interface", command{name: "sudo", args: []string{"-n", "wg-quick", "up", w.path(tunnel + ".conf")}})
	return err
}

func (w workspace) ssh(address, script string, input []byte, pin bool) command {
	check := "yes"
	if pin {
		check = "accept-new"
	}
	return command{name: "ssh", args: []string{"-F", "/dev/null", "-o", "BindInterface=" + tunnel, "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "IdentitiesOnly=yes",
		"-o", "GlobalKnownHostsFile=/dev/null", "-o", "UserKnownHostsFile=" + w.path("known_hosts"), "-o", "StrictHostKeyChecking=" + check,
		"-i", w.path("deploy"), "crawler@" + address, script}, input: input}
}

func (w workspace) waitSSH(ctx context.Context, hosts map[string]host) error {
	_, _ = fmt.Fprintln(w.out, "Wait for private SSH and pin host identities")
	wait, cancel := context.WithTimeout(ctx, 12*time.Minute)
	defer cancel()
	for _, name := range nodes {
		for {
			if _, err := w.run(wait, w.ssh(hosts[name].Address, "cloud-init status --wait", nil, true)); err == nil {
				break
			}
			select {
			case <-wait.Done():
				return fmt.Errorf("private SSH/bootstrap unavailable for %s: %w", name, wait.Err())
			case <-time.After(5 * time.Second):
			}
		}
	}
	return nil
}

func (w workspace) build(ctx context.Context, worker host) error {
	if err := os.Mkdir(w.path("bin"), 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	for _, app := range apps {
		if _, err := w.step(ctx, "Build "+app, command{name: "go", args: []string{"build", "-o", w.path("bin/" + app), "./cmd/" + app},
			env: []string{"CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64"}}); err != nil {
			return err
		}
	}
	if _, err := w.step(ctx, "Build sandbox images", command{name: "make", args: []string{"sandbox-images", "SANDBOX_FIXTURES=" + w.path("fixtures")}}); err != nil {
		return err
	}
	tags := []string{"crawler/sandbox-ghidra:12.2-4", "crawler/sandbox-rizin:0.9.1-1", "crawler/sandbox-jadx:1.5.7-1", "crawler/sandbox-yara:4.2.3-1"}
	if _, err := w.step(ctx, "Archive sandbox images", command{name: "docker", args: append([]string{"save", "-o", w.path("sandbox.tar")}, tags...)}); err != nil {
		return err
	}
	defer func() { _ = os.Remove(w.path("sandbox.tar")) }()
	cmd := w.ssh(worker.Address, "sudo -n docker load", nil, false)
	_, err := w.step(ctx, "Load Worker sandbox images", command{name: "sh", args: append([]string{"-c", `exec "$@" < "$0"`, w.path("sandbox.tar"), cmd.name}, cmd.args...)})
	return err
}

func (w workspace) ansible(ctx context.Context, name string, local bool) error {
	file := filepath.Join(w.c.root, "infra/ansible/playbooks", name+".yml")
	if local {
		file = w.path(name + ".json")
	}
	args := []string{"-i", w.path("hosts.json"), "--private-key", w.path("deploy"), "-u", "crawler", "--vault-password-file", w.path("vault.pass"),
		"--ssh-common-args", "-F /dev/null -o BindInterface=" + tunnel + " -o UserKnownHostsFile=" + w.path("known_hosts") + " -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes",
		"-e", "@" + w.path("vault.yml")}
	if name == "platform" {
		args = append(args, "-e", `{"crawler_api_bind_wireguard":true}`)
	}
	args = append(args, file)
	env := []string{"ANSIBLE_CONFIG=" + filepath.Join(w.c.root, "infra/ansible/ansible.cfg")}
	if name == "prepare" {
		env = append(env, "FLEET_WORKER_ACCESS="+w.c.workerAccess, "FLEET_WORKER_SECRET="+w.c.workerSecret,
			"FLEET_SENSOR_ACCESS="+w.c.sensorAccess, "FLEET_SENSOR_SECRET="+w.c.sensorSecret)
	}
	_, err := w.step(ctx, "Run "+name, command{name: "ansible-playbook", args: args, env: env})
	return err
}

func (w workspace) up(ctx context.Context) error {
	if _, err := w.step(ctx, "Check noninteractive controller privileges", command{name: "sudo", args: []string{"-n", "wg", "show", "interfaces"}}); err != nil {
		return err
	}
	keys, err := w.keys(ctx)
	if err != nil {
		return err
	}
	if err := w.vault(ctx, keys); err != nil {
		return err
	}
	if err := w.inputs(keys, false); err != nil {
		return err
	}
	if err := w.copyModule(); err != nil {
		return err
	}
	if err := w.createBuckets(ctx); err != nil {
		return err
	}
	if err := w.init(ctx); err != nil {
		return err
	}
	if err := w.write("apply-started", nil); err != nil {
		return err
	}
	if err := w.change(ctx, "apply"); err != nil {
		return err
	}
	hosts, err := w.refreshInventory(ctx)
	if err != nil {
		return err
	}
	if err := w.wireGuard(ctx, keys, hosts); err != nil {
		return err
	}
	if err := w.waitSSH(ctx, hosts); err != nil {
		return err
	}
	if err := w.build(ctx, hosts["worker"]); err != nil {
		return err
	}
	if err := w.prepare(ctx); err != nil {
		return err
	}
	for _, play := range []string{"platform", "tpot-hive", "tpot-sensor"} {
		if err := w.ansible(ctx, play, false); err != nil {
			return err
		}
	}
	if err := w.dashboard(ctx); err != nil {
		return err
	}
	for _, port := range []string{"8080", "8090"} {
		if _, err := w.step(ctx, "Check private health on port "+port, command{name: "curl", args: []string{"--noproxy", "*", "-fsS", "--retry", "10", "--retry-connrefused", "--max-time", "5", "http://10.20.0.3:" + port + "/healthz"}}); err != nil {
			return err
		}
	}
	if w.c.open {
		if err := w.inputs(keys, true); err != nil {
			return err
		}
		if err := w.change(ctx, "apply"); err != nil {
			return err
		}
		if _, err := w.refreshInventory(ctx); err != nil {
			return err
		}
		if err := w.ansible(ctx, "tpot-sensor", false); err != nil {
			return err
		}
	}
	_, _ = fmt.Fprintln(w.out, "Fleet ready over WireGuard: Grafana :3000, Query API :8080, browser :8090 on 10.20.0.3")
	_, _ = fmt.Fprintf(w.out, "Daniel's dashboard password is in %s\n", w.path("vault.yml"))
	return nil
}

func checkTools(c config) error {
	names := []string{"aws", "tofu", "sudo", "wg-quick"}
	if c.action == "up" {
		names = append(names, "ssh", "ssh-keygen", "ansible-vault", "ansible-playbook", "go", "make", "docker", "curl")
	}
	for _, name := range names {
		if _, err := exec.LookPath(name); err != nil {
			return fmt.Errorf("required command not found: %s", name)
		}
	}
	return nil
}

func (w workspace) prepare(ctx context.Context) error {
	tasks := []any{
		map[string]any{
			"name": "Initialize the attached Platform volume only if blank",
			"ansible.builtin.shell": map[string]string{"cmd": `set -eu
device='{{ crawler_data_device }}'
test -b "$device"
if type=$(blkid -p -o value -s TYPE "$device"); then
  test "$type" = ext4
else
  test "$?" = 2
  test -z "$(wipefs -n --noheadings -o TYPE "$device")"
  mkfs.ext4 "$device"
fi`},
			"when": "inventory_hostname == 'platform'",
		},
	}
	if w.c.sensorAccess != "" && w.c.workerAccess != "" {
		tasks = append(tasks, map[string]any{
			"name": "Install host-encrypted artifact credentials",
			"ansible.builtin.shell": map[string]string{
				"cmd": `set -eu
umask 077
install -d -m 0700 /etc/credstore.encrypted
dir=/etc/credstore.encrypted
tmp=$(mktemp "$dir/.fleet-XXXXXX")
trap 'rm -f "$tmp"' EXIT
systemd-creds encrypt --name={{ item.name }} - - > "$tmp"
mv "$tmp" "$dir/crawler-{{ 'worker' if inventory_hostname == 'worker' else 'shipper' }}-{{ item.name }}"`,
				"stdin": "{{ item.value }}", "stdin_add_newline": "false",
			},
			"loop": []map[string]string{
				{"name": "s3-access-key", "value": "{{ lookup('env', 'FLEET_WORKER_ACCESS' if inventory_hostname == 'worker' else 'FLEET_SENSOR_ACCESS') }}"},
				{"name": "s3-secret-key", "value": "{{ lookup('env', 'FLEET_WORKER_SECRET' if inventory_hostname == 'worker' else 'FLEET_SENSOR_SECRET') }}"},
				{"name": "shipper-key", "value": "{{ fleet_shipper_key }}"},
			},
			"when": "inventory_hostname == 'worker' or inventory_hostname in groups['sensors']", "no_log": true,
		})
	}
	if err := w.writeJSON("prepare.json", []any{map[string]any{"name": "Prepare fleet hosts", "hosts": "all", "become": true, "gather_facts": false, "tasks": tasks}}); err != nil {
		return err
	}
	return w.ansible(ctx, "prepare", true)
}

func (w workspace) dashboard(ctx context.Context) error {
	task := map[string]any{
		"name": "Provision Daniel's private dashboard login",
		"ansible.builtin.uri": map[string]any{
			"url": "http://10.20.0.3:3000/api/admin/users", "method": "POST", "body_format": "json",
			"url_username": "admin", "url_password": "{{ crawler_grafana_password }}", "force_basic_auth": true,
			"status_code": []int{200, 409, 412}, "use_proxy": false,
			"body": map[string]string{"name": "Daniel", "email": "daniel@localhost", "login": "daniel", "password": "{{ fleet_dashboard_password }}"},
		},
		"no_log": true, "register": "fleet_grafana_user",
		"until": "fleet_grafana_user.status | default(0) in [200, 409, 412]", "retries": 15, "delay": 2,
	}
	if err := w.writeJSON("dashboard.json", []any{map[string]any{"name": "Set up dashboard account", "hosts": "platform_nodes", "gather_facts": false, "tasks": []any{task}}}); err != nil {
		return err
	}
	return w.ansible(ctx, "dashboard", true)
}
