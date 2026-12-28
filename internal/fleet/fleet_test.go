package fleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestConfig(t *testing.T) {
	env := map[string]string{
		"HCLOUD_TOKEN": "dummy-cloud", "HETZNER_S3_ACCESS_KEY": "dummy-access", "HETZNER_S3_SECRET_KEY": "dummy-secret",
		"FLEET_WG_ENDPOINT": "192.0.2.1:51820", "FLEET_SENSOR_APT_MIRROR": "https://mirror.example",
		"FLEET_SENSOR_HTTPS_CIDRS": "192.0.2.2/32", "FLEET_SENSOR_ARTIFACT_CIDRS": "192.0.2.3/32",
	}
	get := func(key string) string { return env[key] }
	for _, open := range []bool{false, true} {
		args := []string{"up"}
		if open {
			args = append(args, "--open-sensors")
		}
		c, err := parse(args, get)
		if err != nil || c.open != open {
			t.Fatalf("open %t: %v", open, err)
		}
	}
	delete(env, "HETZNER_S3_SECRET_KEY")
	if _, err := parse([]string{"up"}, get); err == nil || !strings.Contains(err.Error(), "HETZNER_S3_SECRET_KEY") {
		t.Fatalf("missing credential: %v", err)
	}
	if _, err := parse([]string{"down"}, get); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("no confirmation: %v", err)
	}
}

func TestDryRun(t *testing.T) {
	parent := t.TempDir()
	for _, action := range []string{"up", "down"} {
		dir := filepath.Join(parent, action)
		c, err := parse([]string{action, "--dry-run", "--state-dir", dir}, func(string) string { return "" })
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := execute(context.Background(), c, &out, func(context.Context, command) ([]byte, error) {
			t.Fatal("dry run executed command")
			return nil, nil
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("dry run created a workspace")
		}
		step := map[string]string{"up": "enable_sensor_ingress = false", "down": "tofu destroy -auto-approve"}[action]
		if !strings.Contains(out.String(), step) {
			t.Fatalf("missing plan step: %s", step)
		}
	}
}

func inventoryFixture(t *testing.T) []byte {
	t.Helper()
	hosts := make(map[string]host)
	for i, n := range nodes {
		hosts[n] = host{ID: json.Number(fmt.Sprint(i + 1)), Address: fmt.Sprintf("10.20.0.%d", i+2), Public: fmt.Sprintf("192.0.2.%d", i+10)}
	}
	h := hosts["platform"]
	h.Device = "/dev/disk/by-id/scsi-0HC_Volume_100"
	hosts["platform"] = h
	b, err := json.Marshal(map[string]any{"all": map[string]any{"children": map[string]any{"fixture": map[string]any{"hosts": hosts}}}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestUpOrderAndWorkspace(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "workspace")
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	c := config{root: root, dir: dir, action: "up", adminEndpoint: "192.0.2.1:51820", open: true,
		cloud: "DUMMY-CLOUD", access: "DUMMY-ACCESS", secret: "DUMMY-SECRET", openRouter: "DUMMY-ROUTER"}
	var out bytes.Buffer
	var calls []string
	var vaultInput []byte
	var applyFlags []bool
	run := func(_ context.Context, cmd command) ([]byte, error) {
		label := cmd.name
		switch cmd.name {
		case "ssh-keygen":
			return nil, os.WriteFile(filepath.Join(dir, "deploy.pub"), []byte("ssh-ed25519 TEST"), 0600)
		case "ansible-vault":
			vaultInput = bytes.Clone(cmd.input)
			return []byte("$ANSIBLE_VAULT;1.1;AES256\nfake-ciphertext"), nil
		case "aws":
			label = cmd.args[7]
			defer func() { calls = append(calls, label) }()
			if label == "list-buckets" {
				return []byte(`{"Buckets":[]}`), nil
			}
			return nil, nil
		case "tofu":
			label = cmd.args[1]
			if label == "output" {
				calls = append(calls, label)
				return inventoryFixture(t), nil
			}
			if label == "apply" {
				b, err := os.ReadFile(filepath.Join(dir, "terraform.tfvars.json"))
				var vars struct {
					Open bool `json:"enable_sensor_ingress"`
				}
				if err != nil || json.Unmarshal(b, &vars) != nil {
					t.Fatal("missing tfvars")
				}
				applyFlags = append(applyFlags, vars.Open)
			}
		case "ansible-playbook":
			label = filepath.Base(cmd.args[len(cmd.args)-1])
			if label == "platform.yml" && !strings.Contains(strings.Join(cmd.args, " "), `"crawler_api_bind_wireguard":true`) {
				t.Fatal("fleet platform play must enable direct WireGuard binding")
			}
		}
		calls = append(calls, label)
		return nil, nil
	}
	if err := execute(context.Background(), c, &out, run); err != nil {
		t.Fatal(err)
	}
	want := []string{"sudo", "list-buckets", "create-bucket", "create-bucket", "put-bucket-versioning", "init", "apply", "output", "sudo",
		"ssh", "ssh", "ssh", "ssh", "ssh", "ssh", "ssh", "ssh", "go", "go", "go", "go", "go", "make", "docker", "sh",
		"prepare.json", "platform.yml", "tpot-hive.yml", "tpot-sensor.yml", "dashboard.json", "curl", "curl", "apply", "output", "tpot-sensor.yml"}
	if !reflect.DeepEqual(calls, want) || !reflect.DeepEqual(applyFlags, []bool{false, true}) {
		t.Fatalf("unexpected steps:\n%v\n%v", calls, applyFlags)
	}
	for _, name := range []string{"vault.yml", "vault.pass", "wireguard.json", "terraform.tfvars.json", "hosts.json", "crawler-fleet.conf"} {
		path := filepath.Join(dir, name)
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("missing/private file: %s (%v)", name, err)
		}
		b, err := os.ReadFile(path)
		if err != nil || bytes.Contains(b, []byte("DUMMY-")) {
			t.Fatalf("secret leak or unreadable file: %s", name)
		}
	}
	b, err := os.ReadFile(filepath.Join(dir, "wireguard.json"))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := keysFromJSON(b)
	if err != nil || len(keys) != 9 || keys["platform"].Public == keys["worker"].Public {
		t.Fatal("expected nine independent keypairs")
	}
	if strings.Contains(out.String(), "DUMMY-") || strings.Contains(out.String(), keys["operator"].Private) ||
		!bytes.Contains(vaultInput, []byte("operator:")) || !bytes.Contains(vaultInput, []byte(c.openRouter)) {
		t.Fatal("secrets did not go exclusively to their intended destinations")
	}
	var vault map[string]any
	if err := json.Unmarshal(vaultInput, &vault); err != nil {
		t.Fatal(err)
	}
	password, ok := vault["fleet_dashboard_password"].(string)
	if !ok || len(password) != 64 || strings.Contains(out.String(), password) || !strings.Contains(out.String(), filepath.Join(dir, "vault.yml")) {
		t.Fatal("generated dashboard password must be vaulted; only the vault path may be printed")
	}
	dashboard, err := os.ReadFile(filepath.Join(dir, "dashboard.json"))
	var play []struct {
		Tasks []struct {
			URI struct {
				Status []int `json:"status_code"`
			} `json:"ansible.builtin.uri"`
			Until string
		}
	}
	if err != nil || json.Unmarshal(dashboard, &play) != nil || len(play) != 1 || len(play[0].Tasks) != 1 ||
		!reflect.DeepEqual(play[0].Tasks[0].URI.Status, []int{200, 409, 412}) ||
		!strings.Contains(play[0].Tasks[0].Until, "in [200, 409, 412]") {
		t.Fatal("dashboard play must accept 412 on reruns")
	}
}

func TestDownOrderAndFailure(t *testing.T) {
	for _, failure := range []string{"", "state", "destroy"} {
		dir := t.TempDir()
		for _, file := range []string{stateBucket, objectBucket, "apply-started", "backend.hcl", "terraform.tfvars.json"} {
			if err := os.WriteFile(filepath.Join(dir, file), nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "backend.hcl"), []byte("key = \"custom/fleet.tfstate\"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		var calls []string
		pages := 0
		w := workspace{c: config{dir: dir}, out: &bytes.Buffer{}, run: func(_ context.Context, cmd command) ([]byte, error) {
			if cmd.name == "tofu" {
				calls = append(calls, cmd.args[1])
				if failure == "destroy" && cmd.args[1] == "destroy" {
					return nil, errors.New("destroy failed")
				}
				return nil, nil
			}
			op := cmd.args[7]
			calls = append(calls, op)
			switch op {
			case "list-buckets":
				return []byte(`{"Buckets":[{"Name":"crawler-tofu-state"},{"Name":"crawler-artifacts"},{"Name":"unrelated"}]}`), nil
			case "head-object":
				if cmd.args[len(cmd.args)-1] != "--key=custom/fleet.tfstate" {
					t.Fatal("wrong backend state key")
				}
				if failure == "state" {
					return nil, errors.New("no current state object")
				}
			case "list-multipart-uploads":
				return []byte(`{"Uploads":[{"Key":"blob","UploadId":"123"}]}`), nil
			case "list-object-versions":
				pages++
				if pages%2 == 1 {
					return []byte(`{"Versions":[{"Key":"blob","VersionId":"1"}],"DeleteMarkers":[{"Key":"blob","VersionId":"2"}]}`), nil
				}
			case "delete-objects":
				data, err := os.ReadFile(strings.TrimPrefix(cmd.args[len(cmd.args)-1], "file://"))
				if err != nil || !bytes.Contains(data, []byte(`"VersionId":"2"`)) {
					t.Fatal("delete marker omitted")
				}
				return nil, nil
			}
			return []byte(`{}`), nil
		}}
		err := w.down(context.Background())
		want := []string{"list-buckets", "head-object"}
		if failure != "state" {
			want = append(want, "init", "destroy")
		}
		if failure == "" {
			for range 2 {
				want = append(want, "list-multipart-uploads", "abort-multipart-upload", "list-object-versions", "delete-objects", "list-object-versions", "delete-bucket")
			}
		}
		if (err != nil) != (failure != "") || !reflect.DeepEqual(want, calls) {
			t.Fatalf("failure=%q: steps %v, error %v", failure, calls, err)
		}
		if w.exists("teardown-started") != (failure == "destroy") {
			t.Fatalf("failure=%q: teardown marker should only survive failed destroy, not failed preflight or successful teardown", failure)
		}
	}
}

func TestRefreshPinsOnlyForReplacement(t *testing.T) {
	var calls [][]string
	w := workspace{c: config{dir: t.TempDir()}, out: &bytes.Buffer{}, run: func(_ context.Context, cmd command) ([]byte, error) {
		if cmd.name != "ssh-keygen" {
			t.Fatal("unexpected command")
		}
		calls = append(calls, cmd.args)
		return nil, nil
	}}
	inventory := inventoryFixture(t)
	if err := w.write("hosts.json", inventory); err != nil {
		t.Fatal(err)
	}
	if err := w.write("known_hosts", nil); err != nil {
		t.Fatal(err)
	}
	hosts, err := readInventory(inventory)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.refreshPins(context.Background(), hosts); err != nil || len(calls) != 0 {
		t.Fatalf("changed existing pins: %v, %v", calls, err)
	}
	h := hosts["worker"]
	h.ID = "100"
	hosts["worker"] = h
	want := [][]string{{"-R", h.Address, "-f", w.path("known_hosts")}}
	if err := w.refreshPins(context.Background(), hosts); err != nil || !reflect.DeepEqual(calls, want) {
		t.Fatalf("replacement pin refresh: %v, %v", calls, err)
	}
}

func TestTofuCancellationAllowsCleanup(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	ready := filepath.Join(dir, "ready")
	script := "#!/bin/sh\ntrap 'echo cleaned; exit 0' INT\n: > \"$1\"\nwhile :; do sleep 0.05; done\n"
	if err := os.WriteFile(filepath.Join(dir, "tofu"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan bool, 1)
	go func() {
		out, err := runCommand(ctx, command{name: "tofu", args: []string{ready}})
		done <- errors.Is(err, context.Canceled) && bytes.Contains(out, []byte("cleaned"))
	}()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("fake tofu did not start")
		case <-tick.C:
		}
	}
	cancel()
	select {
	case cleaned := <-done:
		if !cleaned {
			t.Fatal("fake tofu did not handle SIGINT")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("fake tofu did not exit after SIGINT")
	}
}

func TestInvalidInventory(t *testing.T) {
	for _, b := range [][]byte{nil, []byte("{}"), []byte("not-json")} {
		if _, err := readInventory(b); err == nil {
			t.Fatal("accepted missing or invalid inventory")
		}
	}
}
