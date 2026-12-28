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
		hosts[n] = host{Address: fmt.Sprintf("10.20.0.%d", i+2), Public: fmt.Sprintf("192.0.2.%d", i+10)}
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
}

func TestDownOrderAndFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		dir := t.TempDir()
		for _, file := range []string{stateBucket, objectBucket, "apply-started", "backend.hcl", "terraform.tfvars.json"} {
			if err := os.WriteFile(filepath.Join(dir, file), nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		var calls []string
		pages := 0
		w := workspace{c: config{dir: dir}, out: &bytes.Buffer{}, run: func(_ context.Context, cmd command) ([]byte, error) {
			if cmd.name == "tofu" {
				calls = append(calls, cmd.args[1])
				if fail && cmd.args[1] == "destroy" {
					return nil, errors.New("destroy failed")
				}
				return nil, nil
			}
			op := cmd.args[7]
			calls = append(calls, op)
			switch op {
			case "list-buckets":
				return []byte(`{"Buckets":[{"Name":"crawler-tofu-state"},{"Name":"crawler-artifacts"},{"Name":"unrelated"}]}`), nil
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
		want := []string{"list-buckets", "init", "destroy"}
		if !fail {
			for range 2 {
				want = append(want, "list-multipart-uploads", "abort-multipart-upload", "list-object-versions", "delete-objects", "list-object-versions", "delete-bucket")
			}
		}
		if (err != nil) != fail || !reflect.DeepEqual(want, calls) {
			t.Fatalf("failure=%t: steps %v, error %v", fail, calls, err)
		}
	}
}

func TestInvalidInventory(t *testing.T) {
	for _, b := range [][]byte{nil, []byte("{}"), []byte("not-json")} {
		if _, err := readInventory(b); err == nil {
			t.Fatal("accepted missing or invalid inventory")
		}
	}
}
