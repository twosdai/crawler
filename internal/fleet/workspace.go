package fleet

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type workspace struct {
	c   config
	out io.Writer
	run runner
}

type identity struct {
	Private string `json:"private"`
	Public  string `json:"public"`
}

func (w workspace) path(name string) string { return filepath.Join(w.c.dir, name) }

func (w workspace) write(name string, data []byte) error {
	f, err := os.CreateTemp(w.c.dir, ".fleet-")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), w.path(name))
}

func (w workspace) writeJSON(name string, value any) error {
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return w.write(name, b)
}

func (w workspace) exists(name string) bool {
	_, err := os.Stat(w.path(name))
	return err == nil
}

func (w workspace) read(name string) ([]byte, error) { return os.ReadFile(w.path(name)) }

func (w workspace) keys(ctx context.Context) (map[string]identity, error) {
	var keys map[string]identity
	if w.exists("wireguard.json") {
		b, err := w.read("wireguard.json")
		if err != nil {
			return nil, err
		}
		return keysFromJSON(b)
	}
	keys = make(map[string]identity)
	for _, name := range append([]string{"operator"}, nodes...) {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		private := key.Bytes()
		private[0] &= 248
		private[31] = private[31]&127 | 64
		keys[name] = identity{base64.StdEncoding.EncodeToString(private), base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())}
	}
	if !w.exists("deploy") {
		if _, err := w.run(ctx, command{name: "ssh-keygen", args: []string{"-q", "-t", "ed25519", "-N", "", "-f", w.path("deploy")}}); err != nil {
			return nil, err
		}
	}
	return keys, w.writeJSON("wireguard.json", keys)
}

func keysFromJSON(b []byte) (map[string]identity, error) {
	var keys map[string]identity
	if err := json.Unmarshal(b, &keys); err != nil {
		return nil, errors.New("invalid workspace WireGuard keys")
	}
	for _, name := range append([]string{"operator"}, nodes...) {
		if keys[name].Private == "" || keys[name].Public == "" {
			return nil, errors.New("workspace WireGuard keys are incomplete")
		}
	}
	return keys, nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return hex.EncodeToString(b), err
}

func (w workspace) inputs(keys map[string]identity, open bool) error {
	pub, err := w.read("deploy.pub")
	if err != nil {
		return err
	}
	private := make(map[string]string)
	for _, name := range nodes {
		private[name] = keys[name].Private
	}
	vars := map[string]any{
		"enable_sensor_ingress":       open,
		"ssh_public_keys":             map[string]string{"operator": strings.TrimSpace(string(pub))},
		"wireguard_admin_peer":        map[string]string{"public_key": keys["operator"].Public, "endpoint": w.c.adminEndpoint, "wg_ip": "10.20.0.1"},
		"wireguard_node_private_keys": private,
		"sensor_apt_mirror":           w.c.mirror,
	}
	for k, cidrs := range map[string][]string{"sensor_https_cidrs": w.c.https, "sensor_dns_cidrs": w.c.dns, "sensor_ntp_cidrs": w.c.ntp, "sensor_artifact_https_cidrs": w.c.artifacts} {
		if len(cidrs) > 0 {
			vars[k] = cidrs
		}
	}
	backend, err := os.ReadFile(filepath.Join(w.c.root, "infra/tofu/backend.hcl.example"))
	if err != nil {
		return err
	}
	if err := w.write("backend.hcl", backend); err != nil {
		return err
	}
	return w.writeJSON("terraform.tfvars.json", vars)
}

func (w workspace) copyModule() error {
	src := os.DirFS(filepath.Join(w.c.root, "infra/tofu"))
	if !w.exists("module") {
		if err := os.Mkdir(w.path("module"), 0700); err != nil {
			return err
		}
	}
	module, err := os.OpenRoot(w.path("module"))
	if err != nil {
		return err
	}
	defer func() { _ = module.Close() }()
	for _, pattern := range []string{"*.tf", "cloud-init/*.tftpl", ".terraform.lock.hcl"} {
		paths, err := fs.Glob(src, pattern)
		if err != nil {
			return err
		}
		for _, name := range paths {
			data, err := fs.ReadFile(src, name)
			if err != nil {
				return err
			}
			if dir := filepath.Dir(name); dir != "." {
				if err := module.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
					return err
				}
			}
			if err := fsWrite(module, name, data); err != nil {
				return err
			}
		}
	}
	return nil
}

func fsWrite(root *os.Root, name string, data []byte) error {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

func (w workspace) vault(ctx context.Context, keys map[string]identity) error {
	if !w.exists("vault.pass") {
		password, err := randomHex(32)
		if err != nil {
			return err
		}
		if err := w.write("vault.pass", []byte(password+"\n")); err != nil {
			return err
		}
	}
	if w.exists("vault.yml") {
		data, err := w.run(ctx, command{name: "ansible-vault", args: []string{"view", "--vault-password-file", w.path("vault.pass"), w.path("vault.yml")}})
		if err != nil {
			return err
		}
		var vars map[string]any
		if err := json.Unmarshal(data, &vars); err != nil || vars == nil {
			return errors.New("invalid fleet vault contents")
		}
		if password, _ := vars["fleet_dashboard_password"].(string); password != "" {
			return nil
		}
		return w.saveVault(ctx, vars)
	}
	secrets := make(map[string]string)
	for _, name := range []string{"crawler_postgres_password", "crawler_grafana_password", "crawler_redis_password", "crawler_grafana_postgres_password", "api_key", "shipper_key"} {
		value, err := randomHex(32)
		if err != nil {
			return err
		}
		secrets[name] = value
	}
	public, binaries := make(map[string]string), make(map[string]string)
	for _, name := range nodes {
		public[name] = keys[name].Public
	}
	for _, app := range apps {
		binaries[app] = w.path("bin/" + app)
	}
	db := "postgres://crawler:" + secrets["crawler_postgres_password"] + "@10.20.0.3:5432/crawler?sslmode=disable"
	vars := map[string]any{
		"crawler_wireguard_public_keys": public,
		"crawler_go_binaries":           map[string]any{"amd64": binaries},
		"crawler_go_encrypted_credentials": map[string]any{
			"api":         map[string]string{"database-url": db, "api-keys": "operator:" + secrets["api_key"] + ":read"},
			"browser":     map[string]string{"database-url": db},
			"sessionizer": map[string]string{"database-url": db},
			"worker":      map[string]string{"database-url": db},
		},
		"crawler_artifacts_s3_enabled": w.c.sensorAccess != "" && w.c.workerAccess != "",
		"fleet_shipper_key":            secrets["shipper_key"],
	}
	for _, name := range []string{"crawler_postgres_password", "crawler_grafana_password", "crawler_redis_password", "crawler_grafana_postgres_password"} {
		vars[name] = secrets[name]
	}
	if w.c.openRouter != "" {
		vars["crawler_worker_mock_ai"], vars["crawler_browser_ai_enabled"] = false, true
		vars["crawler_worker_llm_api_key"], vars["crawler_browser_llm_api_key"] = w.c.openRouter, w.c.openRouter
	}
	return w.saveVault(ctx, vars)
}

func (w workspace) saveVault(ctx context.Context, vars map[string]any) error {
	password := w.c.dashboard
	if password == "" {
		var err error
		password, err = randomHex(32)
		if err != nil {
			return err
		}
	}
	vars["fleet_dashboard_password"] = password
	b, err := json.Marshal(vars)
	if err != nil {
		return err
	}
	ciphertext, err := w.run(ctx, command{name: "ansible-vault", args: []string{"encrypt", "--vault-password-file", w.path("vault.pass"), "--output", "-", "-"}, input: b})
	if err != nil {
		return err
	}
	if !bytes.HasPrefix(ciphertext, []byte("$ANSIBLE_VAULT;")) {
		return fmt.Errorf("ansible-vault did not produce an encrypted vault")
	}
	return w.write("vault.yml", ciphertext)
}
