package fleet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

var safePath = regexp.MustCompile(`^/[a-zA-Z0-9_./-]+$`)

type command struct {
	name  string
	args  []string
	env   []string
	input []byte
}

type runner func(context.Context, command) ([]byte, error)

func Run(ctx context.Context, args []string, env func(string) string, out io.Writer) error {
	c, err := parse(args, env)
	if err != nil {
		return err
	}
	if !c.dry {
		if err := checkTools(c); err != nil {
			return err
		}
	}
	return execute(ctx, c, out, runCommand)
}

func runCommand(ctx context.Context, c command) ([]byte, error) {
	cmd := exec.CommandContext(ctx, c.name, c.args...)
	if c.name == "tofu" {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
		cmd.WaitDelay = 30 * time.Second
	}
	cmd.Stdin = bytes.NewReader(c.input)
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		switch {
		case strings.HasPrefix(name, "AWS_"), strings.HasPrefix(name, "TF_"), strings.HasPrefix(name, "TOFU_"), strings.HasPrefix(name, "FLEET_"),
			strings.HasPrefix(name, "HCLOUD_"), strings.HasPrefix(name, "HETZNER_"), strings.HasPrefix(name, "ARTIFACT_S3_"),
			strings.HasPrefix(name, "WORKER_S3_"), strings.HasPrefix(name, "ANSIBLE_"), strings.HasPrefix(name, "CRAWLER_"), name == "OPENROUTER_API_KEY":
		default:
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, c.env...)
	data, err := cmd.Output()
	if err != nil {
		return data, fmt.Errorf("%s failed: %w", c.name, err)
	}
	return data, nil
}

var upPlan = []string{
	"Generate operator and eight node WireGuard keypairs, deploy SSH key, terraform.tfvars.json and encrypted Ansible vault",
	"Create private S3 buckets and enable state bucket versioning",
	"Run tofu init, tofu apply with sensor ingress closed, and tofu output into hosts.json",
	"Start operator WireGuard and pin SSH identities over the authenticated tunnel",
	"Build five Linux amd64 Go binaries and sandbox images; load images on Worker",
	"Prepare the attached Platform data volume and run platform.yml, tpot-hive.yml and tpot-sensor.yml",
	"Verify private Query API and browser health",
}

func execute(ctx context.Context, c config, out io.Writer, run runner) error {
	if c.dry {
		if c.action == "down" {
			_, _ = fmt.Fprintln(out, "Dry run: no files written, commands executed, or network calls made")
			_, _ = fmt.Fprintln(out, "- tofu init; tofu destroy -auto-approve if apply started")
			_, _ = fmt.Fprintln(out, "- Abort multipart uploads and delete all versions and delete markers, then delete crawler-artifacts and crawler-tofu-state")
			_, _ = fmt.Fprintln(out, "- Stop the managed wg-quick interface and remove the workspace")
			return nil
		}
		_, _ = fmt.Fprintln(out, "Dry run: no files written, commands executed, or network calls made")
		for _, step := range upPlan {
			_, _ = fmt.Fprintln(out, "-", step)
		}
		_, _ = fmt.Fprintln(out, "- Workspace: deploy[.pub], wireguard.json, backend.hcl, terraform.tfvars.json, module/, vault.pass, vault.yml, hosts.json, crawler-fleet.conf, known_hosts, bin/, prepare.json, dashboard.json, and recovery markers")
		_, _ = fmt.Fprintf(out, "- enable_sensor_ingress = %t (only after private health checks)\n", c.open)
		return nil
	}
	if !safePath.MatchString(c.dir) || !safePath.MatchString(c.root) {
		return errors.New("checkout and workspace paths must contain only letters, numbers, dots, dashes, underscores and slashes")
	}
	root, err := filepath.EvalSymlinks(c.root)
	if err != nil {
		return err
	}
	if c.action == "down" {
		if _, err := os.Lstat(c.dir); errors.Is(err, os.ErrNotExist) {
			return errors.New("workspace not found; refusing to destroy an untracked deployment")
		}
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(c.dir))
	if err != nil || filepath.Join(parent, filepath.Base(c.dir)) != c.dir {
		return errors.New("workspace parent must exist and cannot use symlinks")
	}
	rel, err := filepath.Rel(root, c.dir)
	if err != nil || !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errors.New("workspace must be outside the checkout and must not contain it")
	}
	if c.action == "up" {
		if err := os.Mkdir(c.dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	dir, err := filepath.EvalSymlinks(c.dir)
	if err != nil {
		return err
	}
	if dir != c.dir {
		return errors.New("workspace must be outside the checkout and cannot use symlinks")
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return errors.New("workspace must be a directory with mode 0700")
	}
	f, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("workspace is locked by another fleet command")
	}
	w := workspace{c: c, out: out, run: run}
	if c.action == "down" {
		if !w.exists("fleet-workspace") {
			return errors.New("refusing to destroy an untracked workspace")
		}
		return w.down(ctx)
	}
	if !w.exists("fleet-workspace") {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		if len(entries) != 1 || entries[0].Name() != ".lock" {
			return errors.New("workspace is not empty and has no fleet marker")
		}
		if err := w.write("fleet-workspace", nil); err != nil {
			return err
		}
	}
	if w.exists("teardown-started") {
		return errors.New("teardown has started; finish fleet down before bringing up again")
	}
	return w.up(ctx)
}

func (w workspace) step(ctx context.Context, label string, c command) ([]byte, error) {
	_, _ = fmt.Fprintln(w.out, label)
	b, err := w.run(ctx, c)
	if err != nil {
		return b, fmt.Errorf("%s: %w", label, err)
	}
	return b, nil
}

func (w workspace) backendEnv() []string {
	return []string{
		"AWS_ACCESS_KEY_ID=" + w.c.access, "AWS_SECRET_ACCESS_KEY=" + w.c.secret, "AWS_EC2_METADATA_DISABLED=true",
		"AWS_CONFIG_FILE=/dev/null", "AWS_SHARED_CREDENTIALS_FILE=/dev/null",
	}
}

func (w workspace) tofu(ctx context.Context, label string, args ...string) ([]byte, error) {
	env := append(w.backendEnv(), "HCLOUD_TOKEN="+w.c.cloud, "TF_DATA_DIR="+w.path("tofu"))
	return w.step(ctx, label, command{name: "tofu", args: append([]string{"-chdir=" + w.path("module")}, args...), env: env})
}

func (w workspace) init(ctx context.Context) error {
	_, err := w.tofu(ctx, "Initialize private state backend", "init", "-reconfigure", "-input=false", "-backend-config="+w.path("backend.hcl"))
	return err
}

func (w workspace) change(ctx context.Context, action string) error {
	_, err := w.tofu(ctx, "OpenTofu "+action, action, "-auto-approve", "-input=false", "-var-file="+w.path("terraform.tfvars.json"))
	return err
}
