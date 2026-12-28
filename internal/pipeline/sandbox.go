package pipeline

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"debug/elf"
	"debug/pe"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/twosdai/crawler/internal/storage"
)

// PayloadFormat identifies the detected binary or script type of an artifact.
type PayloadFormat string

const (
	FormatELF        PayloadFormat = "elf"
	FormatPE         PayloadFormat = "pe"
	FormatMachO      PayloadFormat = "macho"
	FormatJavaJAR    PayloadFormat = "java_jar"
	FormatBash       PayloadFormat = "bash"
	FormatPython     PayloadFormat = "python"
	FormatPHP        PayloadFormat = "php"
	FormatPowerShell PayloadFormat = "powershell"
	FormatUnknown    PayloadFormat = "unknown"
)

// StaticAnalysisResult contains the triage, decompilation/deobfuscation, and IOC output for one payload.
type StaticAnalysisResult struct {
	SHA256              string             `json:"sha256"`
	Filename            string             `json:"filename,omitempty"`
	SizeBytes           int64              `json:"size_bytes"`
	Format              PayloadFormat      `json:"format"`
	Architecture        string             `json:"architecture,omitempty"`
	Entropy             float64            `json:"entropy"`
	Sections            []string           `json:"sections,omitempty"`
	Imports             []string           `json:"imports,omitempty"`
	Strings             []string           `json:"strings,omitempty"`
	RuleMatches         []string           `json:"rule_matches,omitempty"`
	DecompilerUsed      string             `json:"decompiler_used"`
	DecompiledCode      string             `json:"decompiled_code,omitempty"`
	Functions           []storage.Function `json:"functions,omitempty"`
	DeobfuscationLayers int                `json:"deobfuscation_layers,omitempty"`
	IOCs                IOCSet             `json:"iocs"`
	SandboxIsolated     bool               `json:"sandbox_isolated"`
	Warnings            []string           `json:"warnings,omitempty"`
	TruncatedELF        bool               `json:"truncated_elf,omitempty"`
	// Incomplete marks a result that must not be cached because a scan did not run.
	Incomplete bool `json:"incomplete,omitempty"`
}

// SandboxConfig enforces air-gapped container isolation limits for binary decompilation.
type SandboxConfig struct {
	Version      string
	DockerBinary string
	GhidraImage  string
	RizinImage   string
	JadxImage    string
	YaraImage    string
	NetworkMode  string
	MemoryMB     int
	CPUs         string
	PIDsLimit    int
	Timeout      time.Duration
}

// DefaultSandboxConfig returns a hardened air-gapped sandbox configuration.
func DefaultSandboxConfig() SandboxConfig {
	return SandboxConfig{
		DockerBinary: "docker",
		GhidraImage:  "crawler/sandbox-ghidra:12.2-4",
		RizinImage:   "crawler/sandbox-rizin:0.9.1-1",
		JadxImage:    "crawler/sandbox-jadx:1.5.7-1",
		YaraImage:    "crawler/sandbox-yara:4.2.3-1",
		NetworkMode:  "none",
		MemoryMB:     1024,
		CPUs:         "2.0",
		PIDsLimit:    64,
		Timeout:      120 * time.Second,
	}
}

// Validate refuses insecure or incomplete sandbox settings.
func (c SandboxConfig) Validate() error {
	if c.NetworkMode != "none" {
		return fmt.Errorf("sandbox network mode must be \"none\", got %q", c.NetworkMode)
	}
	if c.MemoryMB <= 0 {
		return errors.New("sandbox memory limit must be positive")
	}
	if c.PIDsLimit <= 0 {
		return errors.New("sandbox pids limit must be positive")
	}
	if c.Timeout <= 0 {
		return errors.New("sandbox timeout must be positive")
	}
	if strings.TrimSpace(c.DockerBinary) == "" {
		return errors.New("docker binary must not be blank")
	}
	if strings.TrimSpace(c.GhidraImage) == "" {
		return errors.New("ghidra image must not be blank")
	}
	for _, image := range []string{c.GhidraImage, c.RizinImage, c.JadxImage, c.YaraImage} {
		if image = strings.TrimSpace(image); image != "" && !isPinnedImage(image) {
			return fmt.Errorf("sandbox image %q must be pinned by a version tag or digest", image)
		}
	}
	return nil
}

func isPinnedImage(image string) bool {
	if strings.Contains(image, "@sha256:") {
		return true
	}
	name := image[strings.LastIndexByte(image, '/')+1:]
	_, tag, ok := strings.Cut(name, ":")
	return ok && tag != "" && tag != "latest"
}

// SandboxResult is returned by an isolated decompilation run.
type SandboxResult struct {
	Tool      string
	Output    string
	Functions []storage.Function
}

// SandboxRunner executes binary decompilation inside an isolated, network-disabled environment.
type SandboxRunner interface {
	Decompile(ctx context.Context, format PayloadFormat, filename string, data []byte) (SandboxResult, error)
}

// YaraScanner is an optional interface implemented by SandboxRunners that can match
// YARA rules against a payload inside the sandbox.
type YaraScanner interface {
	ScanYara(ctx context.Context, filename string, data []byte) ([]string, error)
}

// SandboxVersioner is an optional interface implemented by SandboxRunners that expose their version
// so payload and session deduplication caches invalidate stale analyses when sandbox images change.
type SandboxVersioner interface {
	SandboxVersion() string
}

// CommandExecutor abstracts exec.CommandContext for deterministic unit testing of sandbox invocations.
type CommandExecutor func(ctx context.Context, name string, args ...string) ([]byte, error)

func defaultCommandExecutor(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	return cmd.CombinedOutput()
}

// DockerSandboxRunner runs Ghidra Headless (with rizin fallback) or jadx inside ephemeral --network=none containers.
type DockerSandboxRunner struct {
	cfg  SandboxConfig
	exec CommandExecutor

	mu             sync.Mutex
	user           string
	detectRootless bool
}

// NewDockerSandboxRunner creates a validated DockerSandboxRunner.
func NewDockerSandboxRunner(cfg SandboxConfig, executor CommandExecutor) (*DockerSandboxRunner, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	r := &DockerSandboxRunner{cfg: cfg, exec: executor, user: sandboxUser()}
	if executor == nil {
		r.exec, r.detectRootless = defaultCommandExecutor, true
	}
	return r, nil
}

// SandboxVersion returns a deterministic version identifier derived from SandboxConfig.
func (r *DockerSandboxRunner) SandboxVersion() string {
	if s := strings.TrimSpace(r.cfg.Version); s != "" {
		return s
	}
	return fmt.Sprintf("ghidra=%s;rizin=%s;jadx=%s;yara=%s",
		strings.TrimSpace(r.cfg.GhidraImage),
		strings.TrimSpace(r.cfg.RizinImage),
		strings.TrimSpace(r.cfg.JadxImage),
		strings.TrimSpace(r.cfg.YaraImage),
	)
}

// BuildDockerArgs constructs the hardened air-gapped docker run argument list.
func (r *DockerSandboxRunner) BuildDockerArgs(containerName, inputDir, outputDir, image string, toolCmd []string) []string {
	args := []string{
		"run", "--rm",
		"--name", containerName,
		"--pull=never",
		"--user=" + r.containerUser(),
		"--network=" + r.cfg.NetworkMode,
		"--read-only",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		"--pids-limit=" + strconv.Itoa(r.cfg.PIDsLimit),
		fmt.Sprintf("--memory=%dm", r.cfg.MemoryMB),
		"--cpus=" + r.cfg.CPUs,
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=256m",
		"-v", inputDir + ":/input:ro",
		"-v", outputDir + ":/output:rw",
		image,
	}
	args = append(args, toolCmd...)
	return args
}

func newSandboxContainerName() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "crawler-sb-" + hex.EncodeToString(b[:])
}

func (r *DockerSandboxRunner) runContainer(runCtx context.Context, inputDir, outputDir, image string, toolCmd []string) ([]byte, error) {
	if err := r.resolveUser(runCtx); err != nil {
		return nil, err
	}
	name := newSandboxContainerName()
	args := r.BuildDockerArgs(name, inputDir, outputDir, image, toolCmd)
	out, err := r.exec(runCtx, r.cfg.DockerBinary, args...)
	if err != nil && runCtx.Err() != nil {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		_, _ = r.exec(cleanupCtx, r.cfg.DockerBinary, "rm", "-f", name)
	}
	return out, err
}

// resolveUser switches to container root on a rootless daemon, where it is the only
// uid that maps back to the worker's host user. A failed query is retried next run.
func (r *DockerSandboxRunner) resolveUser(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.detectRootless {
		return nil
	}
	out, err := r.exec(ctx, r.cfg.DockerBinary, "info", "--format", "{{.SecurityOptions}}")
	if err != nil {
		return fmt.Errorf("query docker daemon: %w: %s", err, tail(out, 512))
	}
	if strings.Contains(string(out), "name=rootless") {
		r.user = "0:0"
	}
	r.detectRootless = false
	return nil
}

func (r *DockerSandboxRunner) containerUser() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.user
}

// sandboxUser is the unprivileged uid:gid containers run as. It matches the worker
// process so the private sample directory stays readable without extra capabilities.
func sandboxUser() string {
	if uid := os.Getuid(); uid > 0 {
		return fmt.Sprintf("%d:%d", uid, os.Getgid())
	}
	return fmt.Sprintf("%d:%d", sandboxFallbackID, sandboxFallbackID)
}

const sandboxFallbackID = 65534

// stageSample writes the sample to an ephemeral input directory next to an empty output directory.
func stageSample(filename string, data []byte) (inputDir, outputDir, safeName string, cleanup func(), err error) {
	workDir, err := os.MkdirTemp("", "crawler-sandbox-*")
	if err != nil {
		return "", "", "", nil, fmt.Errorf("create sandbox workdir: %w", err)
	}
	cleanup = func() { _ = os.RemoveAll(workDir) }
	defer func() {
		if err != nil {
			cleanup()
		}
	}()

	inputDir = filepath.Join(workDir, "input")
	outputDir = filepath.Join(workDir, "output")
	safeName = sanitizeSampleFilename(filename)
	sample := filepath.Join(inputDir, safeName)
	if err = os.MkdirAll(inputDir, 0o700); err != nil {
		return
	}
	if err = os.MkdirAll(outputDir, 0o700); err != nil {
		return
	}
	if err = os.WriteFile(sample, data, 0o400); err != nil {
		err = fmt.Errorf("stage sample: %w", err)
		return
	}
	if os.Getuid() == 0 {
		for _, p := range []string{workDir, inputDir, outputDir, sample} {
			if err = os.Chown(p, sandboxFallbackID, sandboxFallbackID); err != nil {
				return
			}
		}
	}
	return
}

// ScanYara returns the names of the image's YARA rules that match the sample.
func (r *DockerSandboxRunner) ScanYara(ctx context.Context, filename string, data []byte) ([]string, error) {
	if strings.TrimSpace(r.cfg.YaraImage) == "" {
		return nil, nil
	}
	inputDir, outputDir, safeName, cleanup, err := stageSample(filename, data)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	runCtx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()
	target := "/input/" + safeName
	out, err := r.runContainer(runCtx, inputDir, outputDir, r.cfg.YaraImage,
		[]string{"yara", "/opt/crawler/rules/crawler.yar", target})
	if err != nil {
		return nil, fmt.Errorf("yara scan failed: %w", err)
	}
	var matches []string
	for _, line := range strings.Split(string(out), "\n") {
		if fields := strings.Fields(line); len(fields) == 2 && fields[1] == target {
			matches = append(matches, fields[0])
		}
	}
	return matches, nil
}

// Decompile writes the sample to an ephemeral temp directory and invokes the appropriate sandbox container.
func (r *DockerSandboxRunner) Decompile(ctx context.Context, format PayloadFormat, filename string, data []byte) (SandboxResult, error) {
	inputDir, outputDir, safeName, cleanup, err := stageSample(filename, data)
	if err != nil {
		return SandboxResult{}, err
	}
	defer cleanup()

	runCtx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()

	switch format {
	case FormatELF, FormatPE, FormatMachO:
		ghidraCmd := []string{"crawler-ghidra", "/input/" + safeName}
		out, err := r.runContainer(runCtx, inputDir, outputDir, r.cfg.GhidraImage, ghidraCmd)
		if err == nil {
			// analyzeHeadless exits zero even when a script fails.
			fileOut, readErr := os.ReadFile(filepath.Join(outputDir, "decompiled.c"))
			if readErr == nil && len(fileOut) > 0 {
				functions := readFunctions(filepath.Join(outputDir, "functions.jsonl"))
				if format == FormatELF && truncatedELF(data) {
					for i := range functions {
						if functions[i].SymbolSource == "" {
							functions[i].SymbolSource = TruncatedELF
						} else {
							functions[i].SymbolSource = TruncatedELF + ": " + functions[i].SymbolSource
						}
					}
				}
				return SandboxResult{Tool: "ghidra", Output: string(fileOut), Functions: functions}, nil
			}
			err = fmt.Errorf("no decompiled output: %s", tail(out, 2048))
		}
		// Fallback to rizin only if the overall decompilation budget has not expired.
		if runCtx.Err() == nil && strings.TrimSpace(r.cfg.RizinImage) != "" {
			rizinCmd := []string{"rizin", "-q", "-e", "scr.color=0", "-c", "aaa;pdf @@F", "/input/" + safeName}
			rOut, rErr := r.runContainer(runCtx, inputDir, outputDir, r.cfg.RizinImage, rizinCmd)
			if rErr == nil {
				return SandboxResult{Tool: "rizin", Output: string(rOut)}, nil
			}
			return SandboxResult{}, fmt.Errorf("ghidra failed (%v) and rizin fallback failed: %w", err, rErr)
		}
		return SandboxResult{}, fmt.Errorf("ghidra headless failed: %w", err)

	case FormatJavaJAR:
		if strings.TrimSpace(r.cfg.JadxImage) == "" {
			return SandboxResult{}, errors.New("jadx image not configured")
		}
		jadxCmd := []string{"jadx", "-d", "/output/src", "/input/" + safeName}
		out, err := r.runContainer(runCtx, inputDir, outputDir, r.cfg.JadxImage, jadxCmd)
		if err != nil {
			return SandboxResult{}, fmt.Errorf("jadx headless failed: %w", err)
		}
		if src, readErr := readDecompiledSources(filepath.Join(outputDir, "src"), 512<<10); readErr == nil && src != "" {
			return SandboxResult{Tool: "jadx", Output: src}, nil
		}
		return SandboxResult{Tool: "jadx", Output: string(out)}, nil

	default:
		return SandboxResult{}, fmt.Errorf("unsupported binary format for container sandbox: %s", format)
	}
}

func tail(out []byte, n int) []byte {
	return out[max(len(out)-n, 0):]
}

func readDecompiledSources(root string, maxBytes int) (string, error) {
	var files []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext == ".java" || ext == ".kt" {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(files)
	var b strings.Builder
	for _, p := range files {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			rel = filepath.Base(p)
		}
		header := fmt.Sprintf("// file: %s\n", filepath.ToSlash(rel))
		if maxBytes > 0 && b.Len()+len(header)+len(data) > maxBytes {
			remaining := maxBytes - b.Len() - len(header)
			if remaining > 0 {
				b.WriteString(header)
				b.Write(data[:remaining])
			}
			break
		}
		b.WriteString(header)
		b.Write(data)
		b.WriteByte('\n')
	}
	return b.String(), nil
}

func sanitizeSampleFilename(name string) string {
	base := filepath.Base(strings.TrimSpace(name))
	if base == "" || base == "." || base == "/" {
		return "sample.bin"
	}
	var b strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "sample.bin"
	}
	return b.String()
}

// StaticAnalyzer performs triage, rule matching, script deobfuscation, and optional sandboxed binary decompilation.
type StaticAnalyzer struct {
	Sandbox SandboxRunner
	Version string
}

// SandboxVersion returns the analyzer/sandbox version identifier used for dedup cache keying.
func (a *StaticAnalyzer) SandboxVersion() string {
	if a == nil {
		return "static-only"
	}
	if s := strings.TrimSpace(a.Version); s != "" {
		return s
	}
	if a.Sandbox == nil {
		return "static-only"
	}
	if v, ok := a.Sandbox.(SandboxVersioner); ok {
		if sv := strings.TrimSpace(v.SandboxVersion()); sv != "" {
			return sv
		}
	}
	return "sandbox"
}

type triageRule struct {
	name string
	re   *regexp.Regexp
}

var defaultTriageRules = []triageRule{
	{"dropper_download_exec", regexp.MustCompile(`(?i)(curl|wget|tftp|fetch)\s+.*https?://.*(\|\s*(ba)?sh|chmod\s+\+x)`)},
	{"cryptominer_stratum", regexp.MustCompile(`(?i)(stratum\+tcp://|xmrig|monero|minerd|cryptonight)`)},
	{"base64_obfuscation", regexp.MustCompile(`(?i)(base64\s+-d|b64decode|base64_decode|FromBase64String|-EncodedCommand)`)},
	{"persistence_cron_or_ssh", regexp.MustCompile(`(?i)(crontab|/etc/cron|authorized_keys|systemctl\s+enable|/etc/rc\.local)`)},
	{"history_or_log_tampering", regexp.MustCompile(`(?i)(unset\s+HISTFILE|HISTSIZE=0|rm\s+-rf?\s+/var/log)`)},
}

// Analyze inspects a payload deterministically and delegates binary decompilation to Sandbox when configured.
func (a *StaticAnalyzer) Analyze(ctx context.Context, filename string, data []byte) (StaticAnalysisResult, error) {
	return a.analyze(ctx, filename, data, nil)
}

func (a *StaticAnalyzer) analyze(ctx context.Context, filename string, data []byte, observe func(string, time.Duration, error)) (StaticAnalysisResult, error) {
	if err := ctx.Err(); err != nil {
		return StaticAnalysisResult{}, err
	}

	digest := sha256.Sum256(data)
	format := DetectPayloadFormat(filename, data)

	res := StaticAnalysisResult{
		SHA256:         hex.EncodeToString(digest[:]),
		Filename:       filename,
		SizeBytes:      int64(len(data)),
		Format:         format,
		Entropy:        math.Round(ShannonEntropy(data)*1000) / 1000,
		Strings:        ExtractStrings(data, 6, 100),
		DecompilerUsed: "go-static",
	}

	switch format {
	case FormatELF:
		res.TruncatedELF = truncatedELF(data)
		if res.TruncatedELF {
			res.Warnings = append(res.Warnings, "truncated ELF capture: ELF data extends past EOF")
		}
		inspectELF(data, &res)
	case FormatPE:
		inspectPE(data, &res)
	}

	var corpus strings.Builder
	corpus.WriteString(strings.Join(res.Strings, "\n"))
	corpus.WriteByte('\n')

	if scanner, ok := a.Sandbox.(YaraScanner); ok {
		matches, err := scanner.ScanYara(ctx, filename, data)
		if err != nil {
			res.Warnings = append(res.Warnings, err.Error())
			res.Incomplete = true
		}
		res.RuleMatches = append(res.RuleMatches, matches...)
	}

	if isScriptFormat(format) {
		started := time.Now()
		deob := DeobfuscateScript(string(data))
		res.DecompiledCode = deob.Deobfuscated
		res.DeobfuscationLayers = deob.LayersDecoded
		res.DecompilerUsed = "script-deobfuscator"
		if observe != nil {
			observe(res.DecompilerUsed, time.Since(started), nil)
		}
		corpus.WriteString(deob.Original)
		corpus.WriteByte('\n')
		corpus.WriteString(deob.Deobfuscated)
		corpus.WriteByte('\n')
	} else if isBinaryDecompilable(format) {
		if a.Sandbox != nil {
			started := time.Now()
			sbRes, err := a.Sandbox.Decompile(ctx, format, filename, data)
			if observe != nil {
				tool := sbRes.Tool
				if tool == "" {
					tool = "sandbox"
				}
				observe(tool, time.Since(started), err)
			}
			if err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("sandbox decompilation failed: %v", err))
			} else {
				res.DecompilerUsed = sbRes.Tool
				res.DecompiledCode = sbRes.Output
				res.Functions = sbRes.Functions
				res.SandboxIsolated = true
				corpus.WriteString(sbRes.Output)
				corpus.WriteByte('\n')
			}
		} else {
			res.Warnings = append(res.Warnings, "binary decompilation sandbox not configured; ran static triage only")
		}
	}

	corpusText := corpus.String()
	for _, rule := range defaultTriageRules {
		if rule.re.MatchString(corpusText) {
			res.RuleMatches = append(res.RuleMatches, rule.name)
		}
	}
	slices.Sort(res.RuleMatches)
	res.RuleMatches = slices.Compact(res.RuleMatches)
	res.IOCs = ExtractIOCs(corpusText)

	return res, nil
}

// DetectPayloadFormat identifies binary formats by magic bytes and scripts by shebang, extension, or syntax.
func DetectPayloadFormat(filename string, data []byte) PayloadFormat {
	if len(data) >= 4 {
		switch {
		case bytes.HasPrefix(data, []byte{0x7f, 'E', 'L', 'F'}):
			return FormatELF
		case bytes.HasPrefix(data, []byte{'M', 'Z'}):
			return FormatPE
		case bytes.HasPrefix(data, []byte{0xfe, 0xed, 0xfa, 0xce}),
			bytes.HasPrefix(data, []byte{0xce, 0xfa, 0xed, 0xfe}),
			bytes.HasPrefix(data, []byte{0xfe, 0xed, 0xfa, 0xcf}),
			bytes.HasPrefix(data, []byte{0xcf, 0xfa, 0xed, 0xfe}):
			return FormatMachO
		case bytes.HasPrefix(data, []byte{'P', 'K', 0x03, 0x04}):
			ext := strings.ToLower(filepath.Ext(filename))
			if ext == ".jar" || ext == ".apk" || bytes.Contains(data, []byte("META-INF/")) || bytes.Contains(data, []byte("classes.dex")) {
				return FormatJavaJAR
			}
		}
	}

	ext := strings.ToLower(filepath.Ext(filename))
	switch ext {
	case ".sh", ".bash":
		return FormatBash
	case ".py":
		return FormatPython
	case ".php":
		return FormatPHP
	case ".ps1":
		return FormatPowerShell
	case ".jar", ".apk":
		return FormatJavaJAR
	}

	head := string(data)
	if len(head) > 512 {
		head = head[:512]
	}
	lower := strings.ToLower(head)
	switch {
	case strings.HasPrefix(lower, "#!/bin/sh"), strings.HasPrefix(lower, "#!/bin/bash"), strings.HasPrefix(lower, "#!/usr/bin/env bash"):
		return FormatBash
	case strings.HasPrefix(lower, "#!/usr/bin/env python"), strings.HasPrefix(lower, "#!/usr/bin/python"), strings.Contains(lower, "import base64"):
		return FormatPython
	case strings.Contains(lower, "<?php"):
		return FormatPHP
	case strings.Contains(lower, "frombase64string"), strings.Contains(lower, "invoke-expression"), strings.Contains(lower, "-encodedcommand"):
		return FormatPowerShell
	}

	return FormatUnknown
}

func isScriptFormat(f PayloadFormat) bool {
	switch f {
	case FormatBash, FormatPython, FormatPHP, FormatPowerShell:
		return true
	default:
		return false
	}
}

func isBinaryDecompilable(f PayloadFormat) bool {
	switch f {
	case FormatELF, FormatPE, FormatMachO, FormatJavaJAR:
		return true
	default:
		return false
	}
}

func inspectELF(data []byte, res *StaticAnalysisResult) {
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("elf header parse warning: %v", err))
		return
	}
	defer func() { _ = f.Close() }()
	res.Architecture = fmt.Sprintf("%s/%s", f.Class.String(), f.Machine.String())
	for _, sec := range f.Sections {
		if sec.Name != "" {
			res.Sections = append(res.Sections, sec.Name)
		}
	}
	if syms, err := f.ImportedSymbols(); err == nil {
		for _, sym := range syms {
			if sym.Name != "" {
				res.Imports = append(res.Imports, sym.Name)
			}
		}
	}
}

func inspectPE(data []byte, res *StaticAnalysisResult) {
	f, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("pe header parse warning: %v", err))
		return
	}
	defer func() { _ = f.Close() }()
	res.Architecture = fmt.Sprintf("pe/machine-0x%x", f.Machine)
	for _, sec := range f.Sections {
		if sec.Name != "" {
			res.Sections = append(res.Sections, sec.Name)
		}
	}
	if syms, err := f.ImportedSymbols(); err == nil {
		res.Imports = append(res.Imports, syms...)
	}
}

// ExtractStrings extracts printable ASCII strings of length >= minLen, capped at maxCount.
func ExtractStrings(data []byte, minLen, maxCount int) []string {
	if minLen <= 0 {
		minLen = 4
	}
	var out []string
	var cur bytes.Buffer
	flush := func() {
		if cur.Len() >= minLen {
			out = append(out, cur.String())
		}
		cur.Reset()
	}
	for _, b := range data {
		if b >= 0x20 && b <= 0x7e {
			cur.WriteByte(b)
		} else {
			flush()
			if maxCount > 0 && len(out) >= maxCount {
				return out
			}
		}
	}
	flush()
	if maxCount > 0 && len(out) > maxCount {
		return out[:maxCount]
	}
	return out
}

// ShannonEntropy computes the byte-level Shannon entropy in bits per byte [0, 8].
func ShannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	total := float64(len(data))
	var entropy float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}
