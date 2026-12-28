package pipeline

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func elfBoundsFixture(t *testing.T, sectionOff uint64, prog elf.Prog64) []byte {
	t.Helper()
	h := elf.Header64{Phoff: 64, Phentsize: 56, Phnum: 1, Shoff: sectionOff, Shentsize: 64, Shnum: 1}
	copy(h.Ident[:], elf.ELFMAG)
	h.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	h.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	data := make([]byte, 256)
	for offset, record := range map[int]any{0: h, 64: prog} {
		if _, err := binary.Encode(data[offset:], binary.LittleEndian, record); err != nil {
			t.Fatal(err)
		}
	}
	return data
}

func TestTruncatedELF(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
		want bool
	}{
		{"valid at EOF", elfBoundsFixture(t, 192, elf.Prog64{Type: uint32(elf.PT_LOAD), Off: 128, Filesz: 128}), false},
		{"section table past EOF", elfBoundsFixture(t, 193, elf.Prog64{}), true},
		{"load past EOF", elfBoundsFixture(t, 192, elf.Prog64{Type: uint32(elf.PT_LOAD), Off: 128, Filesz: 129}), true},
		{"dynamic range overflow", elfBoundsFixture(t, 192, elf.Prog64{Type: uint32(elf.PT_DYNAMIC), Off: 128, Filesz: ^uint64(0)}), true},
		{"not ELF", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := truncatedELF(tc.data); got != tc.want {
				t.Errorf("truncatedELF = %t; want %t", got, tc.want)
			}
		})
	}
}

func TestTruncatedELFPreservesDecompilation(t *testing.T) {
	const code = "void example(void) {}"
	execFn := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if !slices.Contains(args, "crawler-ghidra") {
			return nil, nil
		}
		for _, arg := range args {
			if dir, ok := strings.CutSuffix(arg, ":/output:rw"); ok {
				if err := os.WriteFile(filepath.Join(dir, "decompiled.c"), []byte(code), 0o600); err != nil {
					return nil, err
				}
				return nil, os.WriteFile(filepath.Join(dir, "functions.jsonl"), []byte(`{"name":"example","code":"`+code+`"}`), 0o600)
			}
		}
		t.Fatal("sandbox output directory not mounted")
		return nil, nil
	}
	runner, err := NewDockerSandboxRunner(DefaultSandboxConfig(), execFn)
	if err != nil {
		t.Fatal(err)
	}
	analyzer := &StaticAnalyzer{Sandbox: runner}
	res, err := analyzer.Analyze(context.Background(), "truncated.elf", elfBoundsFixture(t, 193, elf.Prog64{}))
	if err != nil || res.DecompiledCode != code || len(res.Functions) != 1 ||
		res.Functions[0].Code != code || res.Functions[0].SymbolSource != TruncatedELF {
		t.Fatalf("partial result = %+v, err = %v", res, err)
	}
}
