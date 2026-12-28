package main

import (
	"bytes"
	"debug/elf"
	"debug/gosym"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	go12Magic  = 0xfffffffb
	go116Magic = 0xfffffffa
	go118Magic = 0xfffffff0
	go120Magic = 0xfffffff1
	maxInput   = 128 << 20
	maxFuncs   = 65536
)

type symbol struct {
	Address uint64 `json:"address"`
	Name    string `json:"name"`
	Package string `json:"package"`
	File    string `json:"file"`
	Line    int    `json:"line"`
}

type recovery struct {
	ImageBase uint64   `json:"image_base"`
	Method    string   `json:"method"`
	Functions []symbol `json:"functions"`
}

type segment struct {
	start uint64
	flags elf.ProgFlag
	data  []byte
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: gosymbols ELF")
		os.Exit(2)
	}
	data, err := readELF(os.Args[1])
	if err == nil {
		var result recovery
		result, err = recoverSymbols(data)
		if err == nil {
			err = json.NewEncoder(os.Stdout).Encode(result)
		}
	}
	if err != nil {
		os.Exit(1)
	}
}

func readELF(name string) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil || string(magic[:]) != elf.ELFMAG {
		return nil, errors.New("not an ELF")
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxInput {
		return nil, errors.New("ELF is not a bounded regular file")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(f, maxInput))
}

func recoverSymbols(data []byte) (recovery, error) {
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return recovery{}, err
	}
	var segments []segment
	base := ^uint64(0)
	for _, p := range f.Progs {
		n := uint64(len(data))
		if p.Type != elf.PT_LOAD || p.Off > n || p.Filesz > n-p.Off {
			continue
		}
		base = min(base, p.Vaddr&^0xfff)
		segments = append(segments, segment{p.Vaddr, p.Flags, data[p.Off : p.Off+p.Filesz]})
	}
	width := 4
	if f.Class == elf.ELFCLASS64 {
		width = 8
	}
	for _, s := range segments {
		if s.flags&elf.PF_R == 0 {
			continue
		}
		for off := 0; off+16 <= len(s.data); off++ {
			b := s.data[off:]
			if (b[0] != 0xff && b[3] != 0xff) || b[4] != 0 || b[5] != 0 || int(b[7]) != width {
				continue
			}
			result := scanTable(b, s.start+uint64(off), segments, f.ByteOrder, width)
			if len(result.Functions) > 0 {
				result.ImageBase = base
				return result, nil
			}
		}
	}
	return recovery{}, errors.New("no valid Go pclntab found")
}

func scanTable(b []byte, tableVA uint64, segments []segment, order binary.ByteOrder, width int) (result recovery) {
	magic := order.Uint32(b)
	if magic != go12Magic && magic != go116Magic && magic != go118Magic && magic != go120Magic {
		return recovery{}
	}
	if b[6] != 1 && b[6] != 2 && b[6] != 4 {
		return recovery{}
	}
	read := func(data []byte, word int) uint64 {
		i := word * width
		if width == 4 {
			return uint64(order.Uint32(data[i:]))
		}
		return order.Uint64(data[i:])
	}
	n := read(b[8:], 0)
	if n < 2 || n > maxFuncs {
		return recovery{}
	}
	var text, ft uint64
	entrySize, firstOffset, offsetCount := width, 0, 0
	switch magic {
	case go12Magic:
		ft = uint64(8 + width)
	case go116Magic:
		firstOffset, offsetCount = 2, 5
	case go118Magic, go120Magic:
		firstOffset, offsetCount, entrySize = 3, 5, 4
	default:
		return recovery{}
	}
	if offsetCount != 0 {
		endHeader := uint64(8 + (firstOffset+offsetCount)*width)
		if uint64(len(b)) < endHeader {
			return recovery{}
		}
		offsets := make([]uint64, 0, offsetCount)
		prev := endHeader - 1
		for i := range offsetCount {
			o := read(b[8:], firstOffset+i)
			if o <= prev || o > uint64(len(b)) {
				return recovery{}
			}
			offsets = append(offsets, o)
			prev = o
		}
		ft = prev
		if firstOffset == 3 {
			text = read(b[8:], 2)
		}
		if moduleText, found := moduledata(tableVA, offsets, segments, order, width, read); found {
			result.Method = "pclntab + moduledata"
			if firstOffset == 3 {
				text = moduleText
			}
		}
	}
	if ft+(n*2+1)*uint64(entrySize) > uint64(len(b)) {
		return recovery{}
	}
	if result.Method == "" {
		result.Method = "pclntab"
	}
	table, err := gosym.NewTable(nil, gosym.NewLineTable(b, text))
	if err != nil || len(table.Funcs) != int(n) || len(table.Funcs) == 0 {
		return recovery{}
	}
	prev := uint64(0)
	for _, f := range table.Funcs {
		if f.Entry <= prev || !execAddress(segments, f.Entry) {
			return recovery{}
		}
		prev = f.Entry
	}
	for _, f := range table.Funcs {
		if !symbolText(f.Name, 512) {
			continue
		}
		pkg := f.PackageName()
		file, line, _ := table.PCToLine(f.Entry)
		if !symbolText(file, 1024) || line < 1 || line > 1_000_000 {
			file, line = "", 0
		}
		result.Functions = append(result.Functions, symbol{f.Entry, f.Name, pkg, file, line})
	}
	return result
}

func moduledata(table uint64, offsets []uint64, segments []segment, order binary.ByteOrder, width int,
	read func([]byte, int) uint64) (uint64, bool) {
	var ptr [8]byte
	if width == 4 {
		order.PutUint32(ptr[:], uint32(table))
	} else {
		order.PutUint64(ptr[:], table)
	}
	for _, s := range segments {
		if s.flags&elf.PF_W == 0 {
			continue
		}
		for b := s.data; len(b) >= 24*width; {
			i := bytes.Index(b, ptr[:width])
			if i < 0 || len(b)-i < 24*width {
				break
			}
			d := b[i:]
			b = d[width:]
			valid := true
			for j, off := range offsets {
				if read(d, 1+j*3) != table+off {
					valid = false
					break
				}
			}
			if text := read(d, 22); valid && execAddress(segments, text) && read(d, 23) > text {
				return text, true
			}
		}
	}
	return 0, false
}

func execAddress(segments []segment, address uint64) bool {
	for _, s := range segments {
		if s.flags&elf.PF_X != 0 && address >= s.start && address-s.start < uint64(len(s.data)) {
			return true
		}
	}
	return false
}

func symbolText(s string, maxBytes int) bool {
	return s != "" && len(s) <= maxBytes && utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool {
		return !unicode.IsPrint(r)
	}) == -1
}
