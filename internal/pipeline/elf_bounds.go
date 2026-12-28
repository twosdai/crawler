package pipeline

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
)

const (
	TruncatedELF              = "truncated_elf"
	TruncatedELFSummaryPrefix = "// Truncated ELF capture — ELF data extends past EOF; partial decompilation only.\n"
)

func truncatedELF(data []byte) bool {
	if len(data) < elf.EI_NIDENT || !bytes.HasPrefix(data, []byte(elf.ELFMAG)) {
		return false
	}
	var order binary.ByteOrder
	switch elf.Data(data[elf.EI_DATA]) {
	case elf.ELFDATA2LSB:
		order = binary.LittleEndian
	case elf.ELFDATA2MSB:
		order = binary.BigEndian
	default:
		return false
	}
	var phoff, shoff, phsize, shsize, phnum, shnum uint64
	var readProg func([]byte) (elf.ProgType, uint64, uint64, bool)
	switch elf.Class(data[elf.EI_CLASS]) {
	case elf.ELFCLASS32:
		var h elf.Header32
		if _, err := binary.Decode(data, order, &h); err != nil {
			return true
		}
		phoff, shoff = uint64(h.Phoff), uint64(h.Shoff)
		phsize, shsize, phnum, shnum = uint64(h.Phentsize), uint64(h.Shentsize), uint64(h.Phnum), uint64(h.Shnum)
		readProg = func(p []byte) (elf.ProgType, uint64, uint64, bool) {
			var prog elf.Prog32
			_, err := binary.Decode(p, order, &prog)
			return elf.ProgType(prog.Type), uint64(prog.Off), uint64(prog.Filesz), err == nil
		}
	case elf.ELFCLASS64:
		var h elf.Header64
		if _, err := binary.Decode(data, order, &h); err != nil {
			return true
		}
		phoff, shoff = h.Phoff, h.Shoff
		phsize, shsize, phnum, shnum = uint64(h.Phentsize), uint64(h.Shentsize), uint64(h.Phnum), uint64(h.Shnum)
		readProg = func(p []byte) (elf.ProgType, uint64, uint64, bool) {
			var prog elf.Prog64
			_, err := binary.Decode(p, order, &prog)
			return elf.ProgType(prog.Type), prog.Off, prog.Filesz, err == nil
		}
	default:
		return false
	}
	n := uint64(len(data))
	outside := func(offset, size uint64) bool { return offset > n || size > n-offset }
	tableOutside := func(offset, width, count uint64) bool {
		return width != 0 && count != 0 && (offset > n || count > (n-offset)/width)
	}
	const extendedPhnum = 0xffff
	if shoff != 0 && shsize != 0 && (shnum == 0 || phnum == extendedPhnum) {
		if outside(shoff, shsize) {
			return true
		}
		section := data[shoff : shoff+shsize]
		var count, programs uint64
		if elf.Class(data[elf.EI_CLASS]) == elf.ELFCLASS32 {
			var h elf.Section32
			if _, err := binary.Decode(section, order, &h); err == nil {
				count, programs = uint64(h.Size), uint64(h.Info)
			}
		} else {
			var h elf.Section64
			if _, err := binary.Decode(section, order, &h); err == nil {
				count, programs = h.Size, uint64(h.Info)
			}
		}
		if shnum == 0 {
			shnum = count
		}
		if phnum == extendedPhnum {
			phnum = programs
		}
	}
	if tableOutside(shoff, shsize, shnum) || tableOutside(phoff, phsize, phnum) {
		return true
	}
	for i := uint64(0); phsize != 0 && i < phnum; i++ {
		at := phoff + i*phsize
		kind, offset, size, ok := readProg(data[at : at+phsize])
		if ok && (kind == elf.PT_LOAD || kind == elf.PT_DYNAMIC) && size != 0 && outside(offset, size) {
			return true
		}
	}
	return false
}
