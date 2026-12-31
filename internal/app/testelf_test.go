package app

import (
	"encoding/binary"
	"runtime"
)

// testELFForArch builds a minimal ELF64 little-endian executable header for
// amd64 or arm64. debug/elf.NewFile only needs the ident and file header.
func testELFForArch(arch string) []byte {
	machine := uint16(62) // EM_X86_64
	if arch == "arm64" {
		machine = 183 // EM_AARCH64
	}
	header := make([]byte, 64)
	copy(header, []byte{0x7f, 'E', 'L', 'F'})
	header[4] = 2                                 // ELFCLASS64
	header[5] = 1                                 // ELFDATA2LSB
	header[6] = 1                                 // EV_CURRENT
	binary.LittleEndian.PutUint16(header[16:], 2) // ET_EXEC
	binary.LittleEndian.PutUint16(header[18:], machine)
	binary.LittleEndian.PutUint32(header[20:], 1) // EV_CURRENT
	binary.LittleEndian.PutUint16(header[52:], 64)
	return append(header, []byte("payload")...)
}

func testELF() []byte {
	return testELFForArch(runtime.GOARCH)
}

func testOtherArch() string {
	if runtime.GOARCH == "amd64" {
		return "arm64"
	}
	return "amd64"
}
