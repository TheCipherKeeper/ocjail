// Package assets holds files embedded into the ocjail binary.
package assets

import (
	_ "embed"
	"fmt"
)

//go:embed builder.sh
var BuilderScriptTemplate string

// Guest binaries are static Linux executables built from cmd/ocjail-guest.
// They are embedded so the host binary does not depend on a Go toolchain at runtime.
//
//go:embed guest/ocjail-guest-linux-amd64
var GuestLinuxAMD64 []byte

//go:embed guest/ocjail-guest-linux-arm64
var GuestLinuxARM64 []byte

// GuestBinary returns the embedded guest helper for a guest CPU architecture.
func GuestBinary(arch string) ([]byte, error) {
	switch arch {
	case "amd64":
		return GuestLinuxAMD64, nil
	case "arm64":
		return GuestLinuxARM64, nil
	default:
		return nil, fmt.Errorf("неподдерживаемая архитектура гостя: %s", arch)
	}
}
