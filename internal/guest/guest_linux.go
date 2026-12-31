//go:build linux

// Package guest implements the static helper binary installed inside the microVM.
// It is embedded into the host ocjail binary as /usr/local/bin/ocjail-guest and
// invoked through the ocjail-prepare and ocjail-doctor symlinks.
package guest

import (
	"fmt"
	"os"
	"path/filepath"
)

const (
	guestOCJailDir      = "/root/.config/ocjail"
	guestOpenCodeDir    = "/root/.config/opencode"
	guestCASource       = "/opt/ocjail/state/model-ca.pem"
	guestPreloadSource  = "/opt/ocjail/state/docker-preload.json"
	guestPreloadDir     = "/opt/ocjail/preloads"
	guestOpenCodeSource = "/opt/ocjail/opencode-config"
	guestCAPath         = guestOCJailDir + "/model-ca.pem"
	guestPreloadPath    = guestOCJailDir + "/docker-preload.json"
	guestLogDir         = "/var/log/ocjail"
	guestDockerLog      = guestLogDir + "/dockerd.log"
)

// Main dispatches to the prepare or doctor implementation based on argv[0].
func Main(args []string) int {
	name := "ocjail-guest"
	if len(args) > 0 {
		name = filepath.Base(args[0])
	}
	switch name {
	case "ocjail-prepare":
		return runPrepare()
	case "ocjail-doctor":
		return runDoctor()
	default:
		if len(args) > 1 {
			switch args[1] {
			case "prepare":
				return runPrepare()
			case "doctor":
				return runDoctor()
			}
		}
		fmt.Fprintln(os.Stderr, "usage: ocjail-prepare | ocjail-doctor")
		return 2
	}
}
