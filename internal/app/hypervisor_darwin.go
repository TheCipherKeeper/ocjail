package app

import (
	"os/exec"
	"strings"

	"ocjail/internal/config"
)

func checkNativeHypervisor() error {
	out, err := exec.Command("/usr/sbin/sysctl", "-n", "kern.hv_support").Output()
	if err != nil || strings.TrimSpace(string(out)) != "1" {
		return config.Errorf("macOS не подтверждает поддержку Hypervisor.framework")
	}
	return nil
}
