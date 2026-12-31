package app

import (
	"os"
	"runtime"

	"ocjail/internal/config"
)

// CheckVirtualization verifies host support for the hypervisor used by microsandbox.
func CheckVirtualization() error {
	switch runtime.GOOS {
	case "linux":
		const kvm = "/dev/kvm"
		info, err := os.Stat(kvm)
		if err != nil || info.IsDir() {
			return config.Errorf(
				"нет /dev/kvm. Включи виртуализацию (VT-x/AMD-V) в BIOS/UEFI; в облачной VM нужно nested virtualization.",
			)
		}
		f, err := os.OpenFile(kvm, os.O_RDWR, 0)
		if err != nil {
			user := os.Getenv("USER")
			if user == "" {
				user = "$USER"
			}
			return config.Errorf(
				"/dev/kvm недоступен текущему пользователю. Добавь себя в группу kvm: sudo usermod -aG kvm %q и перелогинься.",
				user,
			)
		}
		_ = f.Close()
		return nil
	case "darwin":
		if runtime.GOARCH != "arm64" {
			return config.Errorf(
				"microsandbox==0.8.5 поддерживает macOS только на Apple Silicon (arm64, macOS 14+).",
			)
		}
		return checkNativeHypervisor()
	case "windows":
		if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
			return config.Errorf("microsandbox==0.8.5 поддерживает Windows x64/arm64.")
		}
		return checkNativeHypervisor()
	default:
		return config.Errorf(
			"платформа %q не поддерживается: нужна Linux (KVM), macOS 14+ arm64 или Windows x64/arm64.",
			runtime.GOOS,
		)
	}
}
