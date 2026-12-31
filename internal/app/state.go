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
				"/dev/kvm missing. Enable VT-x or AMD-V in firmware. Cloud VMs require nested virtualization.",
			)
		}
		f, err := os.OpenFile(kvm, os.O_RDWR, 0)
		if err != nil {
			user := os.Getenv("USER")
			if user == "" {
				user = "$USER"
			}
			return config.Errorf(
				"Cannot access /dev/kvm. Join the kvm group with sudo usermod -aG kvm %q and sign in again.",
				user,
			)
		}
		_ = f.Close()
		return nil
	case "darwin":
		if runtime.GOARCH != "arm64" {
			return config.Errorf(
				"microsandbox 0.8.5 requires Apple Silicon and macOS 14 or later.",
			)
		}
		return checkNativeHypervisor()
	case "windows":
		if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
			return config.Errorf("microsandbox 0.8.5 requires Windows x64 or arm64.")
		}
		return checkNativeHypervisor()
	default:
		return config.Errorf(
			"unsupported platform %q. Use Linux with KVM, macOS 14+ arm64 or Windows x64/arm64.",
			runtime.GOOS,
		)
	}
}
