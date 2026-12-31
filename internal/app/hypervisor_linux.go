package app

// Linux checks /dev/kvm directly in CheckVirtualization.
func checkNativeHypervisor() error { return nil }
