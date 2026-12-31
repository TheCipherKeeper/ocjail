package app

import (
	"unsafe"

	"golang.org/x/sys/windows"

	"ocjail/internal/config"
)

func checkNativeHypervisor() error {
	capability := windows.NewLazySystemDLL("WinHvPlatform.dll").NewProc("WHvGetCapability")
	if err := capability.Find(); err != nil {
		return config.Errorf("Windows Hypervisor Platform unavailable. Check Windows features and restart: %v", err)
	}
	// WHvCapabilityCodeHypervisorPresent (0) returns a BOOL.
	var present, written uint32
	result, _, _ := capability.Call(0, uintptr(unsafe.Pointer(&present)), unsafe.Sizeof(present), uintptr(unsafe.Pointer(&written)))
	if result != 0 || written != 4 || present == 0 {
		return config.Errorf("Windows hypervisor unavailable (HRESULT 0x%08x). Check UEFI virtualization and Windows Hypervisor Platform", uint32(result))
	}
	return nil
}
