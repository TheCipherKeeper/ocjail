package app

import (
	"unsafe"

	"golang.org/x/sys/windows"

	"ocjail/internal/config"
)

func checkNativeHypervisor() error {
	capability := windows.NewLazySystemDLL("WinHvPlatform.dll").NewProc("WHvGetCapability")
	if err := capability.Find(); err != nil {
		return config.Errorf("Windows Hypervisor Platform недоступна. Проверьте компоненты Windows и перезагрузите систему: %v", err)
	}
	// WHvCapabilityCodeHypervisorPresent (0) returns a BOOL.
	var present, written uint32
	result, _, _ := capability.Call(0, uintptr(unsafe.Pointer(&present)), unsafe.Sizeof(present), uintptr(unsafe.Pointer(&written)))
	if result != 0 || written != 4 || present == 0 {
		return config.Errorf("гипервизор Windows недоступен (HRESULT 0x%08x). Проверьте виртуализацию в UEFI и Windows Hypervisor Platform", uint32(result))
	}
	return nil
}
