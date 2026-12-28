package main

import (
	"runtime"
	"syscall"
	"unsafe"
)

func wp(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }
func setDesktop(name string) bool {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	path := wp(name)
	defer runtime.KeepAlive(path)
	ole := syscall.NewLazyDLL("ole32.dll")
	init, _, _ := ole.NewProc("CoInitializeEx").Call(0, 2)
	if int32(init) >= 0 {
		defer ole.NewProc("CoUninitialize").Call()
		cls := syscall.GUID{0xc2cf3110, 0x460e, 0x4fc1, [8]byte{0xb9, 0xd0, 0x8a, 0x1c, 0x0c, 0x9c, 0xc4, 0xbd}}
		iid := syscall.GUID{0xb92b56a9, 0x8b55, 0x4e14, [8]byte{0x9a, 0x89, 0x01, 0x99, 0xbb, 0xb6, 0xf9, 0x3b}}
		var obj *struct{ vt *[19]uintptr }
		hr, _, _ := ole.NewProc("CoCreateInstance").Call(uintptr(unsafe.Pointer(&cls)), 0, 23, uintptr(unsafe.Pointer(&iid)), uintptr(unsafe.Pointer(&obj)))
		if int32(hr) >= 0 && obj != nil {
			self := uintptr(unsafe.Pointer(obj))
			defer syscall.SyscallN(obj.vt[2], self)
			// IDesktopWallpaper::SetPosition(DWPOS_STRETCH), then SetWallpaper on all monitors.
			hr, _, _ = syscall.SyscallN(obj.vt[10], self, 2)
			if int32(hr) >= 0 {
				hr, _, _ = syscall.SyscallN(obj.vt[3], self, 0, uintptr(unsafe.Pointer(path)))
				if int32(hr) >= 0 {
					return true
				}
			}
		}
	}
	// Windows 7 desktop settings in the interactive user's hive.
	var key syscall.Handle
	if syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, wp("Control Panel\\Desktop"), 0, syscall.KEY_SET_VALUE, &key) != nil {
		return false
	}
	defer syscall.RegCloseKey(key)
	set := syscall.NewLazyDLL("advapi32.dll").NewProc("RegSetValueExW")
	for k, v := range map[string]string{"WallpaperStyle": "2", "TileWallpaper": "0"} {
		rc, _, _ := set.Call(uintptr(key), uintptr(unsafe.Pointer(wp(k))), 0, 1, uintptr(unsafe.Pointer(wp(v))), 4)
		if rc != 0 {
			return false
		}
	}
	ok, _, _ := syscall.NewLazyDLL("user32.dll").NewProc("SystemParametersInfoW").Call(20, 0, uintptr(unsafe.Pointer(path)), 3)
	return ok != 0
}
