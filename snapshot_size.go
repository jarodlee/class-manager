package main

// Fixed-width DEVMODEW layout (wingdi.h), identical on Win32 and Win64.
// Unused fields are reserved so Windows can fill the complete structure.
type displayModeW struct {
	_                 [34]uint16 // device name and two version fields
	size, driverExtra uint16
	_                 [25]uint32 // dmFields through dmBitsPerPel
	width, height     uint32
	_                 [10]uint32 // dmDisplayFlags through dmPanningHeight
}

// Keep the physical source rectangle intact. Only the destination is reduced.
func (mode displayModeW) snapshotSize() (sw, sh, w, h uintptr) {
	sw, sh = uintptr(mode.width), uintptr(mode.height)
	if sw == 0 || sh == 0 || sw > 32768 || sh > 32768 {
		return 0, 0, 0, 0
	}
	w, h = sw, sh
	if sw > 1280 || sh > 1280 {
		if sw >= sh {
			w, h = 1280, sh*1280/sw
		} else {
			w, h = sw*1280/sh, 1280
		}
	}
	if w < 64 || h < 64 {
		return 0, 0, 0, 0
	}
	return
}
