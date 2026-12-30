package main

import (
	"testing"
	"unsafe"
)

func TestDisplayModeLayout(t *testing.T) {
	var m displayModeW
	if unsafe.Sizeof(m) != 220 || unsafe.Offsetof(m.size) != 68 ||
		unsafe.Offsetof(m.driverExtra) != 70 || unsafe.Offsetof(m.width) != 172 ||
		unsafe.Offsetof(m.height) != 176 {
		t.Fatal("displayModeW does not match DEVMODEW")
	}
}

func TestSnapshotSize(t *testing.T) {
	for _, c := range []struct {
		width, height uint32
		w, h          uintptr
	}{
		{3840, 2160, 1280, 720}, // 4K even if Windows reports a 1920x1080 logical desktop
		{2560, 1440, 1280, 720},
		{1920, 1080, 1280, 720},
		{2160, 3840, 720, 1280},
		{5120, 1440, 1280, 360},
		{1024, 768, 1024, 768},
		{7680, 4320, 1280, 720},
	} {
		m := displayModeW{width: c.width, height: c.height}
		sw, sh, w, h := m.snapshotSize()
		if sw != uintptr(c.width) || sh != uintptr(c.height) || w != c.w || h != c.h {
			t.Errorf("%dx%d got source %dx%d destination %dx%d", c.width, c.height, sw, sh, w, h)
		}
	}
	for _, m := range []displayModeW{{}, {width: 1920}, {width: 32769, height: 1080}, {width: 32000, height: 64}} {
		if _, _, w, h := m.snapshotSize(); w != 0 || h != 0 {
			t.Errorf("accepted invalid %dx%d", m.width, m.height)
		}
	}
}
