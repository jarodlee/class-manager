package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	"image/jpeg"

	"net/http"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var shareUser = syscall.NewLazyDLL("user32.dll")

func interactiveScreen() bool {
	var session uint32
	ok, _, _ := syscall.NewLazyDLL("kernel32.dll").NewProc("ProcessIdToSessionId").Call(uintptr(syscall.Getpid()), uintptr(unsafe.Pointer(&session)))
	if ok == 0 || session == 0 {
		return false
	}
	wts := syscall.NewLazyDLL("wtsapi32.dll")
	var state *uint32
	var size uint32
	ok, _, _ = wts.NewProc("WTSQuerySessionInformationW").Call(0, uintptr(session), 8, uintptr(unsafe.Pointer(&state)), uintptr(unsafe.Pointer(&size)))
	if ok == 0 || state == nil {
		return false
	}
	defer wts.NewProc("WTSFreeMemory").Call(uintptr(unsafe.Pointer(state)))
	if size < 4 || *state != 0 {
		return false
	}
	desk, _, _ := shareUser.NewProc("OpenInputDesktop").Call(0, 0, 1)
	if desk == 0 {
		return false
	}
	defer shareUser.NewProc("CloseDesktop").Call(desk)
	var name [128]uint16
	ok, _, _ = shareUser.NewProc("GetUserObjectInformationW").Call(desk, 2, uintptr(unsafe.Pointer(&name[0])), unsafe.Sizeof(name), uintptr(unsafe.Pointer(&size)))
	return ok != 0 && strings.EqualFold(syscall.UTF16ToString(name[:]), "Default")
}

// The entire topmost notice is a cancel button. Fail closed if the button
// cannot be displayed, is obscured, or loses its interactive desktop.
func notice(label string, seconds int, cancelable bool) bool {
	user := shareUser
	width, _, _ := user.NewProc("GetSystemMetrics").Call(0)
	if width < 460 {
		return false
	}
	x := (width - 460) / 2
	cls := wp("BUTTON")
	h, _, _ := user.NewProc("CreateWindowExW").Call(0x88, uintptr(unsafe.Pointer(cls)), 0, 0x80802000, x, 24, 460, 116, 0, 0, 0, 0)
	runtime.KeepAlive(cls)
	if h == 0 {
		return false
	}
	defer user.NewProc("DestroyWindow").Call(h)
	if cancelable {
		ok, _, _ := user.NewProc("RegisterHotKey").Call(h, 1, 0, 0x1b)
		if ok == 0 {
			return false
		}
		defer user.NewProc("UnregisterHotKey").Call(h, 1)
	}
	var msg struct {
		window uintptr
		code   uint32
		w, l   uintptr
		rest   [20]byte
	}
	peek := user.NewProc("PeekMessageW")
	dispatch := user.NewProc("DispatchMessageW")
	top := user.NewProc("WindowFromPoint")
	for i := seconds; i > 0; i-- {
		text := label
		if cancelable {
			text = fmt.Sprintf("学校终端管理 · %d 秒后将截取主屏并发送给管理员\r\n服务器只保留最新一张，直到下次覆盖\r\n\r\n点击此处或按 Esc 取消截图", i)
		}
		str := wp(text)
		ok, _, _ := user.NewProc("SetWindowTextW").Call(h, uintptr(unsafe.Pointer(str)))
		runtime.KeepAlive(str)
		if ok == 0 {
			return false
		}
		user.NewProc("ShowWindow").Call(h, 4)
		user.NewProc("UpdateWindow").Call(h)
		until := time.Now().Add(time.Second)
		for {
			for {
				ok, _, _ := peek.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0, 1)
				if ok == 0 {
					break
				}
				switch msg.code {
				case 0x10, 0x12, 0x312, 0x201, 0x202, 0x204, 0x100:
					return false
				}
				dispatch.Call(uintptr(unsafe.Pointer(&msg)))
			}
			if cancelable {
				var visible uintptr
				if runtime.GOARCH == "386" {
					visible, _, _ = top.Call(x+230, 82)
				} else {
					visible, _, _ = top.Call(uintptr(uint64(x+230) | (uint64(82) << 32)))
				}
				if visible != h || !interactiveScreen() {
					return false
				}
			}
			if !time.Now().Before(until) {
				break
			}
			time.Sleep(32 * time.Millisecond)
		}
	}
	return true
}

func snapshot(c http.Client, id string, macs []string, localIP string) {
	if v, err := hex.DecodeString(id); err != nil || len(v) != 16 {
		return
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	result := "unavailable"
	var jpg []byte
	if interactiveScreen() {
		result = "cancelled"
		if notice("", 5, true) {
			time.Sleep(180 * time.Millisecond)
			result = "unavailable"
			if interactiveScreen() {
				jpg = sharedDesktopImage()
				if len(jpg) > 0 && interactiveScreen() {
					result = "ok"
				} else {
					jpg = nil
				}
			}
		}
	}
	body, _ := json.Marshal(map[string]any{"status": "snapshot", "macs": macs, "version": version, "id": id, "result": result, "jpeg": jpg, "localIP": localIP})
	sent := uploadSnapshot(c, "https://"+serverAddr+":5443/agent/desktop", body)
	if result == "ok" && interactiveScreen() {
		label := "本次截图未能送达"
		if sent {
			label = "主屏截图已发送至学校终端管理平台"
		}
		notice(label, 1, false)
	}
}

func sharedDesktopImage() []byte {
	user, gdi := shareUser, syscall.NewLazyDLL("gdi32.dll")
	// snapshot holds this OS thread. Use physical coordinates only for the
	// blit, leaving the notice and its cancel hit test in their original DPI.
	dpi := user.NewProc("SetThreadDpiAwarenessContext")
	if dpi.Find() == nil {
		if previous, _, _ := dpi.Call(^uintptr(2)); previous != 0 { // PER_MONITOR_AWARE (-3)
			defer dpi.Call(previous)
		}
	}
	// EnumDisplaySettingsW reports physical pixels even on Windows 7, where
	// thread DPI awareness is unavailable. NULL selects the primary display.
	var mode displayModeW
	mode.size = uint16(unsafe.Sizeof(mode))
	const currentSettings = 0xffffffff
	found, _, _ := user.NewProc("EnumDisplaySettingsW").Call(0, currentSettings, uintptr(unsafe.Pointer(&mode)))
	if found == 0 {
		return nil
	}
	sw, sh, w, h := mode.snapshotSize()
	if w == 0 || h == 0 {
		return nil
	}
	screen, _, _ := user.NewProc("GetDC").Call(0)
	if screen == 0 {
		return nil
	}
	defer user.NewProc("ReleaseDC").Call(0, screen)
	dc, _, _ := gdi.NewProc("CreateCompatibleDC").Call(screen)
	if dc == 0 {
		return nil
	}
	defer gdi.NewProc("DeleteDC").Call(dc)
	header := [11]uint32{40, uint32(w), uint32(-int32(h)), 1 | 32<<16}
	var bits unsafe.Pointer
	bitmap, _, _ := gdi.NewProc("CreateDIBSection").Call(screen, uintptr(unsafe.Pointer(&header[0])), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if bitmap == 0 {
		return nil
	}
	defer gdi.NewProc("DeleteObject").Call(bitmap)
	old, _, _ := gdi.NewProc("SelectObject").Call(dc, bitmap)
	if bits == nil || old == 0 {
		return nil
	}
	defer gdi.NewProc("SelectObject").Call(dc, old)
	gdi.NewProc("SetStretchBltMode").Call(dc, 4)
	gdi.NewProc("SetBrushOrgEx").Call(dc, 0, 0, 0)
	ok, _, _ := gdi.NewProc("StretchBlt").Call(dc, 0, 0, w, h, screen, 0, 0, sw, sh, 0x00cc0020)
	if ok == 0 {
		return nil
	}
	gdi.NewProc("GdiFlush").Call()
	raw := unsafe.Slice((*byte)(bits), int(w*h*4))
	img := image.NewRGBA(image.Rect(0, 0, int(w), int(h)))
	for i := 0; i < len(raw); i += 4 {
		img.Pix[i], img.Pix[i+1], img.Pix[i+2], img.Pix[i+3] = raw[i+2], raw[i+1], raw[i], 255
	}
	var out bytes.Buffer
	for _, q := range []int{82, 60, 40} {
		out.Reset()
		if jpeg.Encode(&out, img, &jpeg.Options{Quality: q}) == nil && out.Len() <= 700*1024 {
			return out.Bytes()
		}
	}
	return nil
}
