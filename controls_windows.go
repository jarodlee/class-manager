package main

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Only called by the existing least-privilege interactive desktop task.
func controlSession(c http.Client, dir string) {
	macs := macList()
	var ack, result string
	until := time.Now().Add(4 * time.Minute)
	for time.Now().Before(until) {
		body, _ := json.Marshal(map[string]any{"macs": macs, "version": version, "status": "controls", "ack": ack, "result": result})
		r, e := c.Post("https://"+serverAddr+":5443/agent/desktop", "application/json", bytes.NewReader(body))
		if e != nil {
			return
		}
		var m struct {
			ID, Mac, Kind, Value, Path string
			Wait                       int
			Wall                       bool
		}
		e = json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&m)
		r.Body.Close()
		if e != nil || r.StatusCode != 200 || m.Wait < 100 || m.Wait > 4000 {
			return
		}
		match := false
		for _, mac := range macs {
			if mac == m.Mac {
				match = true
			}
		}
		if !match {
			return
		}
		if m.Wall {
			syncWallpaper(c, dir)
		}
		if m.ID != "" && m.ID != ack {
			ack = m.ID
			if m.Kind == "snapshot" {
				snapshot(c, m.ID, macs)
				result = "done"
			} else {
				result = control(m.Kind, m.Value, m.Path)
			}
			continue
		}
		time.Sleep(time.Duration(m.Wait) * time.Millisecond)
	}
}

func control(kind, value, path string) string {
	switch kind {
	case "launch":
		return launchApp(value, path)
	case "key":
		if arrow(value) {
			return "ok"
		}
		return "input"
	case "volume":
		if endpointVolume(value) {
			return "ok"
		}
		return "audio"
	}
	return "denied"
}

func launchApp(id, path string) string {
	var paths []string
	if path != "" {
		if !programPath(path) || filepath.Clean(path) != path {
			return "denied"
		}
		paths = []string{path}
	} else {
		switch id {
		case "paint":
			paths = []string{filepath.Join(os.Getenv("SystemRoot"), "System32", "mspaint.exe")}
		case "chrome", "typing":
			for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"} {
				if root := os.Getenv(env); root != "" {
					if id == "chrome" {
						paths = append(paths, filepath.Join(root, "Google", "Chrome", "Application", "chrome.exe"))
					} else {
						for _, folder := range []string{"TypeEasy", "TypeEasy 2016", "TypeEasy 2013", "TypeEasy 2010", "金山打字通"} {
							paths = append(paths, filepath.Join(root, "Kingsoft", folder, "TypeEasy.exe"))
						}
					}
				}
			}
			if id == "chrome" && os.Getenv("LOCALAPPDATA") != "" {
				paths = append(paths, filepath.Join(os.Getenv("LOCALAPPDATA"), "Google", "Chrome", "Application", "chrome.exe"))
			}
		default:
			return "denied"
		}
	}
	for _, file := range paths {
		if !filepath.IsAbs(file) || strings.HasPrefix(file, "\\\\") {
			continue
		}
		info, err := os.Stat(file)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if path != "" {
			canonical, err := filepath.EvalSymlinks(file)
			if err != nil || !strings.EqualFold(file, canonical) {
				return "denied"
			}
		}
		cmd := exec.Command(file)
		cmd.Dir = filepath.Dir(file)
		if cmd.Start() != nil {
			return "launch"
		}
		_ = cmd.Process.Release()
		return "ok"
	}
	return "missing"
}

func arrow(name string) bool {
	key := map[string]uint16{"left": 0x25, "up": 0x26, "right": 0x27, "down": 0x28}[name]
	if key == 0 {
		return false
	}
	user := syscall.NewLazyDLL("user32.dll")
	for _, mod := range []uintptr{16, 17, 18, 91, 92} {
		n, _, _ := user.NewProc("GetAsyncKeyState").Call(mod)
		if n&0x8000 != 0 {
			return false
		}
	}
	// INPUT's union is aligned to a pointer and sized for MOUSEINPUT (28/40 bytes).
	type input struct {
		Type     uintptr
		VK, Scan uint16
		Flags    uint32
		Rest     [16 + unsafe.Sizeof(uintptr(0)) - 4]byte
	}
	pair := [2]input{{Type: 1, VK: key, Flags: 1}, {Type: 1, VK: key, Flags: 3}}
	n, _, _ := user.NewProc("SendInput").Call(2, uintptr(unsafe.Pointer(&pair[0])), unsafe.Sizeof(pair[0]))
	return n == 2
}

type audioObject struct{ vt *[21]uintptr }

func (o *audioObject) call(idx int, args ...uintptr) bool {
	hr, _, _ := syscall.SyscallN(o.vt[idx], append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)...)
	return int32(hr) >= 0
}

func endpointVolume(value string) bool {
	if value != "mute" && value != "50" && value != "100" {
		return false
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ole := syscall.NewLazyDLL("ole32.dll")
	hr, _, _ := ole.NewProc("CoInitializeEx").Call(0, 2)
	if int32(hr) < 0 {
		return false
	}
	defer ole.NewProc("CoUninitialize").Call()
	cls := syscall.GUID{0xbcde0395, 0xe52f, 0x467c, [8]byte{0x8e, 0x3d, 0xc4, 0x57, 0x92, 0x91, 0x69, 0x2e}}
	enumerator := syscall.GUID{0xa95664d2, 0x9614, 0x4f35, [8]byte{0xa7, 0x46, 0xde, 0x8d, 0xb6, 0x36, 0x17, 0xe6}}
	volume := syscall.GUID{0x5cdf2c82, 0x841e, 0x4546, [8]byte{0x97, 0x22, 0x0c, 0xf7, 0x40, 0x78, 0x22, 0x9a}}
	var devices, device, level *audioObject
	hr, _, _ = ole.NewProc("CoCreateInstance").Call(uintptr(unsafe.Pointer(&cls)), 0, 1, uintptr(unsafe.Pointer(&enumerator)), uintptr(unsafe.Pointer(&devices)))
	if int32(hr) < 0 || devices == nil {
		return false
	}
	defer devices.call(2)
	// IMMDeviceEnumerator.GetDefaultAudioEndpoint(eRender, eMultimedia).
	hr, _, _ = syscall.SyscallN(devices.vt[4], uintptr(unsafe.Pointer(devices)), 0, 1, uintptr(unsafe.Pointer(&device)))
	if int32(hr) < 0 || device == nil {
		return false
	}
	defer device.call(2)
	hr, _, _ = syscall.SyscallN(device.vt[3], uintptr(unsafe.Pointer(device)), uintptr(unsafe.Pointer(&volume)), 23, 0, uintptr(unsafe.Pointer(&level)))
	if int32(hr) < 0 || level == nil {
		return false
	}
	defer level.call(2)
	if value == "mute" {
		return level.call(14, 1, 0)
	}
	scalar := float32(0.5)
	if value == "100" {
		scalar = 1
	}
	return level.call(7, uintptr(math.Float32bits(scalar)), 0) && level.call(14, 0, 0)
}
