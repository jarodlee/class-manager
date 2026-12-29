package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"image/jpeg"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"
)

func macList() []string {
	nics, _ := net.Interfaces()
	var m []string
	for _, n := range nics {
		if n.Flags&net.FlagUp != 0 && len(n.HardwareAddr) == 6 {
			m = append(m, n.HardwareAddr.String())
		}
	}
	return m
}

func wallRequest(c http.Client, id, status string) (*http.Response, error) {
	body, _ := json.Marshal(map[string]any{"macs": macList(), "id": id, "status": status})
	c.Timeout = 35 * time.Second
	return c.Post("https://"+serverAddr+":5443/agent/desktop", "application/json", bytes.NewReader(body))
}

func desktop(c http.Client) {
	var session uint32
	ok, _, _ := syscall.NewLazyDLL("kernel32.dll").NewProc("ProcessIdToSessionId").Call(uintptr(os.Getpid()), uintptr(unsafe.Pointer(&session)))
	if ok == 0 || session == 0 {
		return
	}
	root, err := os.UserCacheDir()
	if err != nil {
		return
	}
	dir := filepath.Join(root, "ClassPower")
	syncWallpaper(c, dir)
	controlSession(c, dir)
}

func syncWallpaper(c http.Client, dir string) {
	marker := filepath.Join(dir, "applied.txt")
	last, _ := os.ReadFile(marker)
	resp, err := wallRequest(c, string(last), "check")
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return
	}
	id := resp.Header.Get("X-Wall-ID")
	if v, e := hex.DecodeString(id); e != nil || len(v) != 16 {
		return
	}
	result := applyImage(resp, dir, id)
	if result == "applied" {
		_ = os.WriteFile(marker, []byte(id), 0600)
	}
	if r, e := wallRequest(c, id, result); e == nil {
		r.Body.Close()
	}
}

func applyImage(resp *http.Response, dir, id string) string {
	raw, e := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	digest := sha256.Sum256(raw)
	if e != nil || len(raw) >= 16<<20 || hex.EncodeToString(digest[:]) != resp.Header.Get("X-Wall-SHA256") {
		return "download"
	}
	cfg, e := jpeg.DecodeConfig(bytes.NewReader(raw))
	if e != nil || cfg.Width > 4096 || cfg.Height > 4096 || cfg.Width*cfg.Height > 10000000 {
		return "image"
	}
	if os.MkdirAll(dir, 0700) != nil {
		return "storage"
	}
	name := filepath.Join(dir, "wall-"+id+".bmp")
	if !writeBMP(raw, name) {
		return "storage"
	}
	if !setDesktop(name) {
		return "setting"
	}
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		n := entry.Name()
		if len(n) == 41 && n[:5] == "wall-" && n[37:] == ".bmp" && filepath.Join(dir, n) != name {
			if _, e := hex.DecodeString(n[5:37]); e == nil {
				_ = os.Remove(filepath.Join(dir, n))
			}
		}
	}
	return "applied"
}

func writeBMP(raw []byte, name string) bool {
	im, e := jpeg.Decode(bytes.NewReader(raw))
	if e != nil {
		return false
	}
	w, h := im.Bounds().Dx(), im.Bounds().Dy()
	stride := (3*w + 3) &^ 3
	var header [54]byte
	copy(header[:], "BM")
	for pos, v := range map[int]int{2: 54 + stride*h, 10: 54, 14: 40, 18: w, 22: h, 34: stride * h} {
		binary.LittleEndian.PutUint32(header[pos:], uint32(v))
	}
	header[26] = 1
	header[28] = 24
	f, e := os.CreateTemp(filepath.Dir(name), "wall*.tmp")
	if e != nil {
		return false
	}
	defer os.Remove(f.Name())
	_, e = f.Write(header[:])
	row := make([]byte, stride)
	for y := h - 1; y >= 0 && e == nil; y-- {
		for x := 0; x < w; x++ {
			r, g, b, _ := im.At(x, y).RGBA()
			row[x*3] = byte(b >> 8)
			row[x*3+1] = byte(g >> 8)
			row[x*3+2] = byte(r >> 8)
		}
		_, e = f.Write(row)
	}
	if f.Close() != nil || e != nil {
		return false
	}
	return os.Rename(f.Name(), name) == nil
}
