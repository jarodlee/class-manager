package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var serverAddr string

//go:embed release.pub
var publicHex string

//go:embed VERSION
var versionFile string
var version = strings.TrimSpace(versionFile)

type Release struct{ Version, SHA256, Signature string }

func number(v string) int {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return -1
	}
	code := 0
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 999 || strconv.Itoa(n) != p {
			return -1
		}
		code = code*1000 + n
	}
	return code
}
func verified(r Release, pub string) bool {
	key, e1 := hex.DecodeString(pub)
	sig, e2 := hex.DecodeString(r.Signature)
	digest, e3 := hex.DecodeString(r.SHA256)
	if e1 != nil || e2 != nil || e3 != nil || len(key) != ed25519.PublicKeySize || len(digest) != 32 || number(version) < 0 || number(r.Version) <= number(version) {
		return false
	}
	return ed25519.Verify(key, []byte("ClassPower/windows-amd64/"+r.Version+"/"+r.SHA256), sig)
}
func savePackage(in io.Reader, dir, digest string) error {
	f, err := os.CreateTemp(dir, "update-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(in, 32<<20))
	closeErr := f.Close()
	if err != nil || closeErr != nil || n >= 32<<20 || hex.EncodeToString(h.Sum(nil)) != digest {
		return errors.New("integrity")
	}
	return os.Rename(f.Name(), filepath.Join(dir, "ClassPowerUpdate.exe"))
}
func stage(c http.Client, r Release, token string) string {
	if !verified(r, publicHex) {
		return "signature"
	}
	exe, err := os.Executable()
	if err != nil || !strings.EqualFold(filepath.Dir(exe), filepath.Join(os.Getenv("ProgramFiles"), "ClassPower")) {
		return "location"
	}
	c.Timeout = 90 * time.Second
	req, _ := http.NewRequest("GET", "https://"+serverAddr+":5443/agent/package", nil)
	req.Header.Set("X-Update-ID", token)
	resp, err := c.Do(req)
	if err != nil {
		return "download"
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "download"
	}
	if savePackage(resp.Body, filepath.Dir(exe), r.SHA256) != nil {
		return "integrity"
	}
	return "ready"
}
