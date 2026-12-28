package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPackage(t *testing.T) {
	data, e := os.ReadFile("release.json")
	if e != nil {
		t.Fatal(e)
	}
	var r Release
	if e = json.Unmarshal(data, &r); e != nil {
		t.Fatal(e)
	}
	prev := version
	defer func() { version = prev }()
	if verified(r, publicHex) {
		t.Fatal("same version")
	}
	version = "2.0.0"
	if verified(r, publicHex) {
		t.Fatal("downgrade")
	}
	version = "1.1.99"
	if !verified(r, publicHex) {
		t.Fatal("valid release rejected")
	}
	bad := r
	bad.Version = "9.9.9"
	if verified(bad, publicHex) {
		t.Fatal("tampered manifest")
	}
	dir := t.TempDir()
	if savePackage(strings.NewReader("bad"), dir, r.SHA256) == nil {
		t.Fatal("tamper")
	}
	if _, err := os.Stat(filepath.Join(dir, "ClassPowerUpdate.exe")); !os.IsNotExist(err) {
		t.Fatal("unexpected staged file")
	}
	in, e := os.Open("ClassPowerSetup.exe")
	if e != nil {
		t.Fatal(e)
	}
	defer in.Close()
	if e = savePackage(in, dir, r.SHA256); e != nil {
		t.Fatal(e)
	}
}
