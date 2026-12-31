package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"fmt"

	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

//go:embed cert.pem
var cert []byte

func main() {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		panic("bad certificate")
	}
	c := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	interactive := len(os.Args) == 2 && os.Args[1] == "/desktop"
	token, err := loadIdentity(interactive)
	if err != nil {
		return
	}
	c.Transport = deviceTransport{base: c.Transport, host: serverAddr + ":5443", token: token, desktop: interactive}
	if interactive {
		desktop(c)
		return
	}
	tick := syscall.NewLazyDLL("kernel32.dll").NewProc("GetTickCount64")
	// A fresh, versioned marker lets Setup verify actual startup without relying on localized task output.
	if path, err := os.Executable(); err == nil {
		dir := filepath.Dir(path)
		if strings.EqualFold(dir, filepath.Join(os.Getenv("ProgramFiles"), "ClassPower")) {
			_ = os.WriteFile(filepath.Join(dir, "started-"+version+".txt"), []byte(version), 0600)
		}
	}
	var ack, result string
	var previous adapterSample
	var trust string
	var policyReport map[string]any
	var monitor *schoolMonitor
	if schoolRootSHA256 != "" {
		if path, err := os.Executable(); err == nil && strings.EqualFold(path, filepath.Join(os.Getenv("ProgramFiles"), "ClassPower", "ClassPower.exe")) {
			monitor = &schoolMonitor{root: fixedRoot(cert, schoolRootSHA256), homepage: schoolHomepage}
		}
	}
	var trustCheck time.Time
	for ; ; time.Sleep(8 * time.Second) {
		macs := macList()
		lo, hi, _ := tick.Call()
		ms := uint64(lo)
		if runtime.GOARCH == "386" {
			ms |= uint64(hi) << 32
		}
		if monitor != nil && time.Now().After(trustCheck) {
			trust, policyReport = monitor.check(windowsSchool{}, time.Now())
			trustCheck = time.Now().Add(time.Minute)
		}
		current := sampleNetwork()
		rates := current.rates(previous)
		previous = current
		b, _ := json.Marshal(map[string]any{"schoolTrust": trust, "schoolPolicy": policyReport, "rates": rates, "version": version, "macs": macs, "uptime": ms / 1000, "ack": ack, "result": result})
		resp, err := c.Post("https://"+serverAddr+":5443/agent", "application/json", bytes.NewReader(b))
		if err != nil {
			continue
		}
		var reply struct {
			Action, ID, Mac string
			Release         Release
		}
		err = json.NewDecoder(resp.Body).Decode(&reply)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || reply.ID == "" || reply.ID == ack {
			continue
		}
		ok := false
		for _, m := range macs {
			if m == reply.Mac {
				ok = true
			}
		}
		if !ok {
			continue
		}
		if reply.Action == "desktop" {
			task := exec.Command(os.Getenv("SystemRoot")+`\System32\schtasks.exe`, "/Run", "/TN", "ClassPower-Desktop")
			task.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
			_ = task.Run()
			continue
		}
		if reply.Action == "update" {
			ack = reply.ID
			result = stage(c, reply.Release, ack)
			if result == "ready" {
				task := exec.Command(os.Getenv("SystemRoot")+`\System32\schtasks.exe`, "/Run", "/TN", "ClassPower-Update")
				task.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
				if task.Run() != nil {
					result = "launch"
				} else {
					result = "installing"
				}
			}
			continue
		}
		flag := map[string]string{"restart": "/r", "shutdown": "/s"}[reply.Action]
		if flag == "" {
			continue
		}
		ack = reply.ID
		cmd := exec.Command(os.Getenv("SystemRoot")+`\System32\shutdown.exe`, flag, "/t", "0")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		result = "accepted"
		if err := cmd.Run(); err != nil {
			result = fmt.Sprint(err)
		}
	}
}
