package main

import (
	"crypto/sha256"
	"encoding/hex"
	"runtime"
	"syscall"
	"unsafe"
)

// Empty on installations that do not manage a machine-wide school TLS root.
var schoolRootSHA256 string

// Inspect LocalMachine\\ROOT, not the application's private CA bundle.
// Only Setup may enroll a fixed certificate. A missing root is never re-added by polling.
func schoolTrust() string {
	if schoolRootSHA256 == "" {
		return ""
	}
	name, _ := syscall.UTF16PtrFromString("ROOT")
	const systemW = 10
	const localMachineReadOnly = 0x20000 | 0x8000 | 0x4000
	store, err := syscall.CertOpenStore(systemW, 0, 0, localMachineReadOnly, uintptr(unsafe.Pointer(name)))
	runtime.KeepAlive(name)
	if err != nil {
		return "unavailable"
	}
	defer syscall.CertCloseStore(store, 0)
	var ctx *syscall.CertContext
	for {
		ctx, err = syscall.CertEnumCertificatesInStore(store, ctx)
		if err != nil || ctx == nil {
			return "missing"
		}
		digest := sha256.Sum256(unsafe.Slice(ctx.EncodedCert, int(ctx.Length)))
		if hex.EncodeToString(digest[:]) == schoolRootSHA256 {
			syscall.CertFreeCertificateContext(ctx)
			return "installed"
		}
	}
}
