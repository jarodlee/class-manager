package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// A SYSTEM task creates the credential with a protected DACL before writing any bytes.
// The interactive task can read only the separate desktop credential.
func createIdentity(path string) (string, error) {
	sddl, err := syscall.UTF16PtrFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)")
	if err != nil {
		return "", err
	}
	var sd uintptr
	proc := syscall.NewLazyDLL("advapi32.dll").NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	ok, _, e := proc.Call(uintptr(unsafe.Pointer(sddl)), 1, uintptr(unsafe.Pointer(&sd)), 0)
	if ok == 0 {
		return "", e
	}
	defer syscall.LocalFree(syscall.Handle(sd))
	var buf [32]byte
	if _, err = rand.Read(buf[:]); err != nil {
		return "", err
	}
	token := hex.EncodeToString(buf[:])
	sa := syscall.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_WRITE, 0, &sa, syscall.CREATE_NEW, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(h), path)
	_, err = f.WriteString(token)
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		os.Remove(path)
		return "", errors.New("cannot persist device identity")
	}
	return token, nil
}

func loadIdentity(desktop bool) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(exe)
	if !strings.EqualFold(dir, filepath.Join(os.Getenv("ProgramFiles"), "ClassPower")) {
		return "", errors.New("unexpected installation directory")
	}
	path := filepath.Join(dir, "device.key")
	public := filepath.Join(dir, "desktop.key")
	if desktop {
		path = public
	}
	b, err := os.ReadFile(path)
	token := string(b)
	if !desktop && os.IsNotExist(err) {
		token, err = createIdentity(path)
	}
	if err != nil {
		return "", err
	}
	if _, err = hex.DecodeString(token); err != nil || len(token) != 64 {
		return "", errors.New("invalid device identity")
	}
	if !desktop {
		proof := desktopToken(token)
		old, _ := os.ReadFile(public)
		if string(old) != proof {
			if err = os.WriteFile(public, []byte(proof), 0600); err != nil {
				return "", err
			}
		}
	}
	return token, nil
}
