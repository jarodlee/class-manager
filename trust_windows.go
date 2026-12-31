package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"runtime"
	"syscall"
	"unsafe"
)

type windowsSchool struct{}

const (
	systemW              = 10
	localMachineExisting = 0x20000 | 0x4000
	readOnlyStore        = 0x8000
)

func (windowsSchool) present(storeName string, der []byte) (bool, error) {
	name := wp(storeName)
	store, err := syscall.CertOpenStore(systemW, 0, 0, localMachineExisting|readOnlyStore, uintptr(unsafe.Pointer(name)))
	runtime.KeepAlive(name)
	if err != nil {
		if storeName == "Disallowed" && err == syscall.ERROR_FILE_NOT_FOUND {
			return false, nil
		}
		return false, err
	}
	defer syscall.CertCloseStore(store, 0)
	var ctx *syscall.CertContext
	for {
		ctx, err = syscall.CertEnumCertificatesInStore(store, ctx)
		if err == syscall.Errno(0x80092004) || err == syscall.Errno(18) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if ctx == nil {
			return false, errors.New("enumeration stopped")
		}
		if bytes.Equal(unsafe.Slice(ctx.EncodedCert, int(ctx.Length)), der) {
			syscall.CertFreeCertificateContext(ctx)
			return true, nil
		}
	}
}

var addRoot = syscall.NewLazyDLL("crypt32.dll").NewProc("CertAddEncodedCertificateToStore")

func (windowsSchool) enroll(der []byte) error {
	name := wp("ROOT")
	store, err := syscall.CertOpenStore(systemW, 0, 0, localMachineExisting, uintptr(unsafe.Pointer(name)))
	runtime.KeepAlive(name)
	if err != nil {
		return err
	}
	defer syscall.CertCloseStore(store, 0)
	const x509Encoding, addNew = 1, 1
	ok, _, e := addRoot.Call(uintptr(store), x509Encoding, uintptr(unsafe.Pointer(&der[0])), uintptr(len(der)), addNew, 0)
	if ok == 0 {
		return e
	}
	return nil
}

func (windowsSchool) read(path, name string) (any, bool, error) {
	var key syscall.Handle
	err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, wp(path), 0, syscall.KEY_QUERY_VALUE, &key)
	if err == syscall.ERROR_FILE_NOT_FOUND {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer syscall.RegCloseKey(key)
	var typ uint32
	var data [2048]uint16
	n := uint32(unsafe.Sizeof(data))
	err = syscall.RegQueryValueEx(key, wp(name), nil, &typ, (*byte)(unsafe.Pointer(&data[0])), &n)
	if err == syscall.ERROR_FILE_NOT_FOUND {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if typ == syscall.REG_DWORD && n == 4 {
		return uint32(data[0]) | uint32(data[1])<<16, true, nil
	}
	if typ == syscall.REG_SZ && n%2 == 0 {
		return syscall.UTF16ToString(data[:n/2]), true, nil
	}
	return nil, true, errors.New("unexpected policy type")
}

var advSchool = syscall.NewLazyDLL("advapi32.dll")
var createPolicy = advSchool.NewProc("RegCreateKeyExW")
var setPolicy = advSchool.NewProc("RegSetValueExW")

func (m windowsSchool) write(path, name string, value any) error {
	var key syscall.Handle
	rc, _, _ := createPolicy.Call(syscall.HKEY_LOCAL_MACHINE, uintptr(unsafe.Pointer(wp(path))), 0, 0, 0,
		syscall.KEY_SET_VALUE, 0, uintptr(unsafe.Pointer(&key)), 0)
	if rc != 0 {
		return syscall.Errno(rc)
	}
	defer syscall.RegCloseKey(key)
	if _, found, err := m.read(path, name); err != nil || found {
		return errors.New("policy changed")
	}
	typ := uintptr(syscall.REG_DWORD)
	buf := make([]byte, 4)
	switch v := value.(type) {
	case uint32:
		binary.LittleEndian.PutUint32(buf, v)
	case string:
		typ = syscall.REG_SZ
		chars, err := syscall.UTF16FromString(v)
		if err != nil {
			return err
		}
		buf = unsafe.Slice((*byte)(unsafe.Pointer(&chars[0])), len(chars)*2)
	default:
		return errors.New("invalid policy type")
	}
	rc, _, _ = setPolicy.Call(uintptr(key), uintptr(unsafe.Pointer(wp(name))), 0, typ, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if rc != 0 {
		return syscall.Errno(rc)
	}
	return nil
}
