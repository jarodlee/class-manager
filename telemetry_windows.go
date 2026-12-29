package main

import (
	"encoding/binary"
	"net"
	"syscall"
	"time"
	"unsafe"
)

func sampleNetwork() adapterSample {
	ip := net.ParseIP(serverAddr).To4()
	if ip == nil {
		return adapterSample{}
	}
	var row syscall.MibIfRow
	rc, _, _ := syscall.NewLazyDLL("iphlpapi.dll").NewProc("GetBestInterface").Call(
		uintptr(binary.LittleEndian.Uint32(ip)), uintptr(unsafe.Pointer(&row.Index)))
	if rc != 0 || syscall.GetIfEntry(&row) != nil {
		return adapterSample{}
	}
	return adapterSample{row.Index, row.LastChange, row.InOctets, row.OutOctets, time.Now()}
}
