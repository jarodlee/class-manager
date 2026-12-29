package main

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptrace"
	"time"
)

// Use the address of the actual desktop connection, including behind NAT.
// Do not guess by enumerating VPN, virtual or disconnected adapters.
func desktopPoll(c http.Client, url string, body []byte) (*http.Response, string, error) {
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	var addr string
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if local, ok := info.Conn.LocalAddr().(*net.TCPAddr); ok && local.IP.To4() != nil {
			addr = local.IP.String()
		}
	}}
	resp, err := c.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
	return resp, addr, err
}

// Only retry the original in-memory report. Never rerun a screenshot or ignore a rejection.
func uploadSnapshot(c http.Client, url string, body []byte) bool {
	c.Timeout = 10 * time.Second
	for attempt := 0; attempt < 2; attempt++ {
		if attempt != 0 {
			time.Sleep(400 * time.Millisecond)
		}
		resp, err := c.Post(url, "application/json", bytes.NewReader(body))
		if err != nil {
			if resp != nil {
				return false
			}
			continue
		}
		resp.Body.Close()
		switch resp.StatusCode {
		case 200:
			return true
		case 502, 503, 504:
			continue
		default:
			return false
		}
	}
	return false
}
