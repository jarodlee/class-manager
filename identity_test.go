package main

import (
	"net/http"
	"strings"
	"testing"
)

type mockTransport struct{ seen string }

func (m *mockTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	m.seen = r.Header.Get("X-ClassPower-Identity")
	return &http.Response{StatusCode: 200}, nil
}
func TestScope(t *testing.T) {
	key := strings.Repeat("a", 64)
	for _, desktop := range []bool{false, true} {
		credential := key
		if desktop {
			credential = desktopToken(key)
			if len(credential) != 64 || credential == key {
				t.Fatal("desktop identity")
			}
		}
		base := &mockTransport{}
		tr := deviceTransport{base, "example.org:5443", credential, desktop}
		for dest, ok := range map[string]bool{
			"https://example.org:5443/agent":         !desktop,
			"https://example.org:5443/agent/package": !desktop,
			"https://example.org:5443/agent/desktop": desktop,
			"http://example.org:5443/agent":          false,
			"https://other.example.org:5443/agent":   false,
			"https://example.org:5443/":              false} {
			base.seen = ""
			req, _ := http.NewRequest("POST", dest, nil)
			_, e := tr.RoundTrip(req)
			if (e == nil) != ok || (base.seen == credential) != ok || req.Header.Get("X-ClassPower-Identity") != "" {
				t.Fatal(dest)
			}
		}
	}
}
