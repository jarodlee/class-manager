package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestDesktopAddress(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer s.Close()
	resp, ip, err := desktopPoll(*s.Client(), s.URL, []byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ip != "127.0.0.1" {
		t.Fatal(ip)
	}
}
func TestSameReportOnly(t *testing.T) {
	for _, tc := range []struct {
		status, want int
		ok           bool
	}{{200, 1, true}, {503, 2, true}, {403, 1, false}, {409, 1, false}, {400, 1, false}} {
		hits := 0
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits++
			b, _ := io.ReadAll(r.Body)
			if string(b) != "fixed report" {
				t.Error("different report")
			}
			if hits == 1 {
				w.WriteHeader(tc.status)
			}
		}))
		c := *s.Client()
		c.Timeout = 5 * time.Second
		ok := uploadSnapshot(c, s.URL, []byte("fixed report"))
		s.Close()
		if hits != tc.want || ok != tc.ok || c.Timeout != 5*time.Second {
			t.Fatalf("status %d: %d %v", tc.status, hits, ok)
		}
	}
}
