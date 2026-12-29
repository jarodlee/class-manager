package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
)

func desktopToken(agent string) string {
	hash := sha256.Sum256([]byte("desktop:" + agent))
	return hex.EncodeToString(hash[:])
}

// Scope the two credentials to the pinned server and their respective endpoints.
type deviceTransport struct {
	base        http.RoundTripper
	host, token string
	desktop     bool
}

func (t deviceTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	path := req.URL.Path
	if req.URL.Scheme != "https" || req.URL.Host != t.host ||
		(t.desktop && path != "/agent/desktop") ||
		(!t.desktop && path != "/agent" && path != "/agent/package") {
		return nil, errors.New("unexpected device endpoint")
	}
	r := req.Clone(req.Context())
	r.Header.Set("X-ClassPower-Identity", t.token)
	return t.base.RoundTrip(r)
}
