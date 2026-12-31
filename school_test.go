package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

type mockSchool struct {
	presentRoot, deny, fail, readFail bool
	adds, writes                      int
	policies                          map[string]any
}

func (m *mockSchool) present(store string, der []byte) (bool, error) {
	if m.readFail {
		return false, errors.New("read")
	}
	if store == "Disallowed" {
		return m.deny, nil
	}
	return m.presentRoot, nil
}
func (m *mockSchool) enroll(der []byte) error {
	m.adds++
	if m.fail {
		return errors.New("write")
	}
	m.presentRoot = true
	return nil
}
func (m *mockSchool) read(path, name string) (any, bool, error) {
	v, ok := m.policies[path+"/"+name]
	return v, ok, nil
}
func (m *mockSchool) write(path, name string, v any) error {
	m.writes++
	m.policies[path+"/"+name] = v
	return nil
}

func schoolFixture(t *testing.T) (schoolMonitor, *mockSchool) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign, MaxPathLen: 1, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, c, c, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(der)
	bundle := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	root := fixedRoot(bundle, hex.EncodeToString(pin[:]))
	if root == nil || fixedRoot(bundle, "") != nil || fixedRoot(bundle, "invalid") != nil {
		t.Fatal("root pin")
	}
	return schoolMonitor{root: root, homepage: "https://school.test"}, &mockSchool{policies: map[string]any{}}
}
func TestHealthRepair(t *testing.T) {
	s, m := schoolFixture(t)
	now := time.Now()
	trust, r := s.check(m, now)
	if trust != "installed" || r["repair"] != "repaired" || m.adds != 1 || r["chrome"] != "set" || r["edge"] != "set" || r["firefox"] != "set" || r["firefoxHome"] != "set" {
		t.Fatal(trust, r)
	}
	writes := m.writes
	s.check(m, now.Add(time.Minute))
	if m.writes != writes || m.adds != 1 {
		t.Fatal("not idempotent")
	}
	m.presentRoot = false
	delete(m.policies, firefoxPath+"Certificates/ImportEnterpriseRoots")
	s.check(m, now.Add(2*time.Minute))
	if m.adds != 2 || m.writes != writes+1 {
		t.Fatal("missing repair")
	}
	m.presentRoot = false
	m.fail = true
	trust, r = s.check(m, now.Add(3*time.Minute))
	if trust != "missing" || r["repair"] != "failed" || r["firefox"] != "waiting" {
		t.Fatal(trust, r)
	}
	s.check(m, now.Add(4*time.Minute))
	if m.adds != 3 {
		t.Fatal("missing backoff")
	}
	m.fail = false
	s.check(m, now.Add(19*time.Minute))
	if m.adds != 4 || !m.presentRoot {
		t.Fatal("retry failed")
	}
}
func TestHealthRestrictions(t *testing.T) {
	s, m := schoolFixture(t)
	now := time.Now()
	m.deny = true
	if _, r := s.check(m, now); r["repair"] != "blocked" {
		t.Fatal(r)
	}
	m.deny = false
	m.readFail = true
	if _, r := s.check(m, now); r["repair"] != "error" {
		t.Fatal(r)
	}
	m.readFail = false
	if _, r := s.check(m, now.Add(2*time.Hour)); r["repair"] != "invalid" {
		t.Fatal(r)
	}
	m.policies[policyBase+"ClassPower/DisableTrustRepair"] = uint32(1)
	m.policies[policyBase+"ClassPower/DisableBrowserPolicy"] = uint32(1)
	before := m.writes
	if _, r := s.check(m, now); r["repair"] != "disabled" || r["chrome"] != "disabled" || m.writes != before || m.adds != 0 {
		t.Fatal(r)
	}
	s, m = schoolFixture(t)
	m.policies[firefoxPath+"Certificates/ImportEnterpriseRoots"] = uint32(0)
	m.policies[policyBase+`Google\Chrome/HomepageLocation`] = "https://other.test"
	_, r := s.check(m, now)
	if r["firefox"] != "conflict" || r["chrome"] != "conflict" || m.policies[policyBase+`Google\Chrome/HomepageLocation`] != "https://other.test" {
		t.Fatal(r)
	}
}
