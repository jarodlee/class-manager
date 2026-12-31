package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"time"
)

// Both settings are build inputs, never instructions supplied by a heartbeat.
var schoolRootSHA256, schoolHomepage string

type schoolMachine interface {
	present(store string, der []byte) (bool, error)
	enroll(der []byte) error
	read(path, name string) (any, bool, error)
	write(path, name string, value any) error
}

func fixedRoot(bundle []byte, pin string) *x509.Certificate {
	for len(bundle) > 0 {
		b, rest := pem.Decode(bundle)
		if b == nil {
			break
		}
		bundle = rest
		sum := sha256.Sum256(b.Bytes)
		if b.Type != "CERTIFICATE" || hex.EncodeToString(sum[:]) != pin {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil || !c.IsCA || !c.BasicConstraintsValid || c.KeyUsage&x509.KeyUsageCertSign == 0 ||
			c.MaxPathLen < 0 || c.MaxPathLen > 1 || len(c.ExtKeyUsage) != 1 ||
			c.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || len(c.UnknownExtKeyUsage) != 0 ||
			len(c.UnhandledCriticalExtensions) != 0 || c.CheckSignatureFrom(c) != nil {
			return nil
		}
		return c
	}
	return nil
}

const policyBase = `SOFTWARE\Policies\`
const firefoxPath = policyBase + `Mozilla\Firefox\`

type setting struct {
	name  string
	value any
}

func disabled(m schoolMachine, flag string) bool {
	v, found, err := m.read(policyBase+"ClassPower", flag)
	return err != nil || (found && v != uint32(0))
}

// Refuse the entire group on an existing conflicting policy. Only fill absent
// values, without editing browser profile files or forcing a browser restart.
func policy(m schoolMachine, path string, settings ...setting) string {
	var missing []setting
	for _, s := range settings {
		v, ok, err := m.read(path, s.name)
		if err != nil {
			return "error"
		}
		if ok && v != s.value {
			return "conflict"
		}
		if !ok {
			missing = append(missing, s)
		}
	}
	for _, s := range missing {
		if m.write(path, s.name, s.value) != nil {
			return "error"
		}
		if v, ok, err := m.read(path, s.name); err != nil || !ok || v != s.value {
			return "error"
		}
	}
	return "set"
}

type schoolMonitor struct {
	root     *x509.Certificate
	homepage string
	retry    time.Time
}

func (s *schoolMonitor) trust(m schoolMachine, now time.Time) (string, string) {
	c := s.root
	if c == nil || now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
		return "unavailable", "invalid"
	}
	denied, err := m.present("Disallowed", c.Raw)
	if err != nil {
		return "unavailable", "error"
	}
	if denied {
		return "unavailable", "blocked"
	}
	ok, err := m.present("ROOT", c.Raw)
	if err != nil {
		return "unavailable", "error"
	}
	if ok {
		s.retry = time.Time{}
		return "installed", "ok"
	}
	if disabled(m, "DisableTrustRepair") {
		return "missing", "disabled"
	}
	if now.Before(s.retry) {
		return "missing", "failed"
	}
	s.retry = now.Add(15 * time.Minute)
	// Re-read even on an insertion error: another administrator may have
	// added the exact certificate between inspection and insertion.
	addErr := m.enroll(c.Raw)
	ok, err = m.present("ROOT", c.Raw)
	if err != nil {
		return "unavailable", "error"
	}
	if !ok {
		return "missing", "failed"
	}
	s.retry = time.Time{}
	if addErr != nil {
		return "installed", "ok"
	}
	return "installed", "repaired"
}

func (s *schoolMonitor) check(m schoolMachine, now time.Time) (string, map[string]any) {
	trust, result := s.trust(m, now)
	r := map[string]any{"cycle": now.Unix(), "repair": result}
	if disabled(m, "DisableBrowserPolicy") {
		for _, k := range []string{"firefox", "firefoxHome", "chrome", "edge"} {
			r[k] = "disabled"
		}
		return trust, r
	}
	if trust == "installed" {
		r["firefox"] = policy(m, firefoxPath+"Certificates", setting{"ImportEnterpriseRoots", uint32(1)})
	} else {
		r["firefox"] = "waiting"
	}
	if s.homepage != "" {
		for key, path := range map[string]string{"chrome": `Google\Chrome`, "edge": `Microsoft\Edge`} {
			r[key] = policy(m, policyBase+path, setting{"HomepageLocation", s.homepage},
				setting{"HomepageIsNewTabPage", uint32(0)}, setting{"ShowHomeButton", uint32(1)})
		}
		r["firefoxHome"] = policy(m, firefoxPath+"Homepage", setting{"URL", s.homepage}, setting{"Locked", uint32(1)})
	}
	return trust, r
}
