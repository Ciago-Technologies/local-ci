package fingerprint

import (
	"encoding/json"
	"testing"
	"time"
)

func baseFP() *Fingerprint {
	return &Fingerprint{
		CapturedAt:    time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC),
		GitCommit:     "abc123",
		OS:            "linux",
		Arch:          "amd64",
		Timezone:      "UTC",
		Locale:        "en_US.UTF-8",
		Runtimes:      map[string]string{"go": "1.23.4", "node": "v20.11.0"},
		EnvNames:      []string{"PATH", "HOME", "CI"},
		CaseSensitive: BoolPtr(true),
		CPUCount:      4,
		MemoryMB:      8192,
		Lockfiles:     map[string]string{"go.sum": "deadbeef"},
		Tools:         map[string]string{"git": "2.43.0"},
	}
}

func TestHashStableAcrossVolatileFields(t *testing.T) {
	a := baseFP()
	b := baseFP()
	b.CapturedAt = b.CapturedAt.Add(48 * time.Hour)
	b.GitCommit = "differentcommit"
	b.CPUCount = 16
	b.MemoryMB = 65536
	b.EnvValues = map[string]string{"NODE_ENV": "production"}
	b.LockfilePackages = map[string]map[string]string{"go.sum": {"x": "1.0"}}
	ha, err := Hash(a)
	if err != nil {
		t.Fatal(err)
	}
	hb, err := Hash(b)
	if err != nil {
		t.Fatal(err)
	}
	if ha != hb {
		t.Errorf("hash changed with volatile fields:\n%s\n%s", ha, hb)
	}
}

func TestHashChangesWithEnvironment(t *testing.T) {
	a := baseFP()
	ha, _ := Hash(a)
	cases := map[string]func(*Fingerprint){
		"runtime version": func(fp *Fingerprint) { fp.Runtimes["go"] = "1.24.0" },
		"timezone":        func(fp *Fingerprint) { fp.Timezone = "Asia/Kolkata" },
		"env name added":  func(fp *Fingerprint) { fp.EnvNames = append(fp.EnvNames, "STRIPE_KEY") },
		"lockfile hash":   func(fp *Fingerprint) { fp.Lockfiles["go.sum"] = "cafebabe" },
		"os":              func(fp *Fingerprint) { fp.OS = "darwin" },
	}
	for name, mutate := range cases {
		b := baseFP()
		mutate(b)
		hb, err := Hash(b)
		if err != nil {
			t.Fatal(err)
		}
		if ha == hb {
			t.Errorf("%s: hash did not change", name)
		}
	}
}

func TestHashIgnoresEnvNameOrderAndJSONKeyOrder(t *testing.T) {
	a := baseFP()
	b := baseFP()
	b.EnvNames = []string{"CI", "PATH", "HOME"}
	ha, _ := Hash(a)
	hb, _ := Hash(b)
	if ha != hb {
		t.Errorf("env name order changed hash: %s vs %s", ha, hb)
	}

	// Same fingerprint, JSON written with keys in a different order.
	data := []byte(`{"tools":{"git":"2.43.0"},"os":"linux","arch":"amd64","timezone":"UTC","locale":"en_US.UTF-8","runtimes":{"node":"v20.11.0","go":"1.23.4"},"env_names":["HOME","CI","PATH"],"case_sensitive":true,"lockfiles":{"go.sum":"deadbeef"},"captured_at":"2027-01-01T00:00:00Z"}`)
	var c Fingerprint
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	hc, err := Hash(&c)
	if err != nil {
		t.Fatal(err)
	}
	if ha != hc {
		t.Errorf("JSON key order changed hash: %s vs %s", ha, hc)
	}
}

func TestHashNeverKeysOnEnvValues(t *testing.T) {
	a := baseFP()
	a.EnvValues = map[string]string{"NODE_ENV": "development"}
	b := baseFP()
	b.EnvValues = map[string]string{"NODE_ENV": "production"}
	ha, _ := Hash(a)
	hb, _ := Hash(b)
	if ha != hb {
		t.Error("hash must not depend on env var values (names only)")
	}
}
