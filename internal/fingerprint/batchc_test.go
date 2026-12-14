package fingerprint

import (
	"encoding/json"
	"testing"
)

func TestHashNilFingerprintErrors(t *testing.T) {
	if _, err := Hash(nil); err == nil {
		t.Error("Hash(nil) should error, not hash \"null\"")
	}
	if _, err := CanonicalJSON(nil); err == nil {
		t.Error("CanonicalJSON(nil) should error")
	}
	if got := ShortHash(nil); got != "" {
		t.Errorf("ShortHash(nil) = %q, want empty", got)
	}
}

func TestHashNilAndEmptySlicesEquivalent(t *testing.T) {
	a := baseFP()
	a.EnvNames = nil
	b := baseFP()
	b.EnvNames = []string{}
	ha, err := Hash(a)
	if err != nil {
		t.Fatal(err)
	}
	hb, err := Hash(b)
	if err != nil {
		t.Fatal(err)
	}
	if ha != hb {
		t.Errorf("null env_names must hash like []: %s vs %s", ha, hb)
	}
	// A fingerprint JSON with env_names absent entirely.
	data := []byte(`{"os":"linux","arch":"amd64","timezone":"UTC","case_sensitive":true,"captured_at":"2026-12-02T10:00:00Z"}`)
	var c Fingerprint
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	hc, err := Hash(&c)
	if err != nil {
		t.Fatal(err)
	}
	d := &Fingerprint{OS: "linux", Arch: "amd64", Timezone: "UTC", CaseSensitive: BoolPtr(true), EnvNames: []string{}}
	hd, _ := Hash(d)
	if hc != hd {
		t.Errorf("missing env_names must hash like []: %s vs %s", hc, hd)
	}
}

func TestHashDedupesEnvNames(t *testing.T) {
	a := baseFP()
	a.EnvNames = []string{"PATH", "PATH", "CI", "HOME", "CI"}
	b := baseFP() // PATH, HOME, CI
	ha, _ := Hash(a)
	hb, _ := Hash(b)
	if ha != hb {
		t.Errorf("duplicate env names changed the hash: %s vs %s", ha, hb)
	}
}

func TestResolveTimezone(t *testing.T) {
	t.Setenv("TZ", "Asia/Kolkata")
	if got := resolveTimezone(); got != "Asia/Kolkata" {
		t.Errorf("TZ env: got %q", got)
	}
	t.Setenv("TZ", ":Europe/Paris")
	if got := resolveTimezone(); got != "Europe/Paris" {
		t.Errorf("TZ with leading colon: got %q", got)
	}
	t.Setenv("TZ", "Local")
	if got := resolveTimezone(); got == "Local" || got == "" {
		t.Errorf("TZ=Local must fall through to a real zone, got %q", got)
	}
	t.Setenv("TZ", "Not/AZone")
	if got := resolveTimezone(); got == "Not/AZone" || got == "Local" || got == "" {
		t.Errorf("invalid TZ must fall through, got %q", got)
	}
}

func TestTimezoneHelpers(t *testing.T) {
	if got := zoneFromZoneinfoPath("/usr/share/zoneinfo/Asia/Kolkata"); got != "Asia/Kolkata" {
		t.Errorf("zoneinfo path: %q", got)
	}
	if got := zoneFromZoneinfoPath("../usr/share/zoneinfo/UTC"); got != "UTC" {
		t.Errorf("relative zoneinfo path: %q", got)
	}
	if got := zoneFromZoneinfoPath("/etc/localtime"); got != "" {
		t.Errorf("non-zoneinfo path: %q", got)
	}
	for sec, want := range map[int]string{
		0: "UTC", 19800: "UTC+05:30", -14400: "UTC-04:00", 3600: "UTC+01:00",
	} {
		if got := formatUTCOffset(sec); got != want {
			t.Errorf("formatUTCOffset(%d) = %q, want %q", sec, got, want)
		}
	}
}

func TestCaptureTimezoneNeverLocal(t *testing.T) {
	t.Setenv("TZ", "")
	fp, err := Capture(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if fp.Timezone == "Local" || fp.Timezone == "" {
		t.Errorf("captured timezone = %q, want a real zone name", fp.Timezone)
	}
}
