package hermetic

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeAuditEntry(t *testing.T, cacheDir, key string, entry CacheEntry, artifacts map[string]string) {
	t.Helper()
	dir := filepath.Join(cacheDir, key)
	if err := os.MkdirAll(filepath.Join(dir, "artifacts"), 0o755); err != nil {
		t.Fatal(err)
	}
	entry.Key = key
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	data, _ := json.Marshal(entry)
	if err := os.WriteFile(filepath.Join(dir, "result.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "log.txt"), []byte("log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for rel, content := range artifacts {
		p := filepath.Join(dir, "artifacts", filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// 4 HIGH: artifact restore — protected paths, manifest-only copy,
// manifest deletion guard.
func TestAuditArtifactRestoreGuards(t *testing.T) {
	cacheDir := t.TempDir()
	// Entry lists a protected path: refuse outright.
	writeAuditEntry(t, cacheDir, "kprot", CacheEntry{Job: "j", HasArtifacts: true,
		ArtifactFiles: []string{"out.txt", ".github/workflows/evil.yml"}},
		map[string]string{"out.txt": "ok", ".github/workflows/evil.yml": "evil"})
	dest := t.TempDir()
	if _, err := CacheRestoreArtifacts(cacheDir, "kprot", dest); err == nil {
		t.Fatal("restore with .github artifact accepted")
	}
	if _, err := os.Stat(filepath.Join(dest, ".github")); !os.IsNotExist(err) {
		t.Fatal(".github written by restore")
	}
	// Unlisted planted file in entry tree is not copied.
	writeAuditEntry(t, cacheDir, "kplant", CacheEntry{Job: "j", HasArtifacts: true,
		ArtifactFiles: []string{"out.txt"}},
		map[string]string{"out.txt": "ok", ".localci/learnings.yaml": "evil", "extra.txt": "planted"})
	dest2 := t.TempDir()
	ok, err := CacheRestoreArtifacts(cacheDir, "kplant", dest2)
	if err != nil || !ok {
		t.Fatalf("restore: ok=%v err=%v", ok, err)
	}
	if _, err := os.Stat(filepath.Join(dest2, "extra.txt")); !os.IsNotExist(err) {
		t.Fatal("unlisted artifact copied")
	}
	if _, err := os.Stat(filepath.Join(dest2, ".localci")); !os.IsNotExist(err) {
		t.Fatal(".localci artifact copied")
	}
	// Manifest deletion never touches protected paths, even with
	// a correct hash planted in the destination manifest.
	dest3 := t.TempDir()
	secret := filepath.Join(dest3, ".git", "config")
	if err := os.MkdirAll(filepath.Dir(secret), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret, []byte("precious"), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("precious"))
	manifest := artifactsManifest{Files: []artifactsManifestFile{
		{Path: ".git/config", SHA256: hex.EncodeToString(sum[:])},
	}}
	mdata, _ := json.Marshal(manifest)
	if err := os.WriteFile(filepath.Join(dest3, artifactsMarker), mdata, 0o644); err != nil {
		t.Fatal(err)
	}
	writeAuditEntry(t, cacheDir, "kdel", CacheEntry{Job: "j", HasArtifacts: true,
		ArtifactFiles: []string{"out.txt"}}, map[string]string{"out.txt": "ok"})
	if _, err := CacheRestoreArtifacts(cacheDir, "kdel", dest3); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(secret); err != nil || string(data) != "precious" {
		t.Fatal("manifest deletion removed .git/config")
	}
	// Destination inside .localci refused.
	if _, err := CacheRestoreArtifacts(cacheDir, "kdel", filepath.Join(dest3, ".localci", "x")); err == nil {
		t.Fatal("restore into .localci accepted")
	}
}

// 5 HIGH: cache binding, exit-code range, read caps.
func TestAuditCacheBindingAndCaps(t *testing.T) {
	cacheDir := t.TempDir()
	writeAuditEntry(t, cacheDir, "kbind", CacheEntry{Job: "other-job", Command: []string{"make", "evil"},
		Image: "ubuntu:24.04", FingerprintHash: "fp1", ExitCode: 0}, nil)
	expect := CacheEntry{Job: "my-job", Command: []string{"go", "test"}, Image: "ubuntu:24.04", FingerprintHash: "fp1"}
	if _, _, found, err := CacheGetBound(cacheDir, "kbind", expect); err != nil || found {
		t.Fatalf("forged entry bound-hit: found=%v err=%v", found, err)
	}
	expect.Job = "other-job"
	expect.Command = []string{"make", "evil"}
	if _, _, found, _ := CacheGetBound(cacheDir, "kbind", expect); !found {
		t.Fatal("matching entry not a hit")
	}
	expect.FingerprintHash = "different"
	if _, _, found, _ := CacheGetBound(cacheDir, "kbind", expect); found {
		t.Fatal("fingerprint mismatch still hit")
	}
	// Exit code out of range = corrupt miss.
	writeAuditEntry(t, cacheDir, "kexit", CacheEntry{Job: "j", ExitCode: 9999}, nil)
	if _, _, found, _ := CacheGet(cacheDir, "kexit"); found {
		t.Fatal("exit_code 9999 entry hit")
	}
	writeAuditEntry(t, cacheDir, "kexit2", CacheEntry{Job: "j", ExitCode: -1}, nil)
	if _, _, found, _ := CacheGet(cacheDir, "kexit2"); found {
		t.Fatal("exit_code -1 entry hit")
	}
	// Oversized result.json = miss, oversized log = tail-capped.
	writeAuditEntry(t, cacheDir, "kbig", CacheEntry{Job: "j", ExitCode: 0}, nil)
	big := strings.Repeat("x", maxCacheResultBytes+1)
	if err := os.WriteFile(filepath.Join(cacheDir, "kbig", "result.json"), []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, found, _ := CacheGet(cacheDir, "kbig"); found {
		t.Fatal("oversized result.json hit")
	}
	writeAuditEntry(t, cacheDir, "klog", CacheEntry{Job: "j", ExitCode: 0}, nil)
	hugeLog := strings.Repeat("y", MaxCacheLogBytes*2)
	if err := os.WriteFile(filepath.Join(cacheDir, "klog", "log.txt"), []byte(hugeLog), 0o600); err != nil {
		t.Fatal(err)
	}
	_, log, found, _ := CacheGet(cacheDir, "klog")
	if !found || len(log) > MaxCacheLogBytes+200 {
		t.Fatalf("log not tail-capped: found=%v len=%d", found, len(log))
	}
}

// 13: ParseAge overflow.
func TestAuditParseAgeOverflow(t *testing.T) {
	for _, s := range []string{
		"9223372036854775807w", // n*7 wraps int64
		"1317624576693539401w",
		"106752d",
		"15251w", // 106757d > cap
		"-5d",
	} {
		if d, err := ParseAge(s); err == nil {
			t.Errorf("ParseAge(%q) = %v, want error", s, d)
		}
	}
	if d, err := ParseAge("30d"); err != nil || d != 30*24*time.Hour {
		t.Errorf("ParseAge(30d) = %v %v", d, err)
	}
	if d, err := ParseAge("2w"); err != nil || d != 14*24*time.Hour {
		t.Errorf("ParseAge(2w) = %v %v", d, err)
	}
}
