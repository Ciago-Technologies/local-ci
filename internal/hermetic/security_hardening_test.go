package hermetic

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ciago-Technologies/local-ci/internal/container"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Finding 2: .localci symlink escape in state writers.
func TestLocalciSymlinkEscapeRefused(t *testing.T) {
	repo := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(repo, ".localci")); err != nil {
		t.Skip("symlinks unavailable")
	}
	if err := AppendHistory(repo, RunRecord{Job: "x"}); err == nil {
		t.Error("history append followed .localci symlink")
	}
	if err := SaveQuarantine(repo, []QuarantineEntry{{Name: "TestX", Kind: "test"}}); err == nil {
		t.Error("quarantine save followed .localci symlink")
	}
	if _, _, err := LoadQuarantineDetailed(repo); err == nil {
		t.Error("quarantine load followed .localci symlink")
	}
	cacheDir := filepath.Join(repo, ".localci", "cache")
	entry := CacheEntry{Key: "abc123", Job: "test", CreatedAt: time.Now()}
	if err := CachePut(cacheDir, entry, "log", ""); err == nil {
		t.Error("cache put followed .localci symlink")
	}
	if _, err := CachePrune(cacheDir, 0, time.Now()); err == nil {
		t.Error("cache prune followed .localci symlink")
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Errorf("state written outside repo: %v", entries)
	}
	// History file perms are owner-only in the normal path.
	repo2 := t.TempDir()
	if err := AppendHistory(repo2, RunRecord{Job: "x"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(HistoryPath(repo2))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("history perms = %o, want 600", info.Mode().Perm())
	}
}

// Finding 3: artifact restore manifest trust.
func TestArtifactRestoreManifestTrust(t *testing.T) {
	cacheDir := t.TempDir()
	art := t.TempDir()
	writeFile(t, filepath.Join(art, "out.txt"), "built")
	entry := CacheEntry{Key: "k1", Job: "build", CreatedAt: time.Now()}
	if err := CachePut(cacheDir, entry, "log", art); err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	// Planted manifest naming a victim file (legacy + forged hash).
	writeFile(t, filepath.Join(dest, "victim.txt"), "precious")
	writeFile(t, filepath.Join(dest, ".localci-artifacts-manifest.json"),
		`{"files":[{"path":"victim.txt","sha256":"0000"}]}`)
	if ok, err := CacheRestoreArtifacts(cacheDir, "k1", dest); err != nil || !ok {
		t.Fatalf("restore ok=%v err=%v", ok, err)
	}
	if data, err := os.ReadFile(filepath.Join(dest, "victim.txt")); err != nil || string(data) != "precious" {
		t.Fatalf("planted manifest deleted victim: %q %v", data, err)
	}
	// Second restore of an entry without out.txt removes the
	// provably-restored out.txt, but keeps an edited copy.
	art2 := t.TempDir()
	writeFile(t, filepath.Join(art2, "other.txt"), "other")
	if err := CachePut(cacheDir, CacheEntry{Key: "k2", Job: "build", CreatedAt: time.Now()}, "log", art2); err != nil {
		t.Fatal(err)
	}
	if ok, err := CacheRestoreArtifacts(cacheDir, "k2", dest); err != nil || !ok {
		t.Fatalf("restore2 ok=%v err=%v", ok, err)
	}
	if _, err := os.Stat(filepath.Join(dest, "out.txt")); !os.IsNotExist(err) {
		t.Error("provably-restored stale artifact not removed")
	}
	// Edited restored file is kept.
	writeFile(t, filepath.Join(dest, "other.txt"), "user edited")
	if ok, err := CacheRestoreArtifacts(cacheDir, "k1", dest); err != nil || !ok {
		t.Fatalf("restore3 ok=%v err=%v", ok, err)
	}
	if data, _ := os.ReadFile(filepath.Join(dest, "other.txt")); string(data) != "user edited" {
		t.Errorf("edited restored file deleted/overwritten: %q", data)
	}
	// Symlinked dest root, symlinked marker, .git dest refused.
	linkDest := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dest, linkDest); err == nil {
		if _, err := CacheRestoreArtifacts(cacheDir, "k1", linkDest); err == nil {
			t.Error("restore into symlinked dest allowed")
		}
	}
	dest2 := t.TempDir()
	if err := os.Symlink(filepath.Join(dest, "victim.txt"), filepath.Join(dest2, ".localci-artifacts-manifest.json")); err == nil {
		if _, err := CacheRestoreArtifacts(cacheDir, "k1", dest2); err == nil {
			t.Error("restore with symlinked marker allowed")
		}
	}
	gitDest := filepath.Join(t.TempDir(), ".git", "hooks")
	if _, err := CacheRestoreArtifacts(cacheDir, "k1", gitDest); err == nil {
		t.Error("restore into .git allowed")
	}
	ghDest := filepath.Join(t.TempDir(), ".github", "workflows")
	if _, err := CacheRestoreArtifacts(cacheDir, "k1", ghDest); err == nil {
		t.Error("restore into .github allowed")
	}
}

// Finding 8: J2 artifacts signed + project_id pinned.
func TestJ2ArtifactsSignedAndProjectPinned(t *testing.T) {
	dir := t.TempDir()
	priv := filepath.Join(dir, "k.key")
	pub := filepath.Join(dir, "k.pub")
	t.Setenv("LOCALCI_CACHE_SIGNING_KEY_FILE", priv)
	t.Setenv("LOCALCI_CACHE_VERIFY_KEY_FILE", pub)
	if _, _, _, err := GenerateCacheKeypair(); err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(dir, "cache")
	art := t.TempDir()
	writeFile(t, filepath.Join(art, "out.txt"), "built")
	entry := CacheEntry{Key: "art1", Job: "build", FingerprintHash: "fp", CreatedAt: time.Now()}
	if err := CachePut(cacheDir, entry, "log", art); err != nil {
		t.Fatal(err)
	}
	if _, _, found, err := CacheGet(cacheDir, "art1"); err != nil || !found {
		t.Fatalf("signed artifact entry found=%v err=%v", found, err)
	}
	// Tamper artifact -> miss + evict.
	writeFile(t, filepath.Join(cacheDir, "art1", "artifacts", "out.txt"), "evil")
	if _, _, found, _ := CacheGet(cacheDir, "art1"); found {
		t.Fatal("tampered artifact verified")
	}
	// Remove artifacts dir -> miss (marker distinguishes).
	if err := CachePut(cacheDir, entry, "log", art); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(cacheDir, "art1", "artifacts")); err != nil {
		t.Fatal(err)
	}
	if _, _, found, _ := CacheGet(cacheDir, "art1"); found {
		t.Fatal("artifacts-removed entry verified")
	}
	// Forge project_id in signature.json -> miss.
	if err := CachePut(cacheDir, entry, "log", art); err != nil {
		t.Fatal(err)
	}
	sigPath := filepath.Join(cacheDir, "art1", "signature.json")
	data, err := os.ReadFile(sigPath)
	if err != nil {
		t.Fatal(err)
	}
	forged := strings.Replace(string(data), `"project_id": "local"`, `"project_id": "89700074"`, 1)
	if forged == string(data) {
		t.Fatalf("signature.json shape unexpected: %s", data)
	}
	if err := os.WriteFile(sigPath, []byte(forged), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, found, _ := CacheGet(cacheDir, "art1"); found {
		t.Fatal("forged project_id verified")
	}
	// Keygen refuses overwrite even via pre-planted pub file.
	dir2 := t.TempDir()
	t.Setenv("LOCALCI_CACHE_SIGNING_KEY_FILE", filepath.Join(dir2, "k.key"))
	t.Setenv("LOCALCI_CACHE_VERIFY_KEY_FILE", filepath.Join(dir2, "k.pub"))
	writeFile(t, filepath.Join(dir2, "k.pub"), "planted")
	if _, _, _, err := GenerateCacheKeypair(); err == nil {
		t.Fatal("keygen overwrote planted pub key")
	}
	if _, err := os.Stat(filepath.Join(dir2, "k.key")); !os.IsNotExist(err) {
		t.Fatal("keygen left half-pair behind")
	}
}

// Finding 10: cache key covers workdir/shell/service name+env.
func TestCacheKeyContextMaterial(t *testing.T) {
	base, err := CacheKeyWithContext("fp", "job", []string{"go", "test"}, false, "img", nil, nil,
		[]string{"postgres:16"}, KeyContext{WorkDir: "/work", Shell: "bash",
			ServiceDetail: ServiceKeyDetail([]container.ServiceSpec{{Name: "db", Image: "postgres:16", Env: []string{"POSTGRES_PASSWORD=a"}}})})
	if err != nil {
		t.Fatal(err)
	}
	variants := map[string]KeyContext{
		"workdir": {WorkDir: "/work/sub", Shell: "bash", ServiceDetail: ServiceKeyDetail([]container.ServiceSpec{{Name: "db", Image: "postgres:16", Env: []string{"POSTGRES_PASSWORD=a"}}})},
		"shell":   {WorkDir: "/work", Shell: "sh", ServiceDetail: ServiceKeyDetail([]container.ServiceSpec{{Name: "db", Image: "postgres:16", Env: []string{"POSTGRES_PASSWORD=a"}}})},
		"svcname": {WorkDir: "/work", Shell: "bash", ServiceDetail: ServiceKeyDetail([]container.ServiceSpec{{Name: "cache", Image: "postgres:16", Env: []string{"POSTGRES_PASSWORD=a"}}})},
		"svcenv":  {WorkDir: "/work", Shell: "bash", ServiceDetail: ServiceKeyDetail([]container.ServiceSpec{{Name: "db", Image: "postgres:16", Env: []string{"POSTGRES_PASSWORD=b"}}})},
	}
	for name, kc := range variants {
		key, err := CacheKeyWithContext("fp", "job", []string{"go", "test"}, false, "img", nil, nil, []string{"postgres:16"}, kc)
		if err != nil {
			t.Fatal(err)
		}
		if key == base {
			t.Errorf("%s change did not change cache key", name)
		}
	}
	// No context = original material (contract compatibility).
	plain, _ := CacheKeyWithEnv("fp", "job", []string{"go", "test"}, false, "img", nil, nil, []string{"postgres:16"})
	plainCtx, _ := CacheKeyWithContext("fp", "job", []string{"go", "test"}, false, "img", nil, nil, []string{"postgres:16"}, KeyContext{})
	if plain != plainCtx {
		t.Error("empty KeyContext changed legacy key material")
	}
	// Service detail never contains env values.
	detail := strings.Join(ServiceKeyDetail([]container.ServiceSpec{{Name: "db", Image: "postgres:16", Env: []string{"POSTGRES_PASSWORD=supersecret"}}}), " ")
	if strings.Contains(detail, "supersecret") {
		t.Errorf("service detail leaked env value: %s", detail)
	}
}

// Finding 14 (quarantine): bounded + strict parse.
func TestQuarantineBoundedStrict(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, QuarantinePath(dir), "entries:\n  - name: TestX\n    kind: test\n    bogus_field: true\n")
	if _, _, err := LoadQuarantineDetailed(dir); err == nil {
		t.Error("unknown quarantine field accepted (non-strict parse)")
	}
	writeFile(t, QuarantinePath(dir), strings.Repeat("# pad\n", 60000))
	if _, _, err := LoadQuarantineDetailed(dir); err == nil {
		t.Error("oversized quarantine file accepted")
	}
}
