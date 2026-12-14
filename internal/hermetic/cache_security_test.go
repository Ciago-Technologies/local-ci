package hermetic

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCacheKeyTraversalRefused(t *testing.T) {
	dir := t.TempDir()
	for _, key := range []string{"../x", "../../etc", "a/b", `a\b`, "..", ""} {
		if _, _, _, err := CacheGet(dir, key); err == nil {
			t.Fatalf("CacheGet(%q) should error", key)
		}
		if err := CachePut(dir, CacheEntry{Key: key}, "", ""); err == nil {
			t.Fatalf("CachePut(%q) should error", key)
		}
		if _, err := CacheRestoreArtifacts(dir, key, filepath.Join(dir, "dest")); err == nil {
			t.Fatalf("CacheRestoreArtifacts(%q) should error", key)
		}
	}
}

func TestCopyTreeSymlinkSafety(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("TOP SECRET"), 0o644); err != nil {
		t.Fatal(err)
	}
	art := filepath.Join(root, "art")
	if err := os.MkdirAll(art, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(art, "out.txt"), []byte("built"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(art, "link.txt")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	cacheDir := filepath.Join(root, "cache")
	key := "abc123"
	if err := CachePut(cacheDir, CacheEntry{Key: key, CreatedAt: time.Now()}, "", art); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(root, "dest")
	restored, err := CacheRestoreArtifacts(cacheDir, key, dest)
	if err != nil || !restored {
		t.Fatalf("restore: %v %v", restored, err)
	}
	if data, err := os.ReadFile(filepath.Join(dest, "out.txt")); err != nil || string(data) != "built" {
		t.Fatalf("regular artifact not restored: %q %v", data, err)
	}
	if _, err := os.Lstat(filepath.Join(dest, "link.txt")); !os.IsNotExist(err) {
		t.Fatal("symlinked artifact must not be copied/restored")
	}
	// Destination-side symlink: dest/sub -> outside; restoring
	// sub/file.txt must refuse rather than write outside.
	art2 := filepath.Join(root, "art2")
	if err := os.MkdirAll(filepath.Join(art2, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(art2, "sub", "file.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	key2 := "def456"
	if err := CachePut(cacheDir, CacheEntry{Key: key2, CreatedAt: time.Now()}, "", art2); err != nil {
		t.Fatal(err)
	}
	dest2 := filepath.Join(root, "dest2")
	if err := os.MkdirAll(dest2, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dest2, "sub")); err != nil {
		t.Fatal(err)
	}
	if _, err := CacheRestoreArtifacts(cacheDir, key2, dest2); err == nil {
		t.Fatal("restore through symlinked destination dir must fail")
	}
	if _, err := os.Stat(filepath.Join(outside, "file.txt")); !os.IsNotExist(err) {
		t.Fatal("file was written outside through destination symlink")
	}
}

func TestCachePruneForgedKey(t *testing.T) {
	root := t.TempDir()
	cacheDir := filepath.Join(root, "cache")
	evil := filepath.Join(root, "evil")
	if err := os.MkdirAll(evil, 0o755); err != nil {
		t.Fatal(err)
	}
	// Entry dir name is a valid key, but the stored JSON forges
	// Key to a traversal path. Prune must not RemoveAll it.
	entryDir := filepath.Join(cacheDir, "abc123")
	if err := os.MkdirAll(entryDir, 0o755); err != nil {
		t.Fatal(err)
	}
	entry := CacheEntry{Key: "../evil", CreatedAt: time.Now().Add(-72 * time.Hour)}
	data, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(entryDir, "result.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	removed, err := CachePrune(cacheDir, 24*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Batch C: the corrupt entry directory itself is pruned —
	// by its directory name (abc123), never by the forged key.
	if removed != 1 {
		t.Fatalf("corrupt entry dir should be pruned by name: removed=%d", removed)
	}
	if _, err := os.Stat(entryDir); !os.IsNotExist(err) {
		t.Fatal("corrupt entry directory survived prune")
	}
	if _, err := os.Stat(evil); err != nil {
		t.Fatal("evil dir was removed through forged cache key")
	}
}
