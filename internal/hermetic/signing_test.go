package hermetic

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Golden vectors from shared repo evidence/j2-golden-vectors.json.
func TestJ2GoldenVectors(t *testing.T) {
	seed, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	if got := hex.EncodeToString(pub); got != "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8" {
		t.Fatalf("pub %s", got)
	}
	if J2KeyID(pub) != "56475aa75463474c" {
		t.Fatalf("key_id %s", J2KeyID(pub))
	}
	ck := "109b14dca60d60af5bbab21646631343cd6958d5cd4128241b2aa10a52d9d036"
	fp := "652b28052ade879c8df1b0c2fc1983300b2e4cade23a50b71520facf70d15fa7"
	ct := "a11611742bec1bbfbf37bb87784707c04d2e16821f180f854143a94e1e17d413"
	if got := J2Sign(priv, "89700074", ck, fp, ct); got != "796b3c2575d7f6309155a35662e83dddf093731fe7146d00d7f2d4ad225b31ae80a4f7c5db0f1a090a6bb87cc4b1a230885dc10b19689539b2f30011fcc1a80b" {
		t.Fatalf("platform sig %s", got)
	}
	if got := J2Sign(priv, "local", ck, fp, ct); got != "44ab5311b5b6b1698362127d0c095b5cd52b11ed6d6910d914f1088def7372d72e566cbc81352416cf57c0131ac38dbbd205c03f397a0e702d7f5f81de89540d" {
		t.Fatalf("local sig %s", got)
	}
	sig := J2Sign(priv, "89700074", ck, fp, ct)
	if J2Verify(pub, "99999999", ck, fp, ct, sig) {
		t.Fatal("wrong project verified")
	}
	if J2Verify(pub, "89700074", ck, fp, "00", sig) {
		t.Fatal("tampered content verified")
	}
}

func TestJ2SignVerifyRoundTripAndTamperMiss(t *testing.T) {
	dir := t.TempDir()
	priv := filepath.Join(dir, "k.key")
	pub := filepath.Join(dir, "k.pub")
	t.Setenv("LOCALCI_CACHE_SIGNING_KEY_FILE", priv)
	t.Setenv("LOCALCI_CACHE_VERIFY_KEY_FILE", pub)
	if _, _, _, err := GenerateCacheKeypair(); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := GenerateCacheKeypair(); err == nil {
		t.Fatal("overwrite not refused")
	}
	cacheDir := filepath.Join(dir, "cache")
	entry := CacheEntry{Key: "abc123", Job: "test", FingerprintHash: "fp1", ExitCode: 0, CreatedAt: time.Now()}
	if err := CachePut(cacheDir, entry, "hello log", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "abc123", "signature.json")); err != nil {
		t.Fatalf("no signature: %v", err)
	}
	if _, _, found, err := CacheGet(cacheDir, "abc123"); err != nil || !found {
		t.Fatalf("signed get found=%v err=%v", found, err)
	}
	// Tamper log -> miss + evict, never error.
	if err := os.WriteFile(filepath.Join(cacheDir, "abc123", "log.txt"), []byte("evil"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, found, err := CacheGet(cacheDir, "abc123"); err != nil || found {
		t.Fatalf("tampered get found=%v err=%v", found, err)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "abc123")); !os.IsNotExist(err) {
		t.Fatal("tampered entry not evicted")
	}
	// Unsigned entry with keys configured -> miss.
	t.Setenv("LOCALCI_CACHE_SIGNING_KEY_FILE", filepath.Join(dir, "absent.key"))
	if err := CachePut(cacheDir, entry, "hello log", ""); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LOCALCI_CACHE_SIGNING_KEY_FILE", priv)
	if _, _, found, err := CacheGet(cacheDir, "abc123"); err != nil || found {
		t.Fatalf("unsigned-with-keys get found=%v err=%v", found, err)
	}
}
