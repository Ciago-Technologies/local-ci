package hermetic

// J2 cache signing (joint spec, shared repo reviews/j2-coauthor.md).
// Ed25519; canonical message j2-v1\nproject\ncache_key\n
// fingerprint_hash\ncontent_sha256. content_sha256 is SHA-256 over
// result.json bytes, log.txt bytes, and the artifact tree (sorted
// relative paths + file contents, or an explicit no-artifacts
// marker) as stored — artifacts are signed content, so tampering
// with, adding, or removing stored artifacts invalidates the
// entry. Compatibility: entries signed before artifacts were
// included fail verification under this hash and are treated as
// miss + evict (the designed J2 failure mode), then re-stored
// signed under the new hash; the platform verifier accepting the
// old hash must be updated to the same content definition or it
// will likewise miss. project_id is pinned to "local" at verify
// time, never taken from signature.json. Signature lives in
// signature.json beside the entry. Verification failure is a
// cache miss + evict, never an error. No key configured =
// unsigned behaviour exactly as before J2.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
)

type entrySignature struct {
	KeyID         string `json:"key_id"`
	Signature     string `json:"signature"`
	ContentSHA256 string `json:"content_sha256"`
	ProjectID     string `json:"project_id"`
}

func J2KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:8])
}

func J2Message(projectID, cacheKey, fingerprintHash, contentSHA256 string) []byte {
	return []byte("j2-v1\n" + projectID + "\n" + cacheKey + "\n" + fingerprintHash + "\n" + contentSHA256)
}

func J2Sign(priv ed25519.PrivateKey, projectID, cacheKey, fingerprintHash, contentSHA256 string) string {
	return hex.EncodeToString(ed25519.Sign(priv, J2Message(projectID, cacheKey, fingerprintHash, contentSHA256)))
}

func J2Verify(pub ed25519.PublicKey, projectID, cacheKey, fingerprintHash, contentSHA256, signatureHex string) bool {
	sig, err := hex.DecodeString(signatureHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, J2Message(projectID, cacheKey, fingerprintHash, contentSHA256), sig)
}

func signingKeyPaths() (privPath, pubPath string) {
	privPath = os.Getenv("LOCALCI_CACHE_SIGNING_KEY_FILE")
	pubPath = os.Getenv("LOCALCI_CACHE_VERIFY_KEY_FILE")
	if privPath == "" || pubPath == "" {
		if cfg, err := os.UserConfigDir(); err == nil {
			if privPath == "" {
				privPath = filepath.Join(cfg, "localci", "cache-signing.key")
			}
			if pubPath == "" {
				pubPath = filepath.Join(cfg, "localci", "cache-signing.pub")
			}
		}
	}
	return privPath, pubPath
}

// loadSigningKey returns (nil, nil) when no private key file exists.
func loadSigningKey() (ed25519.PrivateKey, error) {
	privPath, _ := signingKeyPaths()
	data, err := os.ReadFile(privPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("cache signing key %s: not PEM", privPath)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("cache signing key %s: %w", privPath, err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("cache signing key %s: not Ed25519", privPath)
	}
	return priv, nil
}

// loadVerifyKeys returns nil,nil when no verify file and no signing key.
func loadVerifyKeys() (map[string]ed25519.PublicKey, error) {
	keys := map[string]ed25519.PublicKey{}
	if priv, err := loadSigningKey(); err != nil {
		return nil, err
	} else if priv != nil {
		pub := priv.Public().(ed25519.PublicKey)
		keys[J2KeyID(pub)] = pub
	}
	_, pubPath := signingKeyPaths()
	data, err := os.ReadFile(pubPath)
	if err != nil {
		if os.IsNotExist(err) {
			if len(keys) == 0 {
				return nil, nil
			}
			return keys, nil
		}
		return nil, err
	}
	rest := data
	found := false
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("cache verify key %s: %w", pubPath, err)
		}
		pub, ok := parsed.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("cache verify key %s: not Ed25519", pubPath)
		}
		keys[J2KeyID(pub)] = pub
		found = true
	}
	if !found {
		return nil, fmt.Errorf("cache verify key %s: no PEM public key", pubPath)
	}
	return keys, nil
}

func contentHash(dir string) (string, error) {
	h := sha256.New()
	for _, name := range []string{"result.json", "log.txt"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			if os.IsNotExist(err) && name == "log.txt" {
				continue
			}
			return "", err
		}
		h.Write(data)
	}
	// Artifact tree: an explicit marker distinguishes "stored
	// with no artifacts" from "artifacts removed after signing"
	// (both must not verify against the other's signature).
	artDir := filepath.Join(dir, "artifacts")
	info, err := os.Lstat(artDir)
	if err != nil {
		if os.IsNotExist(err) {
			h.Write([]byte("\x00localci:no-artifacts\x00"))
			return hex.EncodeToString(h.Sum(nil)), nil
		}
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", fmt.Errorf("artifacts path is not a directory")
	}
	var files []string
	err = filepath.WalkDir(artDir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(artDir, p)
		if err != nil || rel == "." {
			return err
		}
		if d.IsDir() {
			if d.Type()&os.ModeSymlink != 0 {
				files = append(files, filepath.ToSlash(rel)+"/")
			}
			return nil
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(files)
	h.Write([]byte("\x00localci:artifacts\x00"))
	for _, rel := range files {
		full := filepath.Join(artDir, filepath.FromSlash(rel))
		fi, err := os.Lstat(full)
		if err != nil {
			return "", err
		}
		h.Write([]byte(rel + "\x00"))
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(full)
			if err != nil {
				return "", err
			}
			h.Write([]byte("symlink:" + target + "\x00"))
		case fi.Mode().IsRegular():
			h.Write([]byte(strconv.FormatInt(fi.Size(), 10) + "\x00"))
			f, err := os.Open(full)
			if err != nil {
				return "", err
			}
			_, copyErr := io.Copy(h, f)
			_ = f.Close()
			if copyErr != nil {
				return "", copyErr
			}
			h.Write([]byte("\x00"))
		default:
			h.Write([]byte("special\x00"))
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// signEntryDir signs a fully written entry dir when a key is configured.
func signEntryDir(dir string, entry CacheEntry) error {
	priv, err := loadSigningKey()
	if err != nil || priv == nil {
		return err
	}
	content, err := contentHash(dir)
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	sig := entrySignature{
		KeyID:         J2KeyID(pub),
		Signature:     J2Sign(priv, "local", entry.Key, entry.FingerprintHash, content),
		ContentSHA256: content,
		ProjectID:     "local",
	}
	data, err := json.MarshalIndent(sig, "", "  ")
	if err != nil {
		return err
	}
	return writeFileSync(filepath.Join(dir, "signature.json"), append(data, '\n'), 0o600)
}

// verifyEntryDir: no keys configured = pass (legacy). Keys configured:
// unsigned or invalid = fail (caller treats as miss + evict).
func verifyEntryDir(dir string, entry CacheEntry) (bool, error) {
	keys, err := loadVerifyKeys()
	if err != nil {
		return false, err
	}
	if keys == nil {
		return true, nil
	}
	data, err := os.ReadFile(filepath.Join(dir, "signature.json"))
	if err != nil {
		return false, nil
	}
	var sig entrySignature
	if err := json.Unmarshal(data, &sig); err != nil {
		return false, nil
	}
	pub, ok := keys[sig.KeyID]
	if !ok {
		return false, nil
	}
	// project_id is pinned to the expected local project, never
	// trusted from signature.json (a forged file could otherwise
	// replay a signature minted for another project).
	if sig.ProjectID != "local" {
		return false, nil
	}
	content, err := contentHash(dir)
	if err != nil || content != sig.ContentSHA256 {
		return false, nil
	}
	return J2Verify(pub, "local", entry.Key, entry.FingerprintHash, content, sig.Signature), nil
}

// GenerateCacheKeypair writes a new Ed25519 keypair, refusing overwrite.
func GenerateCacheKeypair() (privPath, pubPath, keyID string, err error) {
	privPath, pubPath = signingKeyPaths()
	for _, p := range []string{privPath, pubPath} {
		if _, err := os.Stat(p); err == nil {
			return "", "", "", fmt.Errorf("%s already exists; refusing to overwrite", p)
		}
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", "", err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", "", "", err
	}
	if err := os.MkdirAll(filepath.Dir(privPath), 0o700); err != nil {
		return "", "", "", err
	}
	// O_EXCL: never overwrite an existing key even if it appeared
	// after the existence check above (TOCTOU).
	writeExcl := func(path string, data []byte, perm os.FileMode) error {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if err != nil {
			return err
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			return err
		}
		return f.Close()
	}
	if err := writeExcl(privPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0o600); err != nil {
		return "", "", "", err
	}
	if err := writeExcl(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644); err != nil {
		_ = os.Remove(privPath) // leave no half-pair behind
		return "", "", "", err
	}
	return privPath, pubPath, J2KeyID(pub), nil
}
