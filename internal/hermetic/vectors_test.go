package hermetic

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/Ciago-Technologies/local-ci/internal/fingerprint"
)

// The golden vectors in testdata/cache-key-vectors.json are the
// normative Phase 0 contract fixtures shared with
// local-ci-platform (Decision 3: vectors win over docs). These
// tests make CI enforce byte-compatibility forever: any change
// to canonicalisation, env hashing, service extraction, or key
// material encoding that alters a key turns this file red.

type vectorsFile struct {
	CacheKeyVectors []struct {
		Name            string            `json:"name"`
		FingerprintHash string            `json:"fingerprint_hash"`
		Job             string            `json:"job"`
		Command         []string          `json:"command"`
		Script          bool              `json:"script"`
		Image           string            `json:"image"`
		Inputs          map[string]string `json:"inputs"`
		EnvAssignments  []string          `json:"env_assignments"`
		EnvHashes       []string          `json:"env_hashes"`
		Services        []string          `json:"services"`
		KeyMaterialJSON string            `json:"key_material_json"`
		CacheKey        string            `json:"cache_key"`
	} `json:"cache_key_vectors"`
	EnvHashVectors []struct {
		Name        string   `json:"name"`
		Assignments []string `json:"assignments"`
		EnvHashes   []string `json:"env_hashes"`
		EnvHash     string   `json:"env_hash"`
	} `json:"env_hash_vectors"`
	FingerprintVectors []struct {
		Name          string          `json:"name"`
		Fingerprint   json.RawMessage `json:"fingerprint"`
		CanonicalJSON string          `json:"canonical_json"`
		Hash          string          `json:"hash"`
	} `json:"fingerprint_vectors"`
}

func loadVectors(t *testing.T) vectorsFile {
	t.Helper()
	data, err := os.ReadFile("testdata/cache-key-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectorsFile
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.CacheKeyVectors) != 21 || len(v.EnvHashVectors) != 5 || len(v.FingerprintVectors) != 4 {
		t.Fatalf("vector counts = %d/%d/%d, want 21/5/4",
			len(v.CacheKeyVectors), len(v.EnvHashVectors), len(v.FingerprintVectors))
	}
	return v
}

func TestCacheKeyVectors(t *testing.T) {
	v := loadVectors(t)
	for _, vec := range v.CacheKeyVectors {
		t.Run(vec.Name, func(t *testing.T) {
			envHashes := EnvKeyHashes(vec.EnvAssignments)
			if len(vec.EnvHashes) == 0 && len(envHashes) == 0 {
				// both empty: equal
			} else if !reflect.DeepEqual(envHashes, vec.EnvHashes) {
				t.Errorf("env hashes = %v, want %v", envHashes, vec.EnvHashes)
			}
			services := SortedServiceImages(vec.Services)
			material, err := KeyMaterialJSON(vec.FingerprintHash, vec.Job, vec.Command,
				vec.Script, vec.Image, vec.Inputs, envHashes, services)
			if err != nil {
				t.Fatal(err)
			}
			if material != vec.KeyMaterialJSON {
				t.Errorf("key material mismatch:\n got %s\nwant %s", material, vec.KeyMaterialJSON)
			}
			key, err := CacheKeyWithEnv(vec.FingerprintHash, vec.Job, vec.Command,
				vec.Script, vec.Image, vec.Inputs, envHashes, services)
			if err != nil {
				t.Fatal(err)
			}
			if key != vec.CacheKey {
				t.Errorf("cache key = %s, want %s", key, vec.CacheKey)
			}
		})
	}
}

func TestEnvHashVectors(t *testing.T) {
	v := loadVectors(t)
	for _, vec := range v.EnvHashVectors {
		t.Run(vec.Name, func(t *testing.T) {
			hashes := EnvKeyHashes(vec.Assignments)
			if len(vec.EnvHashes) == 0 && len(hashes) == 0 {
			} else if !reflect.DeepEqual(hashes, vec.EnvHashes) {
				t.Errorf("env hashes = %v, want %v", hashes, vec.EnvHashes)
			}
			if got := EnvHash(vec.Assignments); got != vec.EnvHash {
				t.Errorf("env hash = %s, want %s", got, vec.EnvHash)
			}
		})
	}
}

func TestFingerprintVectors(t *testing.T) {
	v := loadVectors(t)
	for _, vec := range v.FingerprintVectors {
		t.Run(vec.Name, func(t *testing.T) {
			var fp fingerprint.Fingerprint
			if err := fp.UnmarshalJSON(vec.Fingerprint); err != nil {
				t.Fatal(err)
			}
			canon, err := fingerprint.CanonicalJSON(&fp)
			if err != nil {
				t.Fatal(err)
			}
			if string(canon) != vec.CanonicalJSON {
				t.Errorf("canonical JSON mismatch:\n got %s\nwant %s", canon, vec.CanonicalJSON)
			}
			hash, err := fingerprint.Hash(&fp)
			if err != nil {
				t.Fatal(err)
			}
			if hash != vec.Hash {
				t.Errorf("hash = %s, want %s", hash, vec.Hash)
			}
		})
	}
}

// TestDuplicateServicesDedupe pins the extraction-layer dedupe
// (spec dispute 3): two services with the same image contribute
// one string to the key, so the key equals the single-service
// key. Dedupe lives in SortedServiceImages, not in the key
// function.
func TestDuplicateServicesDedupe(t *testing.T) {
	got := SortedServiceImages([]string{"db=postgres:16", "cache=postgres:16", "redis:7"})
	want := []string{"postgres:16", "redis:7"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("SortedServiceImages = %v, want %v", got, want)
	}
	dupKey, err := CacheKeyWithEnv("fp", "job", []string{"go", "test"}, false, "img", nil, nil, got)
	if err != nil {
		t.Fatal(err)
	}
	singleKey, err := CacheKeyWithEnv("fp", "job", []string{"go", "test"}, false, "img", nil, nil, want)
	if err != nil {
		t.Fatal(err)
	}
	if dupKey != singleKey {
		t.Errorf("duplicate-services key %s != single-service key %s", dupKey, singleKey)
	}
}
