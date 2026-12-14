package fingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
)

// Hash returns the canonical identity of a fingerprint: the SHA-256
// of its canonical JSON (see CanonicalJSON). Two captures of the
// same environment hash identically even when taken at different
// times, on different hardware, or at different commits — that is
// what makes the hash usable as a cache key, a flaky-test grouping
// key, and a replay selector.
//
// Excluded from the hash, deliberately:
//   - captured_at: changes on every capture; identity must not.
//   - git_commit: the commit is a separate key component. Cache
//     keys hash the working-tree contents directly (every tracked
//     and untracked non-ignored file), so a commit that does not
//     change the tree a job reads — an empty commit, a rebase —
//     must not bust the cache; and flaky grouping carries the
//     commit explicitly alongside the tree hash. Baking the commit
//     into the environment hash would conflate "same environment"
//     with "same code" and bust every cache on every commit.
//   - cpu_count / memory_mb: hardware, not environment identity —
//     a laptop and a CI runner rarely match, and neither should
//     change what a job produces.
//   - env_values: values are never keyed on. The fingerprint
//     privacy rule is names only; opt-in values (--include-values)
//     stay out of every hash LocalCI computes.
//   - lockfile_packages: derived detail; the lockfile hashes in
//     Lockfiles already identify the same content.
func Hash(fp *Fingerprint) (string, error) {
	data, err := CanonicalJSON(fp)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// ShortHash returns the first 12 hex chars of Hash, for display.
func ShortHash(fp *Fingerprint) string {
	h, err := Hash(fp)
	if err != nil {
		return ""
	}
	return ShortHashString(h)
}

// ShortHashString truncates a hex hash for display.
func ShortHashString(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// hashExcludedKeys are JSON field names dropped before hashing.
var hashExcludedKeys = []string{
	"captured_at",
	"git_commit",
	"cpu_count",
	"memory_mb",
	"env_values",
	"lockfile_packages",
	// Format version is metadata, not environment identity:
	// the same environment captured before and after format
	// versioning must hash identically.
	"format_version",
}

// hashMapKeys are map fields normalised so nil/absent and
// empty hash identically.
var hashMapKeys = []string{
	"runtimes",
	"tools",
	"services",
	"lockfiles",
}

// CanonicalJSON renders a fingerprint as canonical JSON: object
// keys sorted (encoding/json sorts map keys), env_names sorted
// and deduplicated, nil slices normalised to empty (so a null
// env_names hashes identically to []), volatile/derived fields
// removed (see Hash). The output is stable across captures of
// the same environment and across JSON key orderings of the
// same fingerprint file. A nil fingerprint is an error, never
// the hash of "null".
func CanonicalJSON(fp *Fingerprint) ([]byte, error) {
	if fp == nil {
		return nil, fmt.Errorf("cannot hash a nil fingerprint")
	}
	raw, err := json.Marshal(fp)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, fmt.Errorf("cannot hash a nil fingerprint")
	}
	for _, k := range hashExcludedKeys {
		delete(m, k)
	}
	// env_names: order and duplicates must not matter, and a
	// missing/null list is the same identity as an empty one.
	strs := []string{}
	if names, ok := m["env_names"].([]any); ok {
		for _, n := range names {
			if s, ok := n.(string); ok {
				strs = append(strs, s)
			}
		}
	}
	sort.Strings(strs)
	deduped := make([]any, 0, len(strs))
	for i, s := range strs {
		if i > 0 && s == strs[i-1] {
			continue
		}
		deduped = append(deduped, s)
	}
	m["env_names"] = deduped
	// Map fields: a missing/null map is the same identity as
	// an empty one.
	for _, k := range hashMapKeys {
		if v, ok := m[k]; !ok || v == nil {
			m[k] = map[string]any{}
		}
	}
	return json.Marshal(m)
}
