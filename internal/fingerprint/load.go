package fingerprint

import (
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf16"
)

// MaxFingerprintBytes caps fingerprint file reads (64MiB): a
// hostile or corrupt multi-GB "fingerprint" must not exhaust
// memory.
const MaxFingerprintBytes = 64 << 20

// LoadFingerprintFile reads, decodes and validates a fingerprint
// JSON file. UTF-8 BOMs are stripped and UTF-16LE/BE (detected
// by BOM) is transcoded, so fingerprints saved by editors that
// default to those encodings still load. Errors name the file
// and, for validation failures, the missing fields.
func LoadFingerprintFile(path string) (*Fingerprint, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	defer fh.Close()
	data, err := io.ReadAll(io.LimitReader(fh, MaxFingerprintBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	if len(data) > MaxFingerprintBytes {
		return nil, fmt.Errorf("parsing %s: fingerprint file exceeds %d bytes", path, MaxFingerprintBytes)
	}
	return ParseFingerprint(data, path)
}

// ParseFingerprint decodes fingerprint JSON (see
// LoadFingerprintFile for encoding handling) and validates the
// required fields: os and arch non-empty, captured_at present
// and parseable, env_names present (it may be an empty list).
func ParseFingerprint(data []byte, name string) (*Fingerprint, error) {
	data = normalizeEncoding(data)
	var fp Fingerprint
	if err := fp.UnmarshalJSON(data); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", name, err)
	}
	if missing := fp.MissingRequiredFields(); len(missing) > 0 {
		return nil, fmt.Errorf("parsing %s: invalid fingerprint: missing or empty required field(s): %s", name, strings.Join(missing, ", "))
	}
	return &fp, nil
}

// MissingRequiredFields lists the required fields that are
// absent or empty: os, arch, captured_at, env_names.
func (fp *Fingerprint) MissingRequiredFields() []string {
	if fp == nil {
		return []string{"os", "arch", "captured_at", "env_names"}
	}
	var missing []string
	if strings.TrimSpace(fp.OS) == "" {
		missing = append(missing, "os")
	}
	if strings.TrimSpace(fp.Arch) == "" {
		missing = append(missing, "arch")
	}
	if fp.CapturedAt.IsZero() {
		missing = append(missing, "captured_at")
	}
	if !fp.HasField("env_names") {
		missing = append(missing, "env_names")
	}
	return missing
}

// normalizeEncoding strips a UTF-8 BOM and transcodes
// BOM-marked UTF-16LE/BE to UTF-8.
func normalizeEncoding(data []byte) []byte {
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		return data[3:]
	}
	if len(data) >= 2 && data[0] == 0xFF && data[1] == 0xFE {
		return utf16ToUTF8(data[2:], false)
	}
	if len(data) >= 2 && data[0] == 0xFE && data[1] == 0xFF {
		return utf16ToUTF8(data[2:], true)
	}
	return data
}

func utf16ToUTF8(data []byte, bigEndian bool) []byte {
	n := len(data) / 2
	u16 := make([]uint16, n)
	for i := 0; i < n; i++ {
		if bigEndian {
			u16[i] = uint16(data[2*i])<<8 | uint16(data[2*i+1])
		} else {
			u16[i] = uint16(data[2*i+1])<<8 | uint16(data[2*i])
		}
	}
	return []byte(string(utf16.Decode(u16)))
}

// IsSecretLikeEnvName reports whether an env var name looks
// like a secret (contains SECRET, TOKEN, KEY, PASSWORD or
// CREDENTIAL, case-insensitive). Used to warn loudly when a
// user opts such a var into --include-values.
func IsSecretLikeEnvName(name string) bool {
	upper := strings.ToUpper(name)
	for _, pat := range []string{"SECRET", "TOKEN", "KEY", "PASSWORD", "CREDENTIAL"} {
		if strings.Contains(upper, pat) {
			return true
		}
	}
	return false
}
