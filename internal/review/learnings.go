package review

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Learning is one dismissed pattern. Learnings live in
// .localci/learnings.yaml, committed with the repo so the whole
// team shares one calibration.
//
// The primary suppression key is EvidenceHash + file: dismissing
// one finding must not suppress a different bug of the same
// category in the same file. Category+path generalisation
// applies only when Generalize is set explicitly (--generalize):
// an entry with an empty evidence hash and no Generalize flag
// suppresses nothing (a hand-edited/legacy entry must not become
// a broad category dismissal by omission).
// hardcoded-secret findings are never suppressed without an
// evidence-hash match.
type Learning struct {
	Category     string `yaml:"category"`
	Path         string `yaml:"path,omitempty"` // glob; empty = everywhere
	Note         string `yaml:"note,omitempty"`
	EvidenceHash string `yaml:"evidence_hash,omitempty"`
	Generalize   bool   `yaml:"generalize,omitempty"`
}

type learningsFile struct {
	Dismissed []Learning `yaml:"dismissed"`
}

// LearningsPath is the learnings file location for a repo dir.
func LearningsPath(dir string) string {
	return filepath.Join(dir, ".localci", "learnings.yaml")
}

// maxLearningNoteRunes caps a dismissal note (stored, rendered
// and re-read forever; a note is a sentence, not a document).
const maxLearningNoteRunes = 500

// maxLearnings caps entries honoured from one file.
const maxLearnings = 10000

func capNote(note string) string {
	r := []rune(strings.TrimSpace(note))
	if len(r) > maxLearningNoteRunes {
		return string(r[:maxLearningNoteRunes])
	}
	return string(r)
}

// escapeGlobPath escapes glob metacharacters in a literal file
// path so an appended learning for e.g. `src/[id]/*.go` matches
// only that file, never a pattern family. MatchGlob honours
// backslash escapes.
func escapeGlobPath(p string) string {
	var b strings.Builder
	for _, r := range p {
		if strings.ContainsRune(`\*?[]`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func parseLearnings(data []byte) ([]Learning, error) {
	var lf learningsFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&lf); err != nil && err != io.EOF {
		return nil, fmt.Errorf("parsing learnings: %w", err)
	}
	if len(lf.Dismissed) > maxLearnings {
		lf.Dismissed = lf.Dismissed[:maxLearnings]
	}
	for i := range lf.Dismissed {
		lf.Dismissed[i].Note = capNote(lf.Dismissed[i].Note)
	}
	return lf.Dismissed, nil
}

// LoadLearnings reads the learnings file; missing file = no learnings.
func LoadLearnings(dir string) ([]Learning, error) {
	data, err := readBoundedFile(LearningsPath(dir), maxConfigBytes, false)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parseLearnings(data)
}

// LoadLearningsPR reads learnings for PR mode from the base ref,
// never from the PR head: a PR must not be able to dismiss its
// own findings by editing .localci/learnings.yaml. Missing base
// file or unreachable base ref = no learnings.
func LoadLearningsPR(dir, baseRef string) ([]Learning, error) {
	content, ok := gitShowFile(dir, baseRef, ".localci/learnings.yaml")
	if !ok {
		return nil, nil
	}
	if len(content) > maxConfigBytes {
		return nil, fmt.Errorf("base learnings .localci/learnings.yaml exceeds %d bytes", maxConfigBytes)
	}
	return parseLearnings([]byte(content))
}

// securityCategory reports whether a category is a security
// class that must never be generalised away: dismissing one
// instance must not suppress the next SQL injection / secret /
// XSS / auth removal in the same path.
func securityCategory(cat string) bool {
	c := strings.ToLower(cat)
	for _, kw := range []string{
		"secret", "credential", "injection", "xss", "csrf", "ssrf",
		"auth", "security", "traversal", "deserial", "crypto",
		"password", "token", "vulnerab", "exploit", "rce",
		"command-exec", "path-traversal", "open-redirect",
	} {
		if strings.Contains(c, kw) {
			return true
		}
	}
	return false
}

// sourceNameCategory reports whether a learning category is
// actually a finding source name ("model", "rule:...", a linter
// name): matching on source would suppress every finding from
// that source regardless of category, which is never a valid
// dismissal.
func sourceNameCategory(cat string) bool {
	c := strings.ToLower(strings.TrimSpace(cat))
	return c == "model" || c == "rule" || c == "linter" ||
		c == "deterministic" || strings.HasPrefix(c, "rule:") ||
		strings.HasPrefix(c, "linter:")
}

// Suppressed reports whether a finding matches a learning.
//
// Generalised suppression (Generalize, or a legacy entry with no
// evidence hash) is deliberately narrow:
//   - the category must be the finding's category, never its
//     source name;
//   - a path is required (no repo-wide category dismissal);
//   - security categories never generalise — they require an
//     evidence-hash match for the exact dismissed instance.
func Suppressed(f Finding, learnings []Learning) bool {
	for _, l := range learnings {
		if sourceNameCategory(l.Category) {
			continue
		}
		pathMatch := l.Path == "" || MatchGlob(l.Path, f.File)
		if !pathMatch {
			continue
		}
		catMatch := l.Category == f.Category
		if !catMatch {
			continue
		}
		// Empty evidence hashes to a constant: it must never
		// match (every evidence-less finding would share it).
		hashMatch := l.EvidenceHash != "" && normalizeCode(f.Evidence) != "" &&
			l.EvidenceHash == f.EvidenceHash()
		generalised := l.Generalize
		if generalised {
			if l.Path == "" {
				continue // generalised dismissal requires a path
			}
			if securityCategory(f.Category) {
				// Security findings suppress only on an exact
				// evidence-hash match, never by category+path.
				if hashMatch {
					return true
				}
				continue
			}
			return true
		}
		if hashMatch {
			return true
		}
	}
	return false
}

// AppendLearning adds a learning for a finding and writes the
// file. The learning keys on the finding's evidence hash + file
// (see Learning).
func AppendLearning(dir string, f Finding, note string) error {
	return AppendLearningGeneralized(dir, f, note, false)
}

// AppendLearningGeneralized is AppendLearning with an explicit
// generalisation choice: generalize=true records a category+path
// learning that suppresses future findings of the category.
func AppendLearningGeneralized(dir string, f Finding, note string, generalize bool) error {
	if normalizeCode(f.Evidence) == "" && !generalize {
		return fmt.Errorf("refusing to record dismissal without evidence: an empty-evidence hash would suppress unrelated findings")
	}
	if generalize && securityCategory(f.Category) {
		return fmt.Errorf("refusing to generalise dismissal of security category %q: dismissals of security findings apply to the exact instance only", f.Category)
	}
	learnings, err := LoadLearnings(dir)
	if err != nil {
		return err
	}
	nl := Learning{
		Category:     f.Category,
		Path:         escapeGlobPath(f.File),
		Note:         capNote(note),
		EvidenceHash: f.EvidenceHash(),
		Generalize:   generalize,
	}
	for _, l := range learnings {
		if l.Category == nl.Category && l.Path == nl.Path &&
			l.EvidenceHash == nl.EvidenceHash && l.Generalize == nl.Generalize {
			return nil // dedupe: identical learning already recorded
		}
	}
	learnings = append(learnings, nl)
	data, err := yaml.Marshal(learningsFile{Dismissed: learnings})
	if err != nil {
		return err
	}
	return writeRepoFileSafe(dir, ".localci/learnings.yaml", data, 0o644)
}

// LastReviewPath stores the most recent review result so
// --dismiss <id> can resolve an ID to its finding.
func LastReviewPath(dir string) string {
	return filepath.Join(dir, ".localci", "last-review.json")
}
