package review

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// Learning is one dismissed pattern. Learnings live in
// .localci/learnings.yaml, committed with the repo so the whole
// team shares one calibration.
//
// The primary suppression key is EvidenceHash + file: dismissing
// one finding must not suppress a different bug of the same
// category in the same file. Category+path generalisation
// applies only when Generalize is set (explicit --generalize) or
// for hand-edited/legacy entries with an empty evidence hash.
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

func parseLearnings(data []byte) ([]Learning, error) {
	var lf learningsFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&lf); err != nil && err != io.EOF {
		return nil, fmt.Errorf("parsing learnings: %w", err)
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

// Suppressed reports whether a finding matches a learning.
func Suppressed(f Finding, learnings []Learning) bool {
	for _, l := range learnings {
		pathMatch := l.Path == "" || MatchGlob(l.Path, f.File)
		if !pathMatch {
			continue
		}
		catMatch := l.Category == f.Category || l.Category == f.Source
		hashMatch := l.EvidenceHash != "" && l.EvidenceHash == f.EvidenceHash()
		if f.Category == "hardcoded-secret" {
			// Secrets require an evidence-hash match; a
			// category-only dismissal must never hide a
			// different leaked credential.
			if hashMatch && catMatch {
				return true
			}
			continue
		}
		switch {
		case l.Generalize:
			if catMatch {
				return true
			}
		case l.EvidenceHash != "":
			if hashMatch && catMatch {
				return true
			}
		default:
			// Hand-edited / legacy entry with no evidence
			// hash: category+path generalisation.
			if catMatch {
				return true
			}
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
	learnings, err := LoadLearnings(dir)
	if err != nil {
		return err
	}
	nl := Learning{
		Category:     f.Category,
		Path:         f.File,
		Note:         note,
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
