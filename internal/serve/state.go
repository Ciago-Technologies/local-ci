package serve

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Ciago-Technologies/local-ci/internal/review"
)

// MRState is the service-persisted per-MR review state. The
// walkthrough marker in the MR remains the cross-restart source
// for posted-finding records; this file additionally keeps the
// last findings (for instant @localci explain/fix) and failure
// bookkeeping.
type MRState struct {
	PRState        review.PRState   `json:"pr_state"`
	LastFindings   []review.Finding `json:"last_findings,omitempty"`
	HeadSHA        string           `json:"head_sha,omitempty"`
	BaseSHA        string           `json:"base_sha,omitempty"`
	LastFailureSHA string           `json:"last_failure_sha,omitempty"`
	WalkthroughID  string           `json:"walkthrough_id,omitempty"`
}

// stateStore persists per-project state under the state dir:
//
//	<state>/projects/<escaped-path>/mirror.git   bare mirror
//	<state>/projects/<escaped-path>/work/        checkout (warm index inside)
//	<state>/projects/<escaped-path>/mr-<iid>.json
//	<state>/projects/<escaped-path>/service/.localci/learnings.yaml
type stateStore struct {
	root string
	mu   sync.Mutex
}

func newStateStore(root string) (*stateStore, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("creating state dir: %w", err)
	}
	return &stateStore{root: root}, nil
}

// projectDir maps a project path to its state directory. The
// encoding is injective (percent-encoding: only [A-Za-z0-9-]
// survive verbatim, every other byte becomes %XX), so distinct
// projects can never collide into one state directory — the old
// "/"->"__" escaping mapped group/a__b and group/a/b to the same
// directory. Note: state written under the old encoding is not
// migrated; mirrors re-clone and MR state rebuilds from the
// walkthrough marker.
func (s *stateStore) projectDir(projectPath string) string {
	var b strings.Builder
	for i := 0; i < len(projectPath); i++ {
		c := projectPath[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return filepath.Join(s.root, "projects", b.String())
}

func (s *stateStore) mirrorDir(projectPath string) string {
	return filepath.Join(s.projectDir(projectPath), "mirror.git")
}

func (s *stateStore) workDir(projectPath string) string {
	return filepath.Join(s.projectDir(projectPath), "work")
}

// serviceLearningsDir holds the service-side learnings file in
// the layout review.LoadLearnings expects.
func (s *stateStore) serviceLearningsDir(projectPath string) string {
	return filepath.Join(s.projectDir(projectPath), "service")
}

func (s *stateStore) mrStatePath(projectPath string, iid int) string {
	return filepath.Join(s.projectDir(projectPath), fmt.Sprintf("mr-%d.json", iid))
}

// LoadMRState reads persisted MR state (zero value when absent).
func (s *stateStore) LoadMRState(projectPath string, iid int) (MRState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := os.ReadFile(s.mrStatePath(projectPath, iid))
	if os.IsNotExist(err) {
		return MRState{}, nil
	}
	if err != nil {
		return MRState{}, err
	}
	if len(data) > 8<<20 {
		return MRState{}, fmt.Errorf("MR state file exceeds 8MiB; refusing to load")
	}
	var st MRState
	if err := json.Unmarshal(data, &st); err != nil {
		return MRState{}, fmt.Errorf("parsing MR state: %w", err)
	}
	return st, nil
}

// SaveMRState persists MR state atomically (tmp + rename, 0600).
func (s *stateStore) SaveMRState(projectPath string, iid int, st MRState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dir := s.projectDir(projectPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(dir, ".mr-state-*")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	defer os.Remove(tmp)
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, s.mrStatePath(projectPath, iid))
}

// LoadServiceLearnings reads the service-side learnings store.
func (s *stateStore) LoadServiceLearnings(projectPath string) []review.Learning {
	learnings, err := review.LoadLearnings(s.serviceLearningsDir(projectPath))
	if err != nil {
		return nil
	}
	return learnings
}

// AppendServiceLearning records a dismissal in the service
// learnings store (evidence-hash keyed via review.AppendLearning).
func (s *stateStore) AppendServiceLearning(projectPath string, f review.Finding, note string) error {
	dir := s.serviceLearningsDir(projectPath)
	if err := os.MkdirAll(filepath.Join(dir, ".localci"), 0o700); err != nil {
		return err
	}
	return review.AppendLearning(dir, f, note)
}
