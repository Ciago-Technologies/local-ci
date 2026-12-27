package hermetic

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
)

// HistoryPath is the run-history file for a repo directory.
func HistoryPath(dir string) string {
	return filepath.Join(dir, ".localci", "history.jsonl")
}

// maxHistoryLineBytes bounds one history line. A longer line
// is skipped and counted, never silently truncated into a
// half-record.
const maxHistoryLineBytes = 16 * 1024 * 1024

// AppendHistory appends one run record to .localci/history.jsonl,
// creating the directory if needed. A missing trailing newline
// on the existing file (a crashed earlier append) is repaired
// first so the new record never glues onto a partial line. The
// stored fingerprint is trimmed (LockfilePackages omitted —
// the fingerprint hash identifies the lockfiles, and replay
// needs the environment fields, not the package inventory).
// The append is fsynced before returning.
func AppendHistory(dir string, rec RunRecord) error {
	path := HistoryPath(dir)
	if err := ensureStateDir(filepath.Dir(path)); err != nil {
		return err
	}
	if err := checkLocalciSymlinks(path); err != nil {
		return err
	}
	rec = TrimRecordForHistory(rec)
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_ = f.Chmod(0o600) // history can name env vars/jobs: owner-only
	if info, err := f.Stat(); err == nil && info.Size() > 0 {
		last := make([]byte, 1)
		if _, err := f.ReadAt(last, info.Size()-1); err == nil && last[0] != '\n' {
			if _, err := f.Write([]byte{'\n'}); err != nil {
				return err
			}
		}
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

// TrimRecordForHistory returns rec with its fingerprint capped
// for storage: LockfilePackages (the one unbounded field) is
// dropped; the fingerprint hash and every field replay needs
// are kept.
func TrimRecordForHistory(rec RunRecord) RunRecord {
	if rec.Fingerprint != nil && rec.Fingerprint.LockfilePackages != nil {
		cp := *rec.Fingerprint
		cp.LockfilePackages = nil
		rec.Fingerprint = &cp
	}
	return rec
}

// LoadHistory reads all run records, oldest first. See
// LoadHistoryDetailed; this form discards warnings.
func LoadHistory(dir string) ([]RunRecord, error) {
	records, _, err := LoadHistoryDetailed(dir)
	return records, err
}

// LoadHistoryDetailed reads all run records sorted by
// timestamp. A missing history file is an empty history, not
// an error. Loading is line-streamed with no fixed line cap
// (bufio.Reader): corrupt lines, oversized lines and empty
// records (no job, zero timestamp) are skipped and counted in
// the returned warnings — one damaged line must not brick
// flaky detection or replay, but the damage is never silent.
func LoadHistoryDetailed(dir string) ([]RunRecord, []string, error) {
	f, err := os.Open(HistoryPath(dir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	defer f.Close()
	var out []RunRecord
	var corrupt, oversized, empty int
	br := bufio.NewReaderSize(f, 64*1024)
	for {
		line, over, rerr := readLineCapped(br, maxHistoryLineBytes)
		if over {
			oversized++
		} else if trimmed := trimLineEnding(line); len(trimmed) > 0 {
			var rec RunRecord
			if err := json.Unmarshal(trimmed, &rec); err != nil {
				corrupt++
			} else if rec.Job == "" && rec.Timestamp.IsZero() {
				empty++
			} else {
				out = append(out, rec)
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				break
			}
			return nil, nil, rerr
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Timestamp.Before(out[j].Timestamp)
	})
	var warnings []string
	if corrupt > 0 {
		warnings = append(warnings, fmt.Sprintf("history: skipped %d corrupt line(s) in %s", corrupt, HistoryPath(dir)))
	}
	if oversized > 0 {
		warnings = append(warnings, fmt.Sprintf("history: skipped %d oversized line(s) (>%d bytes) in %s", oversized, maxHistoryLineBytes, HistoryPath(dir)))
	}
	if empty > 0 {
		warnings = append(warnings, fmt.Sprintf("history: skipped %d empty record(s) in %s", empty, HistoryPath(dir)))
	}
	return out, warnings, nil
}

func trimLineEnding(line []byte) []byte {
	for len(line) > 0 && (line[len(line)-1] == '\n' || line[len(line)-1] == '\r') {
		line = line[:len(line)-1]
	}
	// Treat whitespace-only lines as empty.
	onlySpace := true
	for _, b := range line {
		if b != ' ' && b != '\t' {
			onlySpace = false
			break
		}
	}
	if onlySpace {
		return nil
	}
	return line
}

// LastRuns returns the last n records (all of them when n <= 0 or
// n exceeds the history length).
func LastRuns(records []RunRecord, n int) []RunRecord {
	if n <= 0 || n >= len(records) {
		return records
	}
	return records[len(records)-n:]
}
