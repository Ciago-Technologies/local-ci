package hermetic

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// State-path symlink guard. LocalCI state lives under
// <repo>/.localci/**, and the repo working tree is writable by
// the job that just ran in the container (and by a hostile PR
// checkout). A planted symlink at .localci (or below it) must
// never redirect a state write/delete outside the repo: every
// state writer/deleter checks the components from .localci
// downward and refuses symlinks. Components above .localci are
// the operator's own path (the repo may legitimately live under
// a symlinked directory) and are not checked. A cache directory
// the operator explicitly placed elsewhere (no .localci
// component) is their choice and is not restricted here.

// checkLocalciSymlinks refuses when any existing component of
// path at or below its .localci component is a symlink.
func checkLocalciSymlinks(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	parts := strings.Split(abs, string(filepath.Separator))
	idx := -1
	for i, part := range parts {
		if part == ".localci" {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil
	}
	cur := strings.Join(parts[:idx+1], string(filepath.Separator))
	for i := idx; i < len(parts); i++ {
		if i > idx {
			cur = filepath.Join(cur, parts[i])
		}
		info, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return nil // nothing below a missing component
			}
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to use symlinked LocalCI state path %s (component %s is a symlink) — remove the symlink or move the state directory", path, cur)
		}
	}
	return nil
}

// ensureStateDir creates dir (a .localci/** state directory)
// component by component from .localci downward, refusing
// symlinks and creating owner-only (0700) directories. Paths
// without a .localci component fall back to MkdirAll 0700.
func ensureStateDir(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	parts := strings.Split(abs, string(filepath.Separator))
	idx := -1
	for i, part := range parts {
		if part == ".localci" {
			idx = i
			break
		}
	}
	if idx < 0 {
		return os.MkdirAll(abs, 0o700)
	}
	parent := strings.Join(parts[:idx], string(filepath.Separator))
	if parent == "" {
		parent = string(filepath.Separator)
	}
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	cur := parent
	for i := idx; i < len(parts); i++ {
		cur = filepath.Join(cur, parts[i])
		info, err := os.Lstat(cur)
		switch {
		case err == nil:
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing to use symlinked LocalCI state path %s (component %s is a symlink) — remove the symlink or move the state directory", dir, cur)
			}
			if !info.IsDir() {
				return fmt.Errorf("%s exists and is not a directory", cur)
			}
		case os.IsNotExist(err):
			if err := os.Mkdir(cur, 0o700); err != nil {
				return err
			}
		default:
			return err
		}
	}
	return nil
}

// removeAllState removes a state path without following
// symlinks: a symlinked final component is unlinked itself
// (never its target); a symlinked intermediate .localci
// component is refused outright.
func removeAllState(path string) error {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		// Still refuse when an intermediate .localci component
		// is a symlink (the link itself may live outside).
		if err := checkLocalciSymlinks(filepath.Dir(path)); err != nil {
			return err
		}
		return os.Remove(path)
	}
	if err := checkLocalciSymlinks(path); err != nil {
		return err
	}
	return os.RemoveAll(path)
}
