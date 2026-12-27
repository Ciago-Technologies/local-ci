package workflow

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Finding 14: workflow YAML size cap + matrix combination cap.
func TestWorkflowSizeAndMatrixCaps(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.yml")
	if err := os.WriteFile(big, []byte("name: x\n# "+strings.Repeat("a", maxWorkflowBytes)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := FindStep(big, "test", ""); err == nil {
		t.Error("oversized workflow file accepted by FindStep")
	}
	u, err := ParseDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Warnings) == 0 {
		t.Error("oversized workflow produced no ParseDir warning")
	}

	// Matrix expansion beyond the cap is refused, not expanded.
	var b strings.Builder
	b.WriteString("name: CI\njobs:\n  test:\n    runs-on: ubuntu-latest\n    strategy:\n      matrix:\n        a: [")
	for i := 0; i < 30; i++ {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString("'x'")
	}
	b.WriteString("]\n        c: [")
	for i := 0; i < 30; i++ {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString("'y'")
	}
	b.WriteString("]\n    steps:\n      - name: Test\n        run: echo ${{ matrix.a }}\n")
	matrixFile := filepath.Join(dir, "matrix.yml")
	if err := os.WriteFile(matrixFile, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := FindStep(matrixFile, "test", "Test"); err == nil ||
		!strings.Contains(err.Error(), "matrix exceeds") {
		t.Errorf("oversized matrix not refused: %v", err)
	}
	// A small matrix still expands.
	small := "name: CI\njobs:\n  test:\n    runs-on: ubuntu-latest\n    strategy:\n      matrix:\n        node: ['20', '22']\n    steps:\n      - name: Test\n        run: echo hi\n"
	smallFile := filepath.Join(dir, "small.yml")
	if err := os.WriteFile(smallFile, []byte(small), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := FindStep(smallFile, "test", "Test")
	if err != nil {
		t.Fatal(err)
	}
	if info.Step == nil || info.Step.Run != "echo hi" {
		t.Errorf("small matrix step wrong: %+v", info.Step)
	}
}
