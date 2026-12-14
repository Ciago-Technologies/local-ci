package fingerprint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCommandVersionScrubsEnv(t *testing.T) {
	bin := t.TempDir()
	script := "#!/bin/sh\necho \"tok=[$GITHUB_TOKEN] key=[$LOCALCI_REVIEW_API_KEY] path=[$PATH]\"\n"
	if err := os.WriteFile(filepath.Join(bin, "faketool"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("GITHUB_TOKEN", "probe-must-not-see")
	t.Setenv("LOCALCI_REVIEW_API_KEY", "nor-this")
	out := commandVersion("faketool", "--version")
	if strings.Contains(out, "probe-must-not-see") || strings.Contains(out, "nor-this") {
		t.Fatalf("probe env leaked secrets: %q", out)
	}
	if !strings.Contains(out, "path=["+bin) {
		t.Fatalf("probe env missing PATH: %q", out)
	}
}

func TestCommandVersionTimeout(t *testing.T) {
	bin := t.TempDir()
	script := "#!/bin/sh\nsleep 30\necho late\n"
	if err := os.WriteFile(filepath.Join(bin, "slowtool"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	start := time.Now()
	out := commandVersion("slowtool", "--version")
	elapsed := time.Since(start)
	if out != "" {
		t.Fatalf("timed-out probe should return empty, got %q", out)
	}
	if elapsed > 9*time.Second {
		t.Fatalf("probe timeout not enforced: %v", elapsed)
	}
}
