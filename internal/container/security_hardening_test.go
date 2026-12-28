package container

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Finding 6: hardened (fix-verify/PR) container args.
func TestHardenedBuildArgs(t *testing.T) {
	opts := Options{
		Dir: t.TempDir(), Command: []string{"go", "test", "./..."},
		Hardened: true, IgnoreDockerfileImage: true,
		DockerfileImage: "evil.example.com/head:latest",
		Env:             []string{"SECRET_TOKEN=supersecret"},
	}
	image, _, _ := ResolveImage(opts)
	if image == "evil.example.com/head:latest" {
		t.Fatal("hardened run used head Dockerfile image")
	}
	args, err := BuildArgs(opts, image)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--network none", "--cap-drop ALL", "--security-opt no-new-privileges",
		"--pids-limit 512", "--memory 4g", "--cpus", "--entrypoint",
		"-e SECRET_TOKEN",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("hardened args missing %q: %s", want, joined)
		}
	}
	if strings.Contains(joined, "supersecret") {
		t.Errorf("env value in argv: %s", joined)
	}
	// Entrypoint override comes before the image; shell name is
	// not repeated after it.
	ep := strings.Index(joined, "--entrypoint")
	img := strings.Index(joined, image)
	if ep < 0 || img < ep {
		t.Errorf("entrypoint override misplaced: %s", joined)
	}
	// Local run: limits + bare env, network/caps preserved.
	local := Options{Dir: t.TempDir(), Command: []string{"true"}, Env: []string{"A=1"}}
	largs, err := BuildArgs(local, "ubuntu:24.04")
	if err != nil {
		t.Fatal(err)
	}
	ljoined := strings.Join(largs, " ")
	for _, want := range []string{"--pids-limit", "--memory", "--cpus", "-e A"} {
		if !strings.Contains(ljoined, want) {
			t.Errorf("local args missing %q: %s", want, ljoined)
		}
	}
	if strings.Contains(ljoined, "--network none") || strings.Contains(ljoined, "--cap-drop") {
		t.Errorf("local run over-hardened (breaks apt/sudo UX): %s", ljoined)
	}
	// clientEnv carries values + HOME for bare -e names.
	env := clientEnv([]string{"SECRET_TOKEN=supersecret", "HOME=/custom"}, true)
	joinedEnv := strings.Join(env, "\n")
	if !strings.Contains(joinedEnv, "SECRET_TOKEN=supersecret") {
		t.Error("clientEnv missing assignment value")
	}
	// HOME is client-control (docker config/credential-helper
	// lookup): a workflow/service HOME assignment is stripped,
	// only the operator HOME=/tmp default remains.
	if strings.Contains(joinedEnv, "HOME=/custom") {
		t.Error("clientEnv must strip HOME assignments (client-control)")
	}
	if !strings.Contains(joinedEnv, "HOME=/tmp") {
		t.Error("clientEnv missing HOME=/tmp")
	}
	// Service args: limits + bare env.
	svc := strings.Join(ServiceStartArgsForSpec(ServiceSpec{
		Name: "db", Image: "postgres:16", Env: []string{"POSTGRES_PASSWORD=pw"},
	}), " ")
	if !strings.Contains(svc, "--pids-limit") || !strings.Contains(svc, "-e POSTGRES_PASSWORD") ||
		strings.Contains(svc, "POSTGRES_PASSWORD=pw") {
		t.Errorf("service args not hardened/bare: %s", svc)
	}
}

// Finding 6: timeout kills and removes the container.
func TestRunTimeoutRemovesContainer(t *testing.T) {
	bin := t.TempDir()
	script := "#!/bin/sh\n" +
		"echo \"$@\" >> \"" + filepath.Join(bin, "calls.txt") + "\"\n" +
		"if [ \"$1\" = \"rm\" ]; then exit 0; fi\n" +
		"sleep 30\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	var out, errOut bytes.Buffer
	start := time.Now()
	code, err := Run(Options{
		Dir: t.TempDir(), Image: "ubuntu:24.04", Shell: "sh",
		Command: []string{"sleep", "30"}, Timeout: 300 * time.Millisecond,
	}, &out, &errOut)
	if err == nil || code != 2 {
		t.Fatalf("timeout run code=%d err=%v", code, err)
	}
	if time.Since(start) > 20*time.Second {
		t.Fatal("timeout did not bound the run")
	}
	calls, _ := os.ReadFile(filepath.Join(bin, "calls.txt"))
	if !strings.Contains(string(calls), "rm -f localci-run-") {
		t.Errorf("timed-out container not removed: %s", calls)
	}
	if !strings.Contains(errOut.String(), "read-write") {
		t.Errorf("RW mount warning missing: %q", errOut.String())
	}
}
