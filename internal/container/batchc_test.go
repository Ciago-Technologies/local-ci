package container

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeDocker installs a scripted docker binary and returns
// its directory (state files live there).
func fakeDocker(t *testing.T, script string) string {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	return bin
}

func TestRun_InfraFailureNotAnOutcome(t *testing.T) {
	// Docker client cannot reach the daemon: exit 125 with
	// docker's own marker → InfraError, not exit code 125.
	fakeDocker(t, "#!/bin/sh\necho \"Cannot connect to the Docker daemon at unix:///var/run/docker.sock\" >&2\nexit 125\n")
	code, err := Run(Options{Dir: t.TempDir(), Command: []string{"go", "test"}}, &bytes.Buffer{}, &bytes.Buffer{})
	if code != 2 || !IsInfraError(err) {
		t.Errorf("daemon failure: code=%d err=%v, want 2 + InfraError", code, err)
	}
	// Pull failure: 125 + pull marker.
	fakeDocker(t, "#!/bin/sh\necho \"Error response from daemon: pull access denied for nope\" >&2\nexit 125\n")
	code, err = Run(Options{Dir: t.TempDir(), Command: []string{"go", "test"}}, &bytes.Buffer{}, &bytes.Buffer{})
	if code != 2 || !IsInfraError(err) {
		t.Errorf("pull failure: code=%d err=%v, want 2 + InfraError", code, err)
	}
}

func TestRun_Command127IsAnOutcome(t *testing.T) {
	// 127 from inside the container (command not found) has no
	// docker marker: it is the job's outcome, cacheable.
	fakeDocker(t, "#!/bin/sh\necho \"sh: frobnicate: not found\" >&2\nexit 127\n")
	code, err := Run(Options{Dir: t.TempDir(), Command: []string{"frobnicate"}}, &bytes.Buffer{}, &bytes.Buffer{})
	if err != nil || code != 127 {
		t.Errorf("in-container 127: code=%d err=%v, want 127, nil", code, err)
	}
}

func TestRun_SignalDeathMapsTo128Plus(t *testing.T) {
	fakeDocker(t, "#!/bin/sh\nkill -TERM $$\n")
	code, err := Run(Options{Dir: t.TempDir(), Command: []string{"true"}}, &bytes.Buffer{}, &bytes.Buffer{})
	if err != nil || code != 143 {
		t.Errorf("signal death: code=%d err=%v, want 143, nil", code, err)
	}
}

func TestRun_ServiceNameInMessages(t *testing.T) {
	// Service start fails: the error must name the service
	// (db), not derive a name from the image.
	fakeDocker(t, "#!/bin/sh\nif [ \"$1\" = \"network\" ]; then exit 0; fi\nif [ \"$2\" = \"--rm\" ]; then exit 0; fi\nif [ \"$1\" = \"inspect\" ]; then echo \"Error: No such object\" >&2; exit 1; fi\necho \"boom\" >&2\nexit 1\n")
	_, err := Run(Options{Dir: t.TempDir(), Services: []string{"db=postgres:16"}, Command: []string{"true"}}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "service db") || !strings.Contains(err.Error(), "localci-db") {
		t.Errorf("service error should name the service: %v", err)
	}
}

func TestRun_ServiceNameCollision(t *testing.T) {
	// a-b and a_b sanitise to the same container name.
	_, err := Run(Options{Dir: t.TempDir(), DryRun: true,
		Services: []string{"a-b=postgres:16", "a_b=redis:7"}, Command: []string{"true"}}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "a-b") || !strings.Contains(err.Error(), "a_b") {
		t.Errorf("collision error should name both services: %v", err)
	}
}

func TestRun_ServiceReuse(t *testing.T) {
	bin := t.TempDir()
	hash := serviceSpecHash(ServiceSpec{Name: "postgres", Image: "postgres:16"})
	script := "#!/bin/sh\necho \"$@\" >> \"" + filepath.Join(bin, "calls.txt") + "\"\n" +
		"if [ \"$1\" = \"inspect\" ]; then echo \"true|postgres:16||localci-net,|" + hash + "\"; exit 0; fi\n" +
		"exit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	var errOut bytes.Buffer
	code, err := Run(Options{Dir: t.TempDir(), Services: []string{"postgres:16"}, Command: []string{"true"}}, &bytes.Buffer{}, &errOut)
	if err != nil || code != 0 {
		t.Fatalf("reuse run: code=%d err=%v", code, err)
	}
	calls, _ := os.ReadFile(filepath.Join(bin, "calls.txt"))
	if strings.Contains(string(calls), "run -d") {
		t.Errorf("already-running service was restarted: %s", calls)
	}
	if !strings.Contains(errOut.String(), "reusing") {
		t.Errorf("reuse not noted: %q", errOut.String())
	}
}

func TestRun_ServiceImageMismatchErrors(t *testing.T) {
	fakeDocker(t, "#!/bin/sh\nif [ \"$1\" = \"inspect\" ]; then echo \"true|postgres:15|\"; exit 0; fi\nexit 0\n")
	_, err := Run(Options{Dir: t.TempDir(), Services: []string{"db=postgres:16"}, Command: []string{"true"}}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "postgres:15") || !strings.Contains(err.Error(), "postgres:16") {
		t.Errorf("mismatch error should name both images: %v", err)
	}
}

func TestRun_ServiceEnvAndHealthReadiness(t *testing.T) {
	bin := t.TempDir()
	// inspect: not found until started; then health starting
	// once, then healthy.
	script := "#!/bin/sh\necho \"$@\" >> \"" + filepath.Join(bin, "calls.txt") + "\"\n" +
		"if [ \"$1\" = \"inspect\" ]; then\n" +
		"  if [ ! -f \"" + filepath.Join(bin, "started") + "\" ]; then echo \"Error: No such object\" >&2; exit 1; fi\n" +
		"  if [ -f \"" + filepath.Join(bin, "polled") + "\" ]; then echo \"true|postgres:16|healthy\"; else touch \"" + filepath.Join(bin, "polled") + "\"; echo \"true|postgres:16|starting\"; fi\n" +
		"  exit 0\nfi\n" +
		"if [ \"$2\" = \"-d\" ]; then touch \"" + filepath.Join(bin, "started") + "\"; exit 0; fi\n" +
		"exit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	spec := ServiceSpec{Name: "db", Image: "postgres:16",
		Env: []string{"POSTGRES_PASSWORD=s3cret"}, HealthCmd: "pg_isready", Ports: []string{"5432:5432"}}
	code, err := Run(Options{Dir: t.TempDir(), ServiceSpecs: []ServiceSpec{spec}, Command: []string{"true"}}, &bytes.Buffer{}, &bytes.Buffer{})
	if err != nil || code != 0 {
		t.Fatalf("health readiness run: code=%d err=%v", code, err)
	}
	calls, _ := os.ReadFile(filepath.Join(bin, "calls.txt"))
	for _, want := range []string{"-e POSTGRES_PASSWORD", "--health-cmd pg_isready", "-p 5432:5432", "--name localci-db"} {
		if !strings.Contains(string(calls), want) {
			t.Errorf("service start missing %q: %s", want, calls)
		}
	}
	// Dry-run masks the service env value.
	var out bytes.Buffer
	if _, err := Run(Options{Dir: t.TempDir(), DryRun: true, ServiceSpecs: []ServiceSpec{spec}, Command: []string{"true"}}, &out, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "s3cret") || !strings.Contains(out.String(), "-e POSTGRES_PASSWORD") {
		t.Errorf("dry-run service env not bare-named:\n%s", out.String())
	}
}

func TestRun_ServiceUnhealthyErrors(t *testing.T) {
	bin := t.TempDir()
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = \"inspect\" ]; then if [ -f \"" + filepath.Join(bin, "started") + "\" ]; then echo \"true|postgres:16|unhealthy\"; exit 0; fi; echo \"Error: No such object\" >&2; exit 1; fi\n" +
		"if [ \"$2\" = \"-d\" ]; then touch \"" + filepath.Join(bin, "started") + "\"; exit 0; fi\n" +
		"exit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	_, err := Run(Options{Dir: t.TempDir(), Services: []string{"postgres:16"}, Command: []string{"true"}}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "unhealthy") {
		t.Errorf("unhealthy service should error: %v", err)
	}
}
