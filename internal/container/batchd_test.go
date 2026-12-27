package container

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ciago-Technologies/local-ci/internal/fingerprint"
)

func TestBatchD_ServiceNetworkArgs(t *testing.T) {
	spec := ServiceSpec{Name: "db", Image: "postgres:16", Env: []string{"POSTGRES_PASSWORD=x"}}
	args := strings.Join(ServiceStartArgsForSpec(spec), " ")
	for _, want := range []string{"--network localci-net", "--network-alias db", "--name localci-db"} {
		if !strings.Contains(args, want) {
			t.Errorf("service args %q missing %q", args, want)
		}
	}
	// Main container joins the network only when services run.
	withSvc, err := BuildArgs(Options{Dir: t.TempDir(), Services: []string{"db=postgres:16"}, Command: []string{"true"}}, "ubuntu:24.04")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(withSvc, " "), "--network localci-net") {
		t.Errorf("main args missing network: %v", withSvc)
	}
	noSvc, err := BuildArgs(Options{Dir: t.TempDir(), Command: []string{"true"}}, "ubuntu:24.04")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(noSvc, " "), "--network") {
		t.Errorf("main args should not join network without services: %v", noSvc)
	}
}

func TestBatchD_ServiceEnvFlag(t *testing.T) {
	o := Options{
		Services:   []string{"db=postgres:16"},
		ServiceEnv: []string{"POSTGRES_PASSWORD=s3cret", "PGDATA=/data"},
	}
	specs, err := o.EffectiveServiceSpecs()
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(specs[0].Env, " ")
	if !strings.Contains(joined, "POSTGRES_PASSWORD=s3cret") || !strings.Contains(joined, "PGDATA=/data") {
		t.Errorf("service env not applied: %v", specs[0].Env)
	}
	args := strings.Join(ServiceStartArgsForSpec(specs[0]), " ")
	if !strings.Contains(args, "-e POSTGRES_PASSWORD") || strings.Contains(args, "POSTGRES_PASSWORD=") {
		t.Errorf("service start args must carry bare env names only: %s", args)
	}
	if _, err := (Options{Services: []string{"db=postgres:16"}, ServiceEnv: []string{"=novalue"}}).EffectiveServiceSpecs(); err == nil {
		t.Error("malformed --service-env should error")
	}
}

func TestBatchD_NonLinuxFingerprintErrors(t *testing.T) {
	if _, _, err := ResolveImage(Options{Fingerprint: &fingerprint.Fingerprint{OS: "darwin", Arch: "arm64"}}); err == nil ||
		!strings.Contains(err.Error(), "darwin") {
		t.Errorf("darwin fingerprint should error: %v", err)
	}
	if _, _, err := ResolveImage(Options{Fingerprint: &fingerprint.Fingerprint{OS: "linux", RunnerImage: "windows2022/20250101.1"}}); err == nil ||
		!strings.Contains(err.Error(), "windows") {
		t.Errorf("windows runner image should error: %v", err)
	}
	// A macos runs-on errors even when a fingerprint could
	// supply an image: no silent substitution.
	if _, _, err := ResolveImage(Options{
		RunsOn:      "macos-latest",
		Fingerprint: &fingerprint.Fingerprint{RunnerImage: "ubuntu24/20250101.1"},
	}); err == nil {
		t.Error("macos runs-on should error")
	}
	if _, _, err := ResolveImage(Options{RunsOn: "windows-latest"}); err == nil {
		t.Error("windows runs-on should error")
	}
	// Linux fingerprint still resolves.
	img, _, err := ResolveImage(Options{Fingerprint: &fingerprint.Fingerprint{OS: "linux", RunnerImage: "ubuntu24/20250101.1"}})
	if err != nil || img != "ubuntu:24.04" {
		t.Errorf("linux fingerprint img=%q err=%v", img, err)
	}
}

func TestBatchD_WindowsOmitsUserAndHome(t *testing.T) {
	args, err := BuildArgs(Options{Dir: t.TempDir(), Command: []string{"true"}, goos: "windows"}, "ubuntu:24.04")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "--user") {
		t.Errorf("windows host must omit --user: %s", joined)
	}
	args, err = BuildArgs(Options{Dir: t.TempDir(), Command: []string{"true"}, goos: "linux"}, "ubuntu:24.04")
	if err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(args, " ")
	if !strings.Contains(joined, "--user") || !strings.Contains(joined, "-e HOME") {
		t.Errorf("linux args should carry --user and bare -e HOME: %s", joined)
	}
}

func TestBatchD_ShellSelection(t *testing.T) {
	base := Options{Dir: t.TempDir(), Command: []string{"echo hi"}, Script: true}
	args, err := BuildArgs(base, "ubuntu:24.04")
	if err != nil {
		t.Fatal(err)
	}
	if joined := strings.Join(args, " "); !strings.Contains(joined, "bash -e -c") {
		t.Errorf("default shell should be bash -e: %s", joined)
	}
	noBash := false
	base.bashAvailable = &noBash
	args, err = BuildArgs(base, "ubuntu:24.04")
	if err != nil {
		t.Fatal(err)
	}
	if joined := strings.Join(args, " "); !strings.Contains(joined, "sh -e -c") || strings.Contains(joined, "bash") {
		t.Errorf("no-bash shell should be sh -e: %s", joined)
	}
	base.Shell = "sh"
	base.bashAvailable = nil
	args, err = BuildArgs(base, "ubuntu:24.04")
	if err != nil {
		t.Fatal(err)
	}
	if joined := strings.Join(args, " "); !strings.Contains(joined, "sh -e -c") {
		t.Errorf("explicit sh: %s", joined)
	}
	for _, shell := range []string{"pwsh", "powershell", "python", "cmd"} {
		base.Shell = shell
		if _, err := BuildArgs(base, "ubuntu:24.04"); err == nil ||
			!strings.Contains(err.Error(), "not supported") {
			t.Errorf("shell %q should error unsupported: %v", shell, err)
		}
	}
}

func TestBatchD_BashProbeFallback(t *testing.T) {
	bin := t.TempDir()
	script := "#!/bin/sh\necho \"$@\" >> \"" + filepath.Join(bin, "calls.txt") + "\"\n" +
		"case \"$*\" in *\"command -v bash\"*) exit 1;; esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	code, err := Run(Options{Dir: t.TempDir(), Image: "busybox:1.36", Command: []string{"true"}}, &bytes.Buffer{}, &bytes.Buffer{})
	if err != nil || code != 0 {
		t.Fatalf("run code=%d err=%v", code, err)
	}
	calls, _ := os.ReadFile(filepath.Join(bin, "calls.txt"))
	if !strings.Contains(string(calls), "sh -e -c true") {
		t.Errorf("probe fallback should run sh -e: %s", calls)
	}
	if !strings.Contains(string(calls), "command -v bash") {
		t.Errorf("bash probe not run: %s", calls)
	}
}

func TestBatchD_ImageValidation(t *testing.T) {
	valid := []string{
		"ubuntu:24.04", "postgres:16", "ghcr.io/org/img:v1.2.3",
		"localhost:5000/img", "img@sha256:" + strings.Repeat("a", 64),
		"docker.io/library/postgres:16-alpine",
		"img@sha512:" + strings.Repeat("b", 128),
		"img:tag@sha512:" + strings.Repeat("c", 128),
		"localhost:5000/img@sha256:" + strings.Repeat("d", 64),
	}
	for _, v := range valid {
		if err := ValidateImageRef(v); err != nil {
			t.Errorf("ValidateImageRef(%q) = %v, want valid", v, err)
		}
	}
	invalid := []string{
		"", "-evil", "--privileged", "img tag", "img\ntag", "img:",
		"img@sha256:xyz", "img@sha256:" + strings.Repeat("g", 64),
		"/img", "img//x",
		// v0.13.0 digest tightening: only sha256/64 and
		// sha512/128 lowercase hex are valid digests.
		"img@md5:" + strings.Repeat("a", 64),
		"img@sha384:" + strings.Repeat("a", 96),
		"img@sha512:" + strings.Repeat("a", 64),
		"img@sha256:" + strings.Repeat("a", 128),
		"img@sha256:" + strings.Repeat("A", 64),
		"img@sha512:" + strings.Repeat("B", 128),
		"img@SHA256:" + strings.Repeat("a", 64),
		"img@" + strings.Repeat("a", 64),
	}
	for _, v := range invalid {
		if err := ValidateImageRef(v); err == nil {
			t.Errorf("ValidateImageRef(%q) should fail", v)
		}
	}
	if _, _, err := ResolveImage(Options{Image: "-evil"}); err == nil {
		t.Error("dash-leading --image should error")
	}
	if _, err := (Options{Services: []string{"db=-evil"}}).EffectiveServiceSpecs(); err == nil {
		t.Error("dash-leading service image should error")
	}
}

func TestBatchD_ServicesStartAfterValidation(t *testing.T) {
	bin := fakeDocker(t, "#!/bin/sh\necho \"$@\" >> \""+filepath.Join(t.TempDir(), "unused")+"\"\nexit 0\n")
	_ = bin
	// Record calls in a known place.
	dir := t.TempDir()
	callsFile := filepath.Join(dir, "calls.txt")
	script := "#!/bin/sh\necho \"$@\" >> \"" + callsFile + "\"\nexit 0\n"
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	// Invalid shell: BuildArgs validation fails, no service starts.
	_, err := Run(Options{
		Dir: t.TempDir(), Shell: "pwsh",
		Services: []string{"postgres:16"}, Command: []string{"true"},
	}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil {
		t.Fatal("pwsh should error")
	}
	if data, _ := os.ReadFile(callsFile); len(data) != 0 {
		t.Errorf("docker was called before validation failed: %s", data)
	}
	// Invalid workdir likewise.
	_, err = Run(Options{
		Dir: t.TempDir(), WorkDir: "../escape",
		Services: []string{"postgres:16"}, Command: []string{"true"},
	}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil {
		t.Fatal("escaping workdir should error")
	}
	if data, _ := os.ReadFile(callsFile); len(data) != 0 {
		t.Errorf("docker was called before workdir validation: %s", data)
	}
}

func TestBatchD_WorkDirAndStdin(t *testing.T) {
	args, err := BuildArgs(Options{Dir: t.TempDir(), WorkDir: "src/app", Command: []string{"true"}}, "ubuntu:24.04")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(args, " "), "-w /work/src/app") {
		t.Errorf("workdir args = %v", args)
	}
	for _, bad := range []string{"../x", "/abs/path", "a/../../x"} {
		if _, err := BuildArgs(Options{Dir: t.TempDir(), WorkDir: bad, Command: []string{"true"}}, "ubuntu:24.04"); err == nil {
			t.Errorf("workdir %q should error", bad)
		}
	}
	tty := true
	args, err = BuildArgs(Options{Dir: t.TempDir(), Command: []string{"true"}, stdinTTYOverride: &tty}, "ubuntu:24.04")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(args, " "), "run --rm -i") {
		t.Errorf("TTY stdin should pass -i: %v", args)
	}
	noTTY := false
	args, err = BuildArgs(Options{Dir: t.TempDir(), Command: []string{"true"}, stdinTTYOverride: &noTTY}, "ubuntu:24.04")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range args {
		if a == "-i" {
			t.Errorf("non-TTY stdin must not pass -i: %v", args)
		}
	}
}

func TestBatchD_NetworkCreatedAndImageNote(t *testing.T) {
	bin := t.TempDir()
	script := "#!/bin/sh\necho \"$@\" >> \"" + filepath.Join(bin, "calls.txt") + "\"\n" +
		"if [ \"$1\" = \"network\" ] && [ \"$2\" = \"inspect\" ]; then exit 1; fi\n" +
		"if [ \"$1\" = \"network\" ]; then exit 0; fi\n" +
		"case \"$*\" in *\"command -v bash\"*) exit 0;; esac\n" +
		"if [ \"$1\" = \"inspect\" ]; then if [ -f \"" + filepath.Join(bin, "started") + "\" ]; then echo \"true|postgres:16||localci-net,\"; exit 0; fi; echo \"Error: No such object\" >&2; exit 1; fi\n" +
		"if [ \"$2\" = \"-d\" ]; then touch \"" + filepath.Join(bin, "started") + "\"; exit 0; fi\n" +
		"exit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	var errOut bytes.Buffer
	code, err := Run(Options{
		Dir: t.TempDir(), DockerfileImage: "golang:1.23",
		Services: []string{"postgres:16"}, Command: []string{"true"},
	}, &bytes.Buffer{}, &errOut)
	if err != nil || code != 0 {
		t.Fatalf("run code=%d err=%v", code, err)
	}
	calls, _ := os.ReadFile(filepath.Join(bin, "calls.txt"))
	for _, want := range []string{
		"network create localci-net",
		"--network localci-net --network-alias postgres",
		"run --rm",
	} {
		if !strings.Contains(string(calls), want) {
			t.Errorf("calls missing %q:\n%s", want, calls)
		}
	}
	// Main run joins the network too.
	foundMainNetwork := false
	for _, line := range strings.Split(string(calls), "\n") {
		if strings.HasPrefix(line, "run --name localci-run-") && strings.Contains(line, "--network localci-net") {
			foundMainNetwork = true
		}
	}
	if !foundMainNetwork {
		t.Errorf("main run should join localci-net:\n%s", calls)
	}
	if !strings.Contains(errOut.String(), "note:") || !strings.Contains(errOut.String(), "Dockerfile") {
		t.Errorf("Dockerfile image should carry a note: %q", errOut.String())
	}
}
