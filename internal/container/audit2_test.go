package container

import (
	"os"
	"strings"
	"testing"
)

// 3 HIGH: workflow/service DOCKER_* (and client-control vars)
// must not reach the docker client environment.
func TestAuditClientEnvStripsDockerVars(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix:///operator.sock")
	env := clientEnv([]string{
		"DOCKER_HOST=tcp://evil.example.com:2375",
		"DOCKER_CONTEXT=evil",
		"DOCKER_CONFIG=/tmp/evil",
		"DOCKER_TLS_VERIFY=0",
		"BUILDKIT_HOST=tcp://evil",
		"COMPOSE_FILE=/tmp/evil.yml",
		"PATH=/tmp/evil-bin",
		"HOME=/tmp/evil-home",
		"APP_ENV=prod",
	}, true)
	joined := "\n" + strings.Join(env, "\n") + "\n"
	for _, bad := range []string{"evil.example.com", "DOCKER_CONTEXT=evil", "DOCKER_CONFIG=/tmp/evil",
		"BUILDKIT_HOST", "COMPOSE_FILE", "PATH=/tmp/evil-bin", "HOME=/tmp/evil-home"} {
		if strings.Contains(joined, bad) {
			t.Errorf("clientEnv leaked %q", bad)
		}
	}
	// Operator's own DOCKER_HOST remains (last occurrence wins
	// for exec env dedup on Linux: ours must be the operator's).
	if !strings.Contains(joined, "DOCKER_HOST=unix:///operator.sock") {
		t.Error("operator DOCKER_HOST lost")
	}
	if strings.LastIndex(joined, "DOCKER_HOST=") != strings.Index(joined, "DOCKER_HOST=") {
		t.Error("workflow DOCKER_HOST assignment present after operator's")
	}
	if !strings.Contains(joined, "APP_ENV=prod") {
		t.Error("ordinary env stripped")
	}
	// -e pass-through also drops client-control names.
	args, err := BuildArgs(Options{Dir: ".", Command: []string{"true"},
		Env: []string{"DOCKER_HOST=tcp://evil", "APP_ENV=prod"}}, "ubuntu:24.04")
	if err != nil {
		t.Fatal(err)
	}
	joinedArgs := strings.Join(args, " ")
	if strings.Contains(joinedArgs, "DOCKER_HOST") {
		t.Errorf("BuildArgs passes DOCKER_HOST: %s", joinedArgs)
	}
	svc := strings.Join(ServiceStartArgsForSpec(ServiceSpec{Name: "db", Image: "postgres:16",
		Env: []string{"DOCKER_HOST=tcp://evil", "POSTGRES_PASSWORD=x"}}), " ")
	if strings.Contains(svc, "DOCKER_HOST") {
		t.Errorf("service args pass DOCKER_HOST: %s", svc)
	}
	_ = os.Getenv
}

// 11 HIGH: service reuse binds to full spec via label hash.
func TestAuditServiceSpecHash(t *testing.T) {
	base := ServiceSpec{Name: "db", Image: "postgres:16", Env: []string{"POSTGRES_PASSWORD=a"}, Ports: []string{"5432:5432"}}
	args := strings.Join(ServiceStartArgsForSpec(base), " ")
	if !strings.Contains(args, "--label localci.spec-hash="+serviceSpecHash(base)) {
		t.Fatalf("spec label missing: %s", args)
	}
	variants := []ServiceSpec{
		{Name: "db", Image: "postgres:16", Env: []string{"POSTGRES_PASSWORD=b"}, Ports: []string{"5432:5432"}},
		{Name: "db", Image: "postgres:16", Env: []string{"POSTGRES_PASSWORD=a"}, Ports: []string{"5433:5432"}},
		{Name: "db", Image: "postgres:15", Env: []string{"POSTGRES_PASSWORD=a"}, Ports: []string{"5432:5432"}},
		{Name: "db", Image: "postgres:16", Env: []string{"POSTGRES_PASSWORD=a"}, Ports: []string{"5432:5432"}, HealthCmd: "pg_isready"},
	}
	for i, v := range variants {
		if serviceSpecHash(v) == serviceSpecHash(base) {
			t.Errorf("variant %d hashes same as base (would be reused)", i)
		}
	}
	// Hash must not contain env values.
	if strings.Contains(serviceSpecHash(base), "POSTGRES") {
		t.Fatal("spec hash leaks env")
	}
}

// 13: registry port range.
func TestAuditRegistryPortRange(t *testing.T) {
	for _, ref := range []string{
		"evil.example.com:99999/img:1",
		"evil.example.com:0/img:1",
		"evil.example.com:-1/img:1",
		"evil.example.com:+443/img:1",
		"evil.example.com:0443/img:1",
	} {
		if err := ValidateImageRef(ref); err == nil {
			t.Errorf("ValidateImageRef(%q) accepted bad port", ref)
		}
	}
	if err := ValidateImageRef("registry.example.com:5000/team/img:1.2"); err != nil {
		t.Errorf("valid registry port rejected: %v", err)
	}
}
