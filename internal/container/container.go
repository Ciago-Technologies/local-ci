// Package container runs a single command in a Docker container
// matching the CI environment, and proves a fix locally.
//
// It is deliberately not a CI runner: it runs one command, once,
// in one container. No workflow engine, no caching, no `act`
// clone. The image comes from, in order: the --image flag, the
// CI fingerprint's runner image, the Dockerfile, the workflow's
// runs-on label, or the default ubuntu:24.04. Detached service
// containers (--service) can be started first; they are reused
// when already running with the same image and left running
// afterwards.
//
// Docker is required at run time, not at build time. When Docker
// is missing, Run fails with a clear error and --dry-run still
// shows the exact command that would run. Docker
// infrastructure failures (daemon unreachable, image pull
// failed) are reported as InfraError, distinct from the
// command's own exit code — callers must not cache them as job
// outcomes.
package container

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Ciago-Technologies/local-ci/internal/fingerprint"
)

// Options tunes a container run.
type Options struct {
	// Image is an explicit image (--image). Wins over everything.
	Image string
	// Dir is the repo directory mounted at /work. Defaults to ".".
	Dir string
	// Fingerprint is a CI fingerprint, used for image selection.
	Fingerprint *fingerprint.Fingerprint
	// RunsOn is a workflow runs-on label, e.g. "ubuntu-latest".
	RunsOn string
	// DockerfileImage is the repo Dockerfile's FROM image, if any.
	DockerfileImage string
	// Env lists vars to pass into the container: "NAME" (value
	// taken from the host environment) or "NAME=VALUE".
	Env []string
	// Services lists images to start detached before the main
	// run, e.g. "postgres:16" or "db=postgres:16". Each starts as
	// docker run -d --name localci-<name> <image> and is left
	// running afterwards — the caller stops it with
	// `docker rm -f localci-<name>`. When ServiceSpecs is set it
	// takes precedence (it carries env, ports and healthchecks).
	Services []string
	// ServiceSpecs describes services with env, published ports
	// and readiness checks. Takes precedence over Services.
	ServiceSpecs []ServiceSpec
	// ServiceEnv lists extra env vars applied to every service
	// container ("NAME" or "NAME=VALUE"), after each spec's
	// own env. Values are never logged.
	ServiceEnv []string
	// Shell is the workflow shell ("bash", "sh"); empty means
	// bash -e when the image has bash, else sh -e (probed at
	// run time). Other shells are an error.
	Shell string
	// WorkDir is the working directory inside /work (a
	// workflow working-directory), relative to Dir. Empty
	// means /work itself.
	WorkDir string
	// StdinTTY forces the docker -i flag; when false, -i is
	// passed only when os.Stdin is a terminal.
	StdinTTY bool
	// DryRun prints the docker command instead of running it.
	DryRun bool
	// Hardened is for untrusted-code runs (fix verification /
	// PR mode): --network none (unless services are attached),
	// --cap-drop ALL, no-new-privileges, tighter pids/memory/CPU
	// limits, the image ENTRYPOINT overridden with the shell,
	// and a short default timeout. Local own-repo runs keep the
	// network and capabilities (workflow steps may apt-get /
	// sudo) but still get limits + a timeout, and Run warns
	// that /work is mounted read-write.
	Hardened bool
	// IgnoreDockerfileImage drops Dockerfile-derived images
	// (local Dockerfile and fingerprint ContainerImage) from
	// image selection: in PR mode the head Dockerfile is
	// attacker-controlled and must not choose the image that
	// runs verification. An explicit Image still wins.
	IgnoreDockerfileImage bool
	// Timeout bounds the container run (0 = default: 10m
	// hardened, 2h local). On expiry the container is removed.
	Timeout time.Duration
	// Command is the command to run inside the container.
	Command []string
	// Script, when true, means Command[0] is a whole shell script
	// (e.g. a workflow step's run: block) and is passed to the
	// shell verbatim. When false, Command is a word list joined
	// with shell quoting.
	Script bool

	goos             string // test override for runtime.GOOS
	bashAvailable    *bool  // resolved by Run's image probe
	stdinTTYOverride *bool  // test override for stdin TTY detection
}

// ServiceNetwork is the user-defined Docker network services
// and the main container share, so steps can reach services
// by name (e.g. postgres) the way they do in CI.
const ServiceNetwork = "localci-net"

func (o Options) effectiveGOOS() string {
	if o.goos != "" {
		return o.goos
	}
	return runtime.GOOS
}

func (o Options) stdinIsTTY() bool {
	if o.stdinTTYOverride != nil {
		return *o.stdinTTYOverride
	}
	if o.StdinTTY {
		return true
	}
	info, err := os.Stdin.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// ServiceSpec is one detached service container to ensure is
// running before the main command.
type ServiceSpec struct {
	// Name is the service name (sanitised to [a-z0-9-]); the
	// container is named localci-<Name>.
	Name string
	// Image is the service image, e.g. "postgres:16".
	Image string
	// Env lists vars for the service container: "NAME" or
	// "NAME=VALUE" (values never logged).
	Env []string
	// HealthCmd, when set, is passed as --health-cmd so Docker
	// tracks readiness; Run waits for a healthy status.
	HealthCmd string
	// Ports lists published port mappings, e.g. "5432:5432".
	Ports []string
	// ReadyTCP, when set ("host:port"), is dialled until it
	// accepts a connection (when no Docker healthcheck exists).
	ReadyTCP string
	// ReadyHTTP, when set (a URL), is polled until it answers
	// with a non-5xx status (when no Docker healthcheck exists).
	ReadyHTTP string
}

// ContainerName is the Docker container name for the service.
func (s ServiceSpec) ContainerName() string { return "localci-" + s.Name }

// ErrDockerMissing means no docker binary was found.
var ErrDockerMissing = fmt.Errorf("docker is required for localci run — install Docker (https://docs.docker.com/get-docker) and try again")

// InfraError is a Docker infrastructure failure: the job's
// command never ran (daemon unreachable, image pull failed,
// service could not start). It is not a job outcome and must
// not be cached as one.
type InfraError struct {
	Msg string
	Err error
}

func (e *InfraError) Error() string {
	if e.Err != nil {
		return e.Msg + ": " + e.Err.Error()
	}
	return e.Msg
}

func (e *InfraError) Unwrap() error { return e.Err }

// IsInfraError reports whether err is a Docker infrastructure
// failure (including a missing docker binary).
func IsInfraError(err error) bool {
	var ie *InfraError
	return errors.As(err, &ie) || errors.Is(err, ErrDockerMissing)
}

// infraMarkers are docker's own stderr phrases for daemon and
// pull failures. A command inside the container exiting 127
// produces none of these; the docker client failing to reach
// the daemon or pull an image produces at least one.
var infraMarkers = []string{
	"cannot connect to the docker daemon",
	"error response from daemon",
	"pull access denied",
	"manifest unknown",
	"no matching manifest",
	"failed to resolve reference",
}

// isInfraFailure reports whether a docker invocation's exit
// code + stderr indicate an infrastructure failure rather than
// the container command's outcome. Docker reserves 125/126/127
// for its own failures, but 127 is also a legitimate in-
// container "command not found", so the code alone is not
// enough: a daemon/pull marker in docker's stderr is required.
func isInfraFailure(code int, stderrTail string) bool {
	if code != 125 && code != 126 && code != 127 {
		return false
	}
	lower := strings.ToLower(stderrTail)
	for _, m := range infraMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

// DefaultImage is used when nothing else selects an image. It
// tracks the current ubuntu-latest runner image.
const DefaultImage = "ubuntu:24.04"

// ValidateImageRef rejects image references that are unsafe
// or malformed: empty, dash-leading (docker would parse it as
// a flag), whitespace/control characters, or outside the
// docker reference grammar (repository segments of lowercase
// alphanumerics separated by . _ -, an optional :tag and an
// optional @sha256: digest; a registry host may carry a port).
func ValidateImageRef(ref string) error {
	if ref == "" {
		return fmt.Errorf("image reference is empty")
	}
	if strings.HasPrefix(ref, "-") {
		return fmt.Errorf("invalid image %q: image references must not start with '-'", ref)
	}
	for _, r := range ref {
		if r <= ' ' || r == 0x7f {
			return fmt.Errorf("invalid image %q: whitespace and control characters are not allowed", ref)
		}
	}
	name := ref
	if i := strings.IndexByte(name, '@'); i >= 0 {
		digest := name[i+1:]
		name = name[:i]
		if !validDigest(digest) {
			return fmt.Errorf("invalid image %q: malformed digest", ref)
		}
	}
	// Tag: a colon after the last slash.
	if i := strings.LastIndexByte(name, ':'); i > strings.LastIndexByte(name, '/') {
		tag := name[i+1:]
		name = name[:i]
		if !validTag(tag) {
			return fmt.Errorf("invalid image %q: malformed tag", ref)
		}
	}
	if name == "" {
		return fmt.Errorf("invalid image %q: missing repository", ref)
	}
	segments := strings.Split(name, "/")
	for si, seg := range segments {
		s := strings.ToLower(seg)
		if si == 0 {
			// Registry host may carry a port.
			if h, p, ok := strings.Cut(s, ":"); ok {
				port, err := strconv.Atoi(p)
				if err != nil || h == "" || port < 1 || port > 65535 || strconv.Itoa(port) != p {
					return fmt.Errorf("invalid image %q: malformed registry port", ref)
				}
				s = h
			}
		}
		if !validRepoSegment(s) {
			return fmt.Errorf("invalid image %q: malformed repository segment %q", ref, seg)
		}
	}
	return nil
}

// validDigest accepts exactly the digest forms Docker accepts
// for content-addressed references: sha256 with 64 lowercase
// hex chars, or sha512 with 128. Any other algorithm name
// (md5:, sha384:, …), wrong length, or uppercase hex is
// malformed. (Tightened in v0.13.0: previously any algorithm
// name with 64 hex passed and valid sha512 was rejected;
// sha256 behaviour is unchanged.)
func validDigest(d string) bool {
	algo, hexPart, ok := strings.Cut(d, ":")
	if !ok {
		return false
	}
	switch algo {
	case "sha256":
		if len(hexPart) != 64 {
			return false
		}
	case "sha512":
		if len(hexPart) != 128 {
			return false
		}
	default:
		return false
	}
	for _, r := range hexPart {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

var tagRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)

func validTag(t string) bool { return tagRe.MatchString(t) }

var repoSegmentRe = regexp.MustCompile(`^[a-z0-9]+(?:[._-][a-z0-9]+)*$`)

func validRepoSegment(s string) bool { return repoSegmentRe.MatchString(s) }

// fingerprintPlatformError rejects a CI fingerprint captured
// on a non-Linux platform: its environment cannot run in a
// Linux container, and silently substituting ubuntu would
// debug the wrong environment.
func fingerprintPlatformError(fp *fingerprint.Fingerprint) error {
	if fp == nil {
		return nil
	}
	if fp.OS != "" && fp.OS != "linux" {
		return fmt.Errorf("fingerprint was captured on %s/%s — only Linux fingerprints can run in a Docker container; re-capture on Linux or use `localci diff` instead", fp.OS, fp.Arch)
	}
	ri := strings.ToLower(fp.RunnerImage)
	if strings.Contains(ri, "windows") || strings.Contains(ri, "macos") || strings.Contains(ri, "mac") {
		return fmt.Errorf("fingerprint runner image %q is not a Linux image — only Linux fingerprints can run in a Docker container", fp.RunnerImage)
	}
	return nil
}

// ResolveImage picks the container image and explains where it
// came from. Precedence: explicit flag, CI fingerprint runner
// image, CI fingerprint Dockerfile image, local Dockerfile image,
// runs-on label, default. A non-Linux fingerprint or runs-on
// label is an error, never a silent ubuntu substitution.
func ResolveImage(o Options) (image, source string, err error) {
	if err := fingerprintPlatformError(o.Fingerprint); err != nil {
		return "", "", err
	}
	if o.Image != "" {
		if err := ValidateImageRef(o.Image); err != nil {
			return "", "", err
		}
		return o.Image, "from --image flag", nil
	}
	if o.RunsOn != "" {
		if _, err := runsOnToDocker(o.RunsOn); err != nil {
			return "", "", err
		}
	}
	if o.Fingerprint != nil {
		if img, ok := runnerImageToDocker(o.Fingerprint.RunnerImage); ok {
			return img, "from CI runner image " + o.Fingerprint.RunnerImage, nil
		}
		if o.Fingerprint.ContainerImage != "" && !o.IgnoreDockerfileImage && !o.Hardened {
			if err := ValidateImageRef(o.Fingerprint.ContainerImage); err != nil {
				return "", "", err
			}
			return o.Fingerprint.ContainerImage, "from CI Dockerfile (FROM " + o.Fingerprint.ContainerImage + ")", nil
		}
	}
	if o.DockerfileImage != "" && !o.IgnoreDockerfileImage && !o.Hardened {
		if err := ValidateImageRef(o.DockerfileImage); err != nil {
			return "", "", err
		}
		return o.DockerfileImage, "from local Dockerfile (FROM " + o.DockerfileImage + ")", nil
	}
	if o.RunsOn != "" {
		img, err := runsOnToDocker(o.RunsOn)
		if err != nil {
			return "", "", err
		}
		return img, "from runs-on " + o.RunsOn, nil
	}
	return DefaultImage, "default (no image selected — using " + DefaultImage + ")", nil
}

var ubuntuImageRe = regexp.MustCompile(`^ubuntu(\d+)(?:\.\d+)?`)

// runnerImageToDocker maps a GitHub runner image ("ubuntu24",
// "ubuntu24/20251123.1") to a public Docker image ("ubuntu:24.04").
func runnerImageToDocker(runnerImage string) (string, bool) {
	base := runnerImage
	if i := strings.IndexByte(base, '/'); i >= 0 {
		base = base[:i]
	}
	m := ubuntuImageRe.FindStringSubmatch(strings.ToLower(base))
	if m == nil {
		return "", false
	}
	return "ubuntu:" + m[1] + ".04", true
}

// runsOnToDocker maps a runs-on label to a Docker image. macOS and
// Windows runners cannot run in Docker — that is an error, not a
// silent Linux substitution.
func runsOnToDocker(runsOn string) (string, error) {
	lower := strings.ToLower(runsOn)
	switch {
	case strings.Contains(lower, "macos"):
		return "", fmt.Errorf("runs-on %s is a macOS runner — macOS cannot run in Docker; use --image with a Linux image instead", runsOn)
	case strings.Contains(lower, "windows"):
		return "", fmt.Errorf("runs-on %s is a Windows runner — Windows cannot run in Docker; use --image with a Linux image instead", runsOn)
	case strings.Contains(lower, "ubuntu-22.04") || strings.Contains(lower, "ubuntu-22"):
		return "ubuntu:22.04", nil
	case strings.Contains(lower, "ubuntu-20.04") || strings.Contains(lower, "ubuntu-20"):
		return "ubuntu:20.04", nil
	case strings.Contains(lower, "ubuntu"):
		return "ubuntu:24.04", nil
	default:
		return "", fmt.Errorf("cannot map runs-on %s to a Docker image — use --image", runsOn)
	}
}

// shellCommand returns the shell argv prefix for the run:
// an explicit workflow shell (bash/sh only; anything else is
// an error), else bash -e when the image probe found bash,
// else sh -e. Before Run's probe (dry-run, pure BuildArgs)
// bash is assumed and Run notes the fallback.
func (o Options) shellCommand() ([]string, error) {
	shell := strings.ToLower(strings.TrimSpace(o.Shell))
	switch shell {
	case "bash":
		return []string{"bash", "-e", "-c"}, nil
	case "sh":
		return []string{"sh", "-e", "-c"}, nil
	case "":
		if o.bashAvailable != nil && !*o.bashAvailable {
			return []string{"sh", "-e", "-c"}, nil
		}
		return []string{"bash", "-e", "-c"}, nil
	default:
		return nil, fmt.Errorf("shell %q is not supported by localci run — only bash and sh are supported", o.Shell)
	}
}

// containerWorkDir validates a workflow working-directory and
// returns its container path under /work.
func containerWorkDir(wd string) (string, error) {
	wd = strings.TrimSpace(wd)
	if wd == "" || wd == "." {
		return "/work", nil
	}
	if strings.HasPrefix(wd, "/") || filepath.IsAbs(wd) {
		return "", fmt.Errorf("working-directory %q must be relative to the repo root", wd)
	}
	clean := path.Clean(filepath.ToSlash(wd))
	if clean == "." {
		return "/work", nil
	}
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("working-directory %q escapes the repo root", wd)
	}
	return "/work/" + clean, nil
}

// BuildArgs returns the docker argv for this run: docker run --rm
// -v <dir>:/work -w /work [--user ...] [--env ...] <image>
// bash -e -c "<command>". Env values are passed through to
// docker, never logged.
func BuildArgs(o Options, image string) ([]string, error) {
	if len(o.Command) == 0 {
		return nil, fmt.Errorf("no command to run")
	}
	if err := ValidateImageRef(image); err != nil {
		return nil, err
	}
	shell, err := o.shellCommand()
	if err != nil {
		return nil, err
	}
	workDir, err := containerWorkDir(o.WorkDir)
	if err != nil {
		return nil, err
	}
	specs, err := o.EffectiveServiceSpecs()
	if err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(o.Dir)
	if err != nil {
		return nil, err
	}
	args := []string{"run", "--rm"}
	if o.stdinIsTTY() {
		args = append(args, "-i")
	}
	args = append(args,
		"-v", abs+":/work",
		"-w", workDir,
	)
	// Resource limits always (a runaway job must not take the
	// host down); hardened runs get tighter caps plus network /
	// capability / privilege restrictions. --cpus is capped at
	// the host CPU count because docker rejects larger values.
	cpus := runtime.NumCPU()
	if o.Hardened {
		if cpus > 2 {
			cpus = 2
		}
		args = append(args,
			"--cap-drop", "ALL",
			"--security-opt", "no-new-privileges",
			"--pids-limit", "512",
			"--memory", "4g",
			"--cpus", strconv.Itoa(cpus),
		)
	} else {
		if cpus > 4 {
			cpus = 4
		}
		args = append(args,
			"--pids-limit", "4096",
			"--memory", "8g",
			"--cpus", strconv.Itoa(cpus),
		)
	}
	switch {
	case len(specs) > 0:
		args = append(args, "--network", ServiceNetwork)
	case o.Hardened:
		// Untrusted code gets no network: tests that need
		// dependencies vendored/cached still run; anything
		// phoning home (or to cloud metadata) cannot.
		args = append(args, "--network", "none")
	}
	useUser := o.effectiveGOOS() != "windows"
	if useUser {
		args = append(args, "--user", strconv.Itoa(os.Getuid())+":"+strconv.Itoa(os.Getgid()))
		// The host uid usually has no home in the image;
		// tools that need $HOME (go, npm) get /tmp (supplied
		// via the docker client's environment, see clientEnv).
		// An explicit --env HOME=... overrides it there.
		args = append(args, "-e", "HOME")
	}
	// Env values never ride in argv (visible in `ps`): only the
	// bare name is passed (-e NAME) and Run supplies the value
	// through the docker client's own environment.
	for _, e := range o.Env {
		name, _, _ := strings.Cut(e, "=")
		if name == "" || (clientControlEnv(name) && !strings.EqualFold(name, "HOME")) {
			continue // client-control names never reach the container either
		}
		args = append(args, "-e", name)
	}
	script := shellJoin(o.Command)
	if o.Script {
		script = o.Command[0]
	}
	if o.Hardened {
		// Override the image ENTRYPOINT with the shell: a
		// head-controlled image entrypoint must not run code
		// before (or instead of) the verification command.
		args = append(args, "--entrypoint", shell[0], image)
		args = append(args, shell[1:]...)
	} else {
		args = append(args, image)
		args = append(args, shell...)
	}
	args = append(args, script)
	return args, nil
}

// sanitiseServiceName reduces a service name to [a-z0-9-].
func sanitiseServiceName(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	name = strings.Trim(b.String(), "-")
	if name == "" {
		name = "service"
	}
	return name
}

// ParseServiceSpec parses a --service entry ("postgres:16" or
// "db=postgres:16") into a ServiceSpec. The name comes from
// the entry's name part when given, else from the image.
func ParseServiceSpec(service string) ServiceSpec {
	name, image := service, service
	if n, img, ok := strings.Cut(service, "="); ok && n != "" && img != "" {
		name, image = n, img
	} else {
		base := image
		if i := strings.LastIndexByte(base, '/'); i >= 0 {
			base = base[i+1:]
		}
		if i := strings.IndexByte(base, ':'); i >= 0 {
			base = base[:i]
		}
		if i := strings.IndexByte(base, '@'); i >= 0 {
			base = base[:i]
		}
		name = base
	}
	return ServiceSpec{Name: sanitiseServiceName(name), Image: image}
}

// ServiceContainerName returns the detached container name for a
// service image: "postgres:16" -> "localci-postgres",
// "db=postgres:16" -> "localci-db".
func ServiceContainerName(service string) string {
	return ParseServiceSpec(service).ContainerName()
}

// ServiceImage returns just the image part of a --service entry.
func ServiceImage(service string) string {
	if _, img, ok := strings.Cut(service, "="); ok && img != "" {
		return img
	}
	return service
}

// EffectiveServiceSpecs returns the run's service specs
// (ServiceSpecs when set, else parsed from Services) and
// rejects name collisions after sanitisation, naming both
// services involved.
func (o Options) EffectiveServiceSpecs() ([]ServiceSpec, error) {
	var specs []ServiceSpec
	var labels []string // original entries, for collision messages
	if len(o.ServiceSpecs) > 0 {
		for _, s := range o.ServiceSpecs {
			labels = append(labels, s.Name+"="+s.Image)
			s.Name = sanitiseServiceName(s.Name)
			s.Env = append([]string(nil), s.Env...)
			s.Ports = append([]string(nil), s.Ports...)
			specs = append(specs, s)
		}
	} else {
		for _, s := range o.Services {
			if strings.TrimSpace(s) == "" {
				continue
			}
			labels = append(labels, s)
			specs = append(specs, ParseServiceSpec(s))
		}
	}
	seen := map[string]string{}
	for i, s := range specs {
		if err := ValidateImageRef(s.Image); err != nil {
			return nil, fmt.Errorf("service %s: %w", s.Name, err)
		}
		cn := s.ContainerName()
		if prev, ok := seen[cn]; ok {
			return nil, fmt.Errorf("services %q and %q both map to container name %s — give one an explicit name (name=image)", prev, labels[i], cn)
		}
		seen[cn] = labels[i]
	}
	// --service-env applies to every service, after the
	// spec's own env so it can override.
	for i := range specs {
		for _, e := range o.ServiceEnv {
			name, _, _ := strings.Cut(e, "=")
			if strings.TrimSpace(name) == "" {
				return nil, fmt.Errorf("invalid --service-env %q: expected NAME=VALUE", e)
			}
			specs[i].Env = append(specs[i].Env, e)
		}
	}
	return specs, nil
}

// ServiceStartArgs returns the docker argv to start one service
// detached, from a --service entry string.
func ServiceStartArgs(service string) []string {
	return ServiceStartArgsForSpec(ParseServiceSpec(service))
}

// clientControlEnv reports whether a workflow/service env name
// controls the docker CLIENT itself (daemon endpoint, context,
// config/credential-helper lookup, plugin/helper search path).
// Such names must never be settable from workflow/service env:
// DOCKER_HOST=tcp://attacker or a planted HOME/.docker/config.json
// would redirect or execute helpers on the host. Only the
// operator's own environment may set them.
func clientControlEnv(name string) bool {
	upper := strings.ToUpper(name)
	switch upper {
	case "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
		"PATH", "XDG_CONFIG_HOME", "XDG_DATA_HOME":
		return true
	}
	return strings.HasPrefix(upper, "DOCKER_") ||
		strings.HasPrefix(upper, "BUILDKIT_") ||
		strings.HasPrefix(upper, "COMPOSE_")
}

// clientEnv builds the docker client's environment carrying the
// values for bare -e NAME flags: host (operator) env, then
// HOME=/tmp (when the run sets a host uid), then the run's
// NAME=VALUE assignments (later wins) EXCEPT client-control
// names (see clientControlEnv), which are stripped so workflow/
// service env can never redirect the client; a bare -e DOCKER_*
// then carries only the operator's value, if any. Values stay
// out of argv / `ps` output.
func clientEnv(assignments []string, homeTmp bool) []string {
	env := os.Environ()
	if homeTmp {
		env = append(env, "HOME=/tmp")
	}
	for _, e := range assignments {
		name, _, ok := strings.Cut(e, "=")
		if ok && !clientControlEnv(name) {
			env = append(env, e)
		}
	}
	return env
}

// ServiceStartArgsForSpec returns the docker argv to start one
// service detached on the shared localci-net network (aliased
// by service name, so steps reach it as e.g. "postgres"),
// including its env, ports and healthcheck. The spec-hash label
// binds reuse to the full spec (see ensureService).

// serviceSpecHash hashes the full service spec (image, env
// names+values, ports, health/readiness). Env values are hashed,
// never stored in the label.
func serviceSpecHash(spec ServiceSpec) string {
	h := sha256.New()
	for _, part := range append([]string{spec.Name, spec.Image, spec.HealthCmd, spec.ReadyTCP, spec.ReadyHTTP},
		append(append([]string{}, spec.Env...), spec.Ports...)...) {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

const serviceSpecLabel = "localci.spec-hash"

func ServiceStartArgsForSpec(spec ServiceSpec) []string {
	args := []string{"run", "-d", "--name", spec.ContainerName(),
		"--label", serviceSpecLabel + "=" + serviceSpecHash(spec),
		"--network", ServiceNetwork, "--network-alias", spec.Name,
		"--pids-limit", "1024", "--memory", "4g"}
	for _, e := range spec.Env {
		name, _, _ := strings.Cut(e, "=")
		if name == "" || clientControlEnv(name) {
			continue
		}
		args = append(args, "-e", name) // value via client env, never argv
	}
	for _, p := range spec.Ports {
		if strings.TrimSpace(p) != "" {
			args = append(args, "-p", p)
		}
	}
	if spec.HealthCmd != "" {
		args = append(args, "--health-cmd", spec.HealthCmd)
	}
	return append(args, spec.Image)
}

// ServiceStartCommands returns the docker commands to start all
// services. (Collision validation happens in Run; this is the
// display/compat view.)
func (o Options) ServiceStartCommands() [][]string {
	specs, err := o.EffectiveServiceSpecs()
	if err != nil {
		// Fall back to per-entry args so dry-run display still
		// works; Run itself reports the collision.
		var out [][]string
		for _, s := range o.Services {
			if strings.TrimSpace(s) != "" {
				out = append(out, ServiceStartArgs(s))
			}
		}
		return out
	}
	var out [][]string
	for _, spec := range specs {
		out = append(out, ServiceStartArgsForSpec(spec))
	}
	return out
}

func envNamesOf(env []string) []string {
	var out []string
	for _, e := range env {
		name, _, _ := strings.Cut(e, "=")
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}

func randomSuffix() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}

// DryRunString renders the docker command as a human would type
// it, with env values masked (names only — values are never
// printed, even in --dry-run output).
func DryRunString(o Options, image string) (string, error) {
	args, err := BuildArgs(o, image)
	if err != nil {
		return "", err
	}
	return "docker " + maskedArgsString(args), nil
}

// maskedArgsString renders docker argv with -e values masked.
func maskedArgsString(args []string) string {
	parts := make([]string, 0, len(args))
	for i, a := range args {
		if i > 0 && args[i-1] == "-e" {
			name, _, _ := strings.Cut(a, "=")
			if strings.Contains(a, "=") {
				parts = append(parts, shellQuote(name+"=***"))
			} else {
				parts = append(parts, shellQuote(a))
			}
			continue
		}
		parts = append(parts, shellQuote(a))
	}
	return strings.Join(parts, " ")
}

// tailWriter captures the last capBytes written to it, for
// infrastructure-failure detection without buffering a whole
// run's output twice.
type tailWriter struct {
	buf []byte
	cap int
}

func (w *tailWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	if len(w.buf) > w.cap {
		w.buf = append([]byte{}, w.buf[len(w.buf)-w.cap:]...)
	}
	return len(p), nil
}

func (w *tailWriter) String() string { return string(w.buf) }

// lockedWriter serialises writes to an underlying writer so
// exec's stdout/stderr copy goroutines can share one sink.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// Run executes the container run, streaming its output to
// stdout and stderr. It returns the container command's exit
// code (128+signal when the docker process dies by signal —
// never negative). Docker infrastructure failures return
// (2, *InfraError) or ErrDockerMissing instead of a code: the
// command never ran, so there is no outcome to report or
// cache. When DryRun is set, it prints the docker commands and
// returns 0 without running anything.
func Run(o Options, stdout, stderr io.Writer) (int, error) {
	return RunContext(context.Background(), o, stdout, stderr)
}

// RunContext is Run with a caller context: cancellation or the
// run timeout kills the docker client and removes the container.
func RunContext(ctx context.Context, o Options, stdout, stderr io.Writer) (int, error) {
	image, source, err := ResolveImage(o)
	if err != nil {
		return 2, err
	}
	specs, err := o.EffectiveServiceSpecs()
	if err != nil {
		return 2, err
	}
	// Validate the main run's args before starting anything:
	// a bad image/shell/workdir must not leave services
	// running for a run that never happens.
	if _, err := BuildArgs(o, image); err != nil {
		return 2, err
	}
	if o.DryRun {
		for _, spec := range specs {
			fmt.Fprintf(stdout, "# service %s: docker %s\n", spec.Name, maskedArgsString(ServiceStartArgsForSpec(spec)))
			fmt.Fprintf(stdout, "# service %s spec: env names %s, ports %s, health-cmd %q (values never printed; workflow-derived env/ports/health-cmd are applied only for services you pass with --service)\n",
				spec.Name, strings.Join(envNamesOf(spec.Env), ","), strings.Join(spec.Ports, ","), spec.HealthCmd)
		}
		s, err := DryRunString(o, image)
		if err != nil {
			return 2, err
		}
		fmt.Fprintf(stdout, "# image: %s (%s)\n%s\n", image, source, s)
		if note := imageSourceNote(image, source); note != "" {
			fmt.Fprintf(stdout, "# note: %s\n", note)
		}
		if strings.TrimSpace(o.Shell) == "" {
			fmt.Fprintf(stdout, "# shell: bash -e if the image has bash, else sh -e (probed at run time)\n")
		}
		if len(specs) > 0 {
			fmt.Fprintf(stdout, "# services are left running — stop them with: docker rm -f %s\n", specContainerNames(specs))
		}
		return 0, nil
	}
	docker, err := exec.LookPath("docker")
	if err != nil {
		return 2, ErrDockerMissing
	}
	// Resolve the shell: probe the image for bash once
	// (cached per image), falling back to sh -e.
	if strings.TrimSpace(o.Shell) == "" {
		hasBash, err := probeBash(docker, image, o.Hardened)
		if err != nil {
			return 2, err
		}
		o.bashAvailable = &hasBash
	}
	args, err := BuildArgs(o, image)
	if err != nil {
		return 2, err
	}
	if len(specs) > 0 {
		if err := ensureNetwork(docker, stderr); err != nil {
			return 2, err
		}
		for _, spec := range specs {
			if err := ensureService(docker, spec, stderr); err != nil {
				return 2, err
			}
		}
	}
	fmt.Fprintf(stderr, "localci run: image %s (%s)\n", image, source)
	if note := imageSourceNote(image, source); note != "" {
		fmt.Fprintf(stderr, "localci run: note: %s\n", note)
	}
	if !o.Hardened {
		absDir, _ := filepath.Abs(o.Dir)
		fmt.Fprintf(stderr, "localci run: warning: %s is mounted read-write at /work — the command can modify your working tree (use --dry-run to preview)\n", absDir)
	}
	for _, spec := range specs {
		fmt.Fprintf(stderr, "localci run: service %s (%s): env names %s, ports %s, health-cmd %q\n",
			spec.Name, spec.Image, strings.Join(envNamesOf(spec.Env), ","), strings.Join(spec.Ports, ","), spec.HealthCmd)
	}
	timeout := o.Timeout
	if timeout <= 0 {
		if o.Hardened {
			timeout = 10 * time.Minute
		} else {
			timeout = 2 * time.Hour
		}
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// Named container so a timeout/cancel can remove it (killing
	// the docker client alone leaves the container running).
	name := "localci-run-" + randomSuffix()
	args = append([]string{args[0], "--name", name}, args[1:]...)
	tail := &tailWriter{cap: 64 * 1024}
	cmd := exec.CommandContext(rctx, docker, args...)
	cmd.Env = clientEnv(o.Env, o.effectiveGOOS() != "windows")
	cmd.Stdout = stdout
	cmd.Stderr = io.MultiWriter(stderr, tail)
	cmd.Stdin = os.Stdin
	cmd.WaitDelay = 5 * time.Second
	runErr := cmd.Run()
	if rctx.Err() != nil {
		killCtx, killCancel := context.WithTimeout(context.Background(), 15*time.Second)
		_ = exec.CommandContext(killCtx, docker, "rm", "-f", name).Run()
		killCancel()
		return 2, &InfraError{Msg: fmt.Sprintf("container run timed out after %s (container %s removed)", timeout, name), Err: rctx.Err()}
	}
	if len(specs) > 0 {
		fmt.Fprintf(stderr, "localci run: services left running: %s (docker rm -f %s to stop)\n", specContainerNames(specs), specContainerNames(specs))
	}
	if runErr != nil {
		if ee, ok := runErr.(*exec.ExitError); ok {
			code := normalizeExitCode(ee)
			if isInfraFailure(code, tail.String()) {
				return 2, &InfraError{Msg: fmt.Sprintf("docker infrastructure failure (exit %d) — the command did not run; check the Docker daemon and image availability", code), Err: runErr}
			}
			return code, nil
		}
		return 2, &InfraError{Msg: "could not run docker", Err: runErr}
	}
	return 0, nil
}

// imageSourceNote warns when the image came from a Dockerfile
// or a CI fingerprint rather than an explicit flag: those
// describe an environment, and the user should know the run
// is approximating it.
func imageSourceNote(image, source string) string {
	if strings.Contains(source, "Dockerfile") || strings.Contains(source, "CI ") || strings.Contains(source, "CI runner") {
		return fmt.Sprintf("image %s came from %s — the run approximates that environment; pass --image to override", image, source)
	}
	return ""
}

var bashProbeCache = struct {
	sync.Mutex
	byImage map[string]bool
}{byImage: map[string]bool{}}

// probeBash reports whether the image has bash, via
// `docker run --rm <image> sh -c 'command -v bash'`, cached
// per image for the process. A daemon/pull failure during
// the probe is an InfraError, not a silent sh fallback.
func probeBash(docker, image string, hardened bool) (bool, error) {
	bashProbeCache.Lock()
	if v, ok := bashProbeCache.byImage[image]; ok {
		bashProbeCache.Unlock()
		return v, nil
	}
	bashProbeCache.Unlock()
	probeArgs := []string{"run", "--rm"}
	if hardened {
		probeArgs = append(probeArgs, "--network", "none", "--cap-drop", "ALL",
			"--security-opt", "no-new-privileges", "--pids-limit", "64",
			"--memory", "512m", "--entrypoint", "sh")
	}
	probeArgs = append(probeArgs, image, "-c", "command -v bash")
	if !hardened {
		// Non-hardened probe keeps the image entrypoint path:
		// docker run --rm <image> sh -c 'command -v bash'.
		probeArgs = []string{"run", "--rm", image, "sh", "-c", "command -v bash"}
	}
	pctx, pcancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer pcancel()
	cmd := exec.CommandContext(pctx, docker, probeArgs...)
	var errBuf strings.Builder
	cmd.Stderr = &errBuf
	err := cmd.Run()
	has := err == nil
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && isInfraFailure(normalizeExitCode(ee), errBuf.String()) {
			return false, &InfraError{Msg: "docker infrastructure failure while probing image " + image + " for bash", Err: err}
		}
	}
	bashProbeCache.Lock()
	bashProbeCache.byImage[image] = has
	bashProbeCache.Unlock()
	return has, nil
}

// ensureNetwork creates the shared service network when it
// does not exist yet.
func ensureNetwork(docker string, stderr io.Writer) error {
	cmd := exec.Command(docker, "network", "inspect", ServiceNetwork)
	var errBuf strings.Builder
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err == nil {
		return nil
	} else if ee, ok := err.(*exec.ExitError); ok && isInfraFailure(normalizeExitCode(ee), errBuf.String()) {
		return &InfraError{Msg: "docker infrastructure failure inspecting network " + ServiceNetwork, Err: err}
	}
	create := exec.Command(docker, "network", "create", ServiceNetwork)
	var createErr strings.Builder
	create.Stdout = stderr
	create.Stderr = &createErr
	if err := create.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok && isInfraFailure(normalizeExitCode(ee), createErr.String()) {
			return &InfraError{Msg: "docker infrastructure failure creating network " + ServiceNetwork, Err: err}
		}
		// A racing create (already exists) is fine.
		if strings.Contains(strings.ToLower(createErr.String()), "already exists") {
			return nil
		}
		return fmt.Errorf("creating network %s: %w", ServiceNetwork, err)
	}
	fmt.Fprintf(stderr, "localci run: created network %s for services\n", ServiceNetwork)
	return nil
}

// ensureServiceOnNetwork connects an already-existing service
// container to the shared network when it is not on it yet
// (containers created before the network existed).
func ensureServiceOnNetwork(docker string, spec ServiceSpec, st serviceState) error {
	if st.onNetwork {
		return nil
	}
	cmd := exec.Command(docker, "network", "connect", "--alias", spec.Name, ServiceNetwork, spec.ContainerName())
	var errBuf strings.Builder
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		if strings.Contains(strings.ToLower(errBuf.String()), "already exists") {
			return nil
		}
		if ee, ok := err.(*exec.ExitError); ok && isInfraFailure(normalizeExitCode(ee), errBuf.String()) {
			return &InfraError{Msg: "docker infrastructure failure connecting service " + spec.Name + " to network " + ServiceNetwork, Err: err}
		}
		return fmt.Errorf("connecting service %s to network %s: %w", spec.Name, ServiceNetwork, err)
	}
	return nil
}

func specContainerNames(specs []ServiceSpec) string {
	var names []string
	for _, s := range specs {
		names = append(names, s.ContainerName())
	}
	return strings.Join(names, " ")
}

type serviceState struct {
	exists    bool
	running   bool
	image     string
	health    string // "", "starting", "healthy", "unhealthy"
	onNetwork bool   // attached to ServiceNetwork
	specHash  string // localci.spec-hash label, "" when absent (legacy/foreign)
}

// inspectService reads a service container's state via docker
// inspect. A missing container is exists=false, not an error;
// daemon failures are InfraErrors.
func inspectService(docker, containerName string) (serviceState, error) {
	cmd := exec.Command(docker, "inspect", "-f",
		"{{.State.Running}}|{{.Config.Image}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}|{{range $k, $v := .NetworkSettings.Networks}}{{$k}},{{end}}|{{index .Config.Labels \"localci.spec-hash\"}}",
		containerName)
	var out, errBuf strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			if isInfraFailure(normalizeExitCode(ee), errBuf.String()) {
				return serviceState{}, &InfraError{Msg: "docker infrastructure failure while inspecting service " + containerName, Err: err}
			}
			return serviceState{exists: false}, nil // no such container
		}
		return serviceState{}, &InfraError{Msg: "could not run docker inspect", Err: err}
	}
	parts := strings.Split(strings.TrimSpace(out.String()), "|")
	st := serviceState{exists: true}
	if len(parts) > 0 {
		st.running = parts[0] == "true"
	}
	if len(parts) > 1 {
		st.image = parts[1]
	}
	if len(parts) > 2 {
		st.health = parts[2]
	}
	if len(parts) > 3 {
		for _, n := range strings.Split(parts[3], ",") {
			if n == ServiceNetwork {
				st.onNetwork = true
			}
		}
	}
	if len(parts) > 4 {
		st.specHash = strings.TrimSpace(parts[4])
		if st.specHash == "<no value>" {
			st.specHash = ""
		}
	}
	return st, nil
}

// ensureService makes sure one service container is running
// and ready: an existing container is reused/started ONLY when
// its spec-hash label matches the full requested spec (image,
// env, ports, health) — same image with different env/ports is
// a different service and must never be silently reused (stale
// credentials/ports from another project/run). A mismatch (or a
// legacy/foreign container with no label) is an error naming
// the stop command; LocalCI never kills it implicitly.
func ensureService(docker string, spec ServiceSpec, stderr io.Writer) error {
	cn := spec.ContainerName()
	st, err := inspectService(docker, cn)
	if err != nil {
		return err
	}
	if st.exists {
		if st.image != "" && st.image != spec.Image {
			return fmt.Errorf("service %s is already running with image %s, but this run needs %s — stop it first with: docker rm -f %s", spec.Name, st.image, spec.Image, cn)
		}
		if st.specHash != serviceSpecHash(spec) {
			return fmt.Errorf("service %s (%s) already exists with a different spec (env/ports/health differ, or it predates spec labelling) — refusing to reuse it; stop it first with: docker rm -f %s", spec.Name, cn, cn)
		}
		if st.running {
			fmt.Fprintf(stderr, "localci run: service %s already running (%s) — reusing\n", spec.Name, cn)
			if err := ensureServiceOnNetwork(docker, spec, st); err != nil {
				return err
			}
			return waitServiceReady(docker, spec, stderr)
		}
		cmd := exec.Command(docker, "start", cn)
		var errBuf strings.Builder
		cmd.Stdout = stderr
		cmd.Stderr = &errBuf
		if err := cmd.Run(); err != nil {
			if ee, ok := err.(*exec.ExitError); ok && isInfraFailure(normalizeExitCode(ee), errBuf.String()) {
				return &InfraError{Msg: "docker infrastructure failure starting service " + spec.Name, Err: err}
			}
			return fmt.Errorf("starting service %s (%s): %w", spec.Name, cn, err)
		}
		fmt.Fprintf(stderr, "localci run: service %s started (%s)\n", spec.Name, cn)
		if err := ensureServiceOnNetwork(docker, spec, st); err != nil {
			return err
		}
		return waitServiceReady(docker, spec, stderr)
	}
	args := ServiceStartArgsForSpec(spec)
	cmd := exec.Command(docker, args...)
	cmd.Env = clientEnv(spec.Env, false)
	tail := &tailWriter{cap: 64 * 1024}
	// Stdout and stderr share one destination but exec copies
	// them from separate goroutines — serialise the writes.
	locked := &lockedWriter{w: stderr}
	cmd.Stdout = locked
	cmd.Stderr = io.MultiWriter(locked, tail)
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok && isInfraFailure(normalizeExitCode(ee), tail.String()) {
			return &InfraError{Msg: "docker infrastructure failure starting service " + spec.Name, Err: err}
		}
		return fmt.Errorf("starting service %s (%s): %w (stop any conflicting container with docker rm -f %s)", spec.Name, cn, err, cn)
	}
	fmt.Fprintf(stderr, "localci run: service %s started (%s)\n", spec.Name, cn)
	return waitServiceReady(docker, spec, stderr)
}

// serviceReadyTimeout bounds readiness waiting.
const serviceReadyTimeout = 30 * time.Second

// waitServiceReady waits until the service is ready: a Docker
// healthcheck status when one exists, else the spec's TCP or
// HTTP probe, else a short delay plus a still-running check.
// A container that exits during startup is an error.
func waitServiceReady(docker string, spec ServiceSpec, stderr io.Writer) error {
	cn := spec.ContainerName()
	deadline := time.Now().Add(serviceReadyTimeout)
	// Short initial delay: most services need a moment before
	// any probe is meaningful.
	time.Sleep(300 * time.Millisecond)
	for {
		st, err := inspectService(docker, cn)
		if err != nil {
			return err
		}
		if st.exists && !st.running {
			return fmt.Errorf("service %s (%s) exited during startup — inspect it with: docker logs %s", spec.Name, cn, cn)
		}
		switch st.health {
		case "healthy":
			fmt.Fprintf(stderr, "localci run: service %s is healthy\n", spec.Name)
			return nil
		case "unhealthy":
			return fmt.Errorf("service %s (%s) reports unhealthy — inspect it with: docker logs %s", spec.Name, cn, cn)
		case "starting":
			// keep waiting
		default:
			// No Docker healthcheck: probe directly, or accept
			// the still-running check after the initial delay.
			if spec.ReadyTCP != "" {
				if tcpReady(spec.ReadyTCP) {
					return nil
				}
			} else if spec.ReadyHTTP != "" {
				if httpReady(spec.ReadyHTTP) {
					return nil
				}
			} else if st.exists && st.running {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("service %s (%s) did not become ready within %s — inspect it with: docker logs %s", spec.Name, cn, serviceReadyTimeout, cn)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func tcpReady(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func httpReady(url string) bool {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode < 500
}

// shellJoin joins a command for sh -c, quoting each word.
func shellJoin(words []string) string {
	quoted := make([]string, len(words))
	for i, w := range words {
		quoted[i] = shellQuote(w)
	}
	return strings.Join(quoted, " ")
}

// shellQuote quotes one word for POSIX sh.
func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	if !strings.ContainsAny(s, " \t\n\"'\\$`!*?~#()[]{}<>|&;") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}
