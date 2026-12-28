// Command localci is a local-first CI debugger.
//
//	Find out locally why CI will fail — before you push.
//
//	localci capture > local.json     # on your laptop
//	localci capture > ci.json        # in CI
//	localci diff local.json ci.json  # shows the exact mismatch
//
// Exit codes: 0 = no differences (diff) / success (capture),
// 1 = differences found, 2 = usage or I/O error.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/Ciago-Technologies/local-ci/internal/container"
	"github.com/Ciago-Technologies/local-ci/internal/fingerprint"
	"github.com/Ciago-Technologies/local-ci/internal/hermetic"
	"github.com/Ciago-Technologies/local-ci/internal/review"
	"github.com/Ciago-Technologies/local-ci/internal/serve"
	"github.com/Ciago-Technologies/local-ci/internal/workflow"
)

const version = "0.17.3"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "--help", "-h", "help":
		usage()
	case "--version", "-v", "version":
		fmt.Printf("localci %s\n", version)
	case "capture":
		os.Exit(runCapture(os.Args[2:]))
	case "diff":
		os.Exit(runDiff(os.Args[2:]))
	case "run":
		os.Exit(runRun(os.Args[2:]))
	case "cache":
		os.Exit(runCache(os.Args[2:]))
	case "fingerprint":
		os.Exit(runFingerprintCmd(os.Args[2:]))
	case "cache-inputs":
		os.Exit(runCacheInputs(os.Args[2:]))
	case "cache-key":
		os.Exit(runCacheKey(os.Args[2:]))
	case "flaky":
		os.Exit(runFlaky(os.Args[2:]))
	case "replay":
		os.Exit(runReplay(os.Args[2:]))
	case "review":
		os.Exit(runReview(os.Args[2:]))
	case "index":
		os.Exit(runIndex(os.Args[2:]))
	case "serve":
		os.Exit(runServe(os.Args[2:]))
	default:
		fmt.Fprintf(os.Stderr, "localci: unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Print(`localci — find out locally why CI will fail, before you push.

Usage:
  localci --help                  Show this help
  localci --version               Show version
  localci capture [--dir DIR] [-o FILE] [--include-values VAR,...]
                                  Capture an environment fingerprint as JSON.
                                  Writes to stdout unless -o is given.
                                  --include-values records values only for
                                  the named vars (e.g. NODE_ENV,TZ).
  localci diff [--json] [--sarif] [--sarif-out FILE] [--workflows DIR] [--show-unused] <a.json> <b.json>
                                  Compare two fingerprints. Exits 1 when
                                  differences are found, 0 when they match.
                                  --workflows hides differences in things
                                  no workflow job uses (false positives).
                                  --sarif writes SARIF 2.1.0 for code
                                  scanning; -o FILE is its output file.
  localci diff [--json] [--baseline-dir DIR] <ci.json>
                                  Pick the baseline from DIR that best
                                  matches the CI fingerprint (matrix
                                  support: one baseline per OS/runtime
                                  cell), then compare. Warns when the
                                  baseline is older than 30 days.
  localci run [--image IMG] [--dir DIR] [--fingerprint ci.json]
              [--env NAME[=VALUE] ...] [--service IMAGE ...] [--dry-run] -- <command...>
                                  Run one command in a Docker container
                                  matching the CI environment. The repo
                                  is mounted at /work; the exit code is
                                  the command's. Docker is required.
                                  --service starts a service image
                                  detached first (e.g. postgres:16),
                                  left running afterwards.
  localci run --workflow FILE --job JOB --step NAME [--dir DIR]
              [--env ...] [--dry-run]
                                  Run one workflow step's run: script
                                  in the matching container. Only run:
                                  steps — uses: steps can't run here.
  localci run --cache [--cache-dir DIR] [--cache-inputs GLOB ...]
              [--cache-artifacts DIR] [--junit FILE] [--quarantine]
              [--name JOB] -- <command...>
                                  Hermetic run: the result is cached
                                  by the exact environment fingerprint
                                  + job + the working tree the job
                                  reads (every tracked and untracked
                                  non-ignored file) + env values
                                  (hashed, never stored) + services.
                                  --cache-inputs adds extra globs
                                  (** supported). A hit replays the
                                  stored outcome without running.
                                  Every real (non-dry-run) run is
                                  recorded in .localci/history.jsonl.
                                  --junit (or
                                  go test -json) records per-test
                                  results; --quarantine exits 0 when
                                  only quarantined tests fail and
                                  the test evidence is complete.
  localci cache list [--dir DIR]  List cached job results
                                  (corrupt entries are shown).
  localci cache prune [--older-than 30d] [--dir DIR]
                                  Drop cache entries older than the
                                  age (0 drops all; corrupt entries
                                  are always dropped).
  localci flaky [--runs N] [--dir DIR] [--json]
                                  Report tests/jobs that passed and
                                  failed under the same fingerprint +
                                  commit (flaky), plus quarantined
                                  entries now stable-passing.
  localci flaky quarantine [--min-flips 2] [--dir DIR]
                                  Write .localci/quarantine.yaml for
                                  flaky entries at/above the flip
                                  threshold.
  localci replay --last-failed [--dry-run] [--dir DIR]
  localci replay --job JOB [--dry-run] [--dir DIR]
  localci replay --fingerprint ci.json --job JOB [--dry-run] [-- <command...>]
  localci replay --from-platform bundle.json [--step STEP]
                 [--jobspec spec.json] [--dry-run] [--dir DIR]
                                  Re-run a failed job locally in a
                                  container matching its recorded
                                  fingerprint (recorded image when
                                  available, else from recorded
                                  runtimes; TZ/locale/services
                                  applied), then show the
                                  fingerprint diff. --job replays
                                  the job's latest command under
                                  its failed run's environment.
                                  --from-platform replays a
                                  platform JobResult bundle
                                  (image_actual verbatim; first
                                  failed step by default).
  localci review [--staged] [--base REF] [--pr] [--json] [--fix]
                 [--fail-on LEVEL] [--no-model] [--no-context] [--dir DIR]
                                  Review a diff before you push:
                                  deterministic rules + linters +
                                  cross-file checks, then a model
                                  pass (Ollama/BYOK) with repo
                                  context, evidence checks and
                                  verification. Exits 1 on findings
                                  at/above --fail-on (default
                                  warning). --no-context disables
                                  the repo index for this run.
  localci index [--status] [--rebuild] [--dir DIR]
                                  Build/refresh the local repo
                                  index (.localci/index/) used for
                                  review context and cross-file
                                  checks. Refresh is incremental
                                  (content-hash based). --status
                                  reports index state without
                                  rebuilding; --rebuild forces a
                                  full rebuild.
  localci review --eval DIR       Score the reviewer on golden
                                  fixtures (precision/recall/F1).
  localci serve --config serve.yaml [--check]
                                  Always-on review service: GitLab
                                  webhooks trigger automatic MR
                                  reviews + @localci commands with
                                  no per-repo CI config. --check
                                  validates config/token/provider
                                  and exits. See docs/SERVE.md.
  localci review --dismiss ID     Dismiss a finding by ID from the
                                  last review (adds a learning).
  localci fingerprint hash [--fingerprint FILE] [FILE]
                                  Print the fingerprint's canonical
                                  hash + canonical JSON (contract
                                  command; reads stdin without FILE).
  localci cache-inputs [--dir DIR] [--workflow FILE]
              [--cache-inputs GLOB ...]
                                  Print the cache input set (path
                                  -> content hash) exactly as
                                  run --cache collects it.
  localci cache-key               Read a JSON cache-key request on
                                  stdin; print the cache key, env
                                  hashes and key material. See
                                  docs/CONTRACTS.md.

run/replay accept --error-json (or LOCALCI_ERROR_JSON=1): on
failure one final stderr line "localci-error: {json}" classifies
the failure (usage_error | infra_failure |
executed_command_failed, with the command's real exit code).
Exit codes are unchanged with or without it.

No secrets by default: LocalCI records env var names only;
values only for vars you explicitly name with --include-values
(never name a secret — opted-in values appear in diffs).
`)
}

func runCapture(args []string) int {
	fs := flag.NewFlagSet("capture", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dir := fs.String("dir", ".", "directory to fingerprint (repo root)")
	outPath := fs.String("o", "", "write JSON to FILE instead of stdout")
	includeValues := fs.String("include-values", "", "comma-separated env var names whose values to record (e.g. NODE_ENV,TZ)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "localci capture: takes no positional arguments%s\n", positionalFlagHint(fs.Args()))
		return 2
	}

	var opts fingerprint.CaptureOptions
	if *includeValues != "" {
		opts.IncludeValues = strings.Split(*includeValues, ",")
		for _, name := range opts.IncludeValues {
			if name = strings.TrimSpace(name); name != "" && fingerprint.IsSecretLikeEnvName(name) {
				fmt.Fprintf(os.Stderr, "localci capture: WARNING: --include-values %s looks like a secret — its value will be recorded in the fingerprint; do not commit or share the file\n", name)
			}
		}
	}
	fp, err := fingerprint.CaptureWithOptions(*dir, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "localci capture: %v\n", err)
		return 2
	}
	data, err := json.MarshalIndent(fp, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "localci capture: %v\n", err)
		return 2
	}
	data = append(data, '\n')
	if *outPath == "" {
		if _, err := os.Stdout.Write(data); err != nil {
			fmt.Fprintf(os.Stderr, "localci capture: writing fingerprint: %v\n", err)
			return 2
		}
		return 0
	}
	if parent := filepath.Dir(*outPath); parent != "." && parent != "" {
		if err := os.MkdirAll(parent, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "localci capture: %v\n", err)
			return 2
		}
	}
	perm := os.FileMode(0o644)
	if len(fp.EnvValues) > 0 {
		// The file carries opted-in env values: owner-only.
		perm = 0o600
	}
	if err := os.WriteFile(*outPath, data, perm); err != nil {
		fmt.Fprintf(os.Stderr, "localci capture: %v\n", err)
		return 2
	}
	if perm == 0o600 {
		// WriteFile keeps an existing file's mode; enforce.
		if err := os.Chmod(*outPath, perm); err != nil {
			fmt.Fprintf(os.Stderr, "localci capture: %v\n", err)
			return 2
		}
	}
	return 0
}

// positionalFlagHint explains the common "flags after files"
// mistake when a positional argument looks like a flag.
func positionalFlagHint(args []string) string {
	for _, a := range args {
		if strings.HasPrefix(a, "-") && a != "-" {
			return " (flags must come before file arguments)"
		}
	}
	return ""
}

func runDiff(args []string) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "print differences as JSON")
	sarif := fs.Bool("sarif", false, "print differences as SARIF 2.1.0 (for GitHub code scanning / GitLab)")
	sarifOut := fs.String("sarif-out", "", "write SARIF to FILE (with --sarif)")
	outPath := fs.String("o", "", "write SARIF to FILE (with --sarif; same as --sarif-out)")
	workflowsDir := fs.String("workflows", "", "workflow directory (e.g. .github/workflows) — hide differences in things no job uses")
	showUnused := fs.Bool("show-unused", false, "with --workflows, show the hidden differences too")
	baselineDir := fs.String("baseline-dir", "", "pick the baseline from DIR that best matches the CI fingerprint (matrix support); takes one positional arg, the CI fingerprint")
	ignore := fs.String("ignore", "", "comma-separated diff fields to drop, e.g. git_commit (a baseline's commit always differs from a PR head, so the Action ignores it)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *asJSON && *sarif {
		fmt.Fprintln(os.Stderr, "localci diff: --json and --sarif cannot be used together")
		return 2
	}
	if (*sarifOut != "" || *outPath != "") && !*sarif {
		fmt.Fprintln(os.Stderr, "localci diff: --sarif-out/-o needs --sarif")
		return 2
	}
	if *sarifOut != "" && *outPath != "" {
		fmt.Fprintln(os.Stderr, "localci diff: give only one of --sarif-out and -o")
		return 2
	}
	if *showUnused && *workflowsDir == "" {
		fmt.Fprintln(os.Stderr, "localci diff: --show-unused needs --workflows")
		return 2
	}

	var a, b *fingerprint.Fingerprint
	var pickedBaseline string
	var err error
	if *baselineDir != "" {
		if fs.NArg() != 1 {
			fmt.Fprintf(os.Stderr, "localci diff: usage: localci diff --baseline-dir DIR <ci.json>%s\n", positionalFlagHint(fs.Args()))
			return 2
		}
		b, err = loadFingerprint(fs.Arg(0))
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci diff: %v\n", err)
			return 2
		}
		var baselineWarnings []string
		pickedBaseline, a, baselineWarnings, err = fingerprint.PickBaselineWithWarnings(*baselineDir, b)
		for _, w := range baselineWarnings {
			fmt.Fprintf(os.Stderr, "localci diff: warning: %s\n", w)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci diff: %v\n", err)
			return 2
		}
		if !*asJSON {
			fmt.Fprintf(os.Stderr, "Baseline: %s\n", pickedBaseline)
		}
	} else {
		if fs.NArg() != 2 {
			fmt.Fprintf(os.Stderr, "localci diff: usage: localci diff [--json] [--workflows DIR] <a.json> <b.json>%s\n", positionalFlagHint(fs.Args()))
			return 2
		}
		a, err = loadFingerprint(fs.Arg(0))
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci diff: %v\n", err)
			return 2
		}
		b, err = loadFingerprint(fs.Arg(1))
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci diff: %v\n", err)
			return 2
		}
	}

	// Baseline staleness is a warning, not a difference, and
	// applies only in baseline mode.
	if *baselineDir != "" {
		if w := fingerprint.StalenessWarningForFile(a, fingerprint.BaselineMaxAgeDays, pickedBaseline); w != "" {
			fmt.Fprintln(os.Stderr, w)
		}
	}

	diffs, notes := fingerprint.DiffWithNotes(a, b)
	for _, n := range notes {
		fmt.Fprintf(os.Stderr, "localci diff: note: %s\n", n)
	}
	if *ignore != "" {
		var ignoreWarnings []string
		diffs, ignoreWarnings = fingerprint.IgnoreFieldsWithWarnings(diffs, strings.Split(*ignore, ","))
		for _, w := range ignoreWarnings {
			fmt.Fprintf(os.Stderr, "localci diff: warning: %s\n", w)
		}
	}
	var hidden []fingerprint.Difference
	if *workflowsDir != "" {
		// An explicit --workflows that cannot be read is an
		// error: the user asked for workflow-aware filtering
		// and silently showing everything would mislead.
		usage, err := workflow.ParseDir(*workflowsDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci diff: cannot read workflows in %s: %v\n", *workflowsDir, err)
			return 2
		}
		for _, w := range usage.Warnings {
			fmt.Fprintf(os.Stderr, "localci diff: warning: %s\n", w)
		}
		if usage.HasWorkflows() {
			diffs, hidden = fingerprint.ApplyWorkflow(diffs, usage)
			if *showUnused {
				for i := range hidden {
					hidden[i].Hidden = true
				}
				diffs = append(diffs, hidden...)
				fingerprint.SortDifferences(diffs)
				hidden = nil
			}
		}
	}
	if *sarif {
		data, err := fingerprint.ToSARIF(diffs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci diff: %v\n", err)
			return 2
		}
		dest := *sarifOut
		if dest == "" {
			dest = *outPath
		}
		if dest != "" {
			if err := os.WriteFile(dest, append(data, '\n'), 0o644); err != nil {
				fmt.Fprintf(os.Stderr, "localci diff: %v\n", err)
				return 2
			}
		} else {
			fmt.Println(string(data))
		}
	} else if *asJSON {
		if diffs == nil {
			diffs = []fingerprint.Difference{}
		}
		data, err := json.MarshalIndent(diffs, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci diff: %v\n", err)
			return 2
		}
		fmt.Println(string(data))
	} else {
		aLabel := "local"
		if *baselineDir != "" {
			aLabel = "baseline"
		}
		fmt.Print(fingerprint.FormatHumanWithHidden(diffs, hidden, aLabel, "CI"))
	}
	if len(diffs) == 0 {
		return 0
	}
	return 1
}

// envFlag collects repeated --env flags.
type envFlag []string

func (e *envFlag) String() string { return strings.Join(*e, ",") }
func (e *envFlag) Set(v string) error {
	*e = append(*e, v)
	return nil
}

// runRun implements `localci run` (plain, workflow-step and
// hermetic --cache forms).
// runRun wraps runRunImpl with the CCR-2 structured error
// line (opt-in --error-json / LOCALCI_ERROR_JSON=1). Exit
// codes and stderr are unchanged without the flag.
func runRun(args []string) int {
	rep := newErrorReporter(args)
	code, fail := runRunImpl(args)
	rep.emit(fail, code)
	return code
}

func runRunImpl(args []string) (int, *failureInfo) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	image := fs.String("image", "", "container image (overrides all image selection)")
	dir := fs.String("dir", ".", "repo directory to mount at /work")
	fpPath := fs.String("fingerprint", "", "CI fingerprint JSON, used to pick the image")
	workflowFile := fs.String("workflow", "", "workflow file to take a step from")
	jobName := fs.String("job", "", "job name (with --workflow)")
	stepName := fs.String("step", "", "step name (with --workflow)")
	dryRun := fs.Bool("dry-run", false, "print the docker command instead of running it")
	runTimeout := fs.Duration("timeout", 0, "container run timeout (default 2h; the container is removed on expiry)")
	_ = fs.Bool("error-json", false, "on failure, emit one final structured error line (localci-error: {json}) to stderr; exit codes unchanged")
	useCache := fs.Bool("cache", false, "cache the result by fingerprint + job + working tree + env + services; a hit replays the stored outcome")
	cacheDir := fs.String("cache-dir", "", "cache directory (default <dir>/.localci/cache; relative paths resolve against --dir)")
	cacheArtifacts := fs.String("cache-artifacts", "", "directory whose contents are stored in the cache entry and restored on a hit (relative paths resolve against --dir)")
	junitPath := fs.String("junit", "", "JUnit XML file to read per-test results from after the run (relative paths resolve against --dir)")
	useQuarantine := fs.Bool("quarantine", false, "exit 0 when the only failing tests are quarantined and the test evidence is complete (.localci/quarantine.yaml)")
	runName := fs.String("name", "", "job name for cache/history (default: workflow job, else the command)")
	var envs envFlag
	fs.Var(&envs, "env", "env var to pass into the container: NAME (from host) or NAME=VALUE; repeatable")
	var services envFlag
	fs.Var(&services, "service", "service image to start detached first, e.g. postgres:16 or db=postgres:16; repeatable, left running afterwards")
	var serviceEnvs envFlag
	fs.Var(&serviceEnvs, "service-env", "env var for service containers: NAME=VALUE (or NAME from host); repeatable, applied to every --service")
	var cacheInputs envFlag
	fs.Var(&cacheInputs, "cache-inputs", "glob of extra files the result depends on, added to the working-tree inputs (relative to --dir, ** supported); repeatable")
	if err := fs.Parse(args); err != nil {
		return 2, &failureInfo{kind: errKindUsage, msg: err.Error()}
	}
	if info, err := os.Stat(*dir); err != nil {
		fmt.Fprintf(os.Stderr, "localci run: cannot run in %s: %v\n", *dir, err)
		return 2, &failureInfo{kind: errKindUsage, msg: fmt.Sprintf("cannot run in %s: %v", *dir, err)}
	} else if !info.IsDir() {
		fmt.Fprintf(os.Stderr, "localci run: cannot run in %s: not a directory\n", *dir)
		return 2, &failureInfo{kind: errKindUsage, msg: fmt.Sprintf("cannot run in %s: not a directory", *dir)}
	}

	// Relative cache/artifact/JUnit paths resolve against
	// --dir, not the caller's cwd: the paths name things
	// inside the repo being run.
	cdir := *cacheDir
	if cdir == "" {
		cdir = filepath.Join(*dir, ".localci", "cache")
	} else {
		cdir = hermetic.ResolveAgainstDir(*dir, cdir)
	}
	artifactsDir := hermetic.ResolveAgainstDir(*dir, *cacheArtifacts)
	junitFile := hermetic.ResolveAgainstDir(*dir, *junitPath)

	if len(serviceEnvs) > 0 && len(services) == 0 {
		fmt.Fprintln(os.Stderr, "localci run: warning: --service-env has no effect without --service (no service containers will start)")
	}
	opts := container.Options{
		Image:      *image,
		Dir:        *dir,
		Env:        []string(envs),
		Services:   []string(services),
		ServiceEnv: []string(serviceEnvs),
		DryRun:     *dryRun,
		Timeout:    *runTimeout,
	}

	var serviceDefs map[string]workflow.ServiceDef
	if *workflowFile != "" {
		if *jobName == "" || *stepName == "" {
			fmt.Fprintln(os.Stderr, "localci run: --workflow needs --job and --step")
			return 2, &failureInfo{kind: errKindUsage, msg: "--workflow needs --job and --step"}
		}
		if fs.NArg() != 0 {
			fmt.Fprintln(os.Stderr, "localci run: with --workflow, give no command — the step's run: script is used")
			return 2, &failureInfo{kind: errKindUsage, msg: "with --workflow, give no command — the step's run: script is used"}
		}
		info, err := workflow.FindStep(*workflowFile, *jobName, *stepName)
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci run: %v\n", err)
			return 2, &failureInfo{kind: errKindUsage, msg: err.Error()}
		}
		opts.RunsOn = info.RunsOn
		opts.Command = []string{info.Step.Run}
		opts.Script = true
		opts.WorkDir = info.Step.WorkingDirectory
		opts.Shell = info.Step.Shell
		for k, v := range info.Step.Env {
			opts.Env = append(opts.Env, k+"="+v)
		}
		if len(info.Step.SkippedEnv) > 0 {
			fmt.Fprintf(os.Stderr, "localci run: warning: env %s reference secrets or expressions — pass them with --env NAME=VALUE\n", strings.Join(info.Step.SkippedEnv, ", "))
		}
		for _, w := range info.Step.Warnings {
			fmt.Fprintf(os.Stderr, "localci run: warning: %s\n", w)
		}
		serviceDefs = map[string]workflow.ServiceDef{}
		for _, def := range info.ServiceDefs {
			serviceDefs[def.Name] = def
		}
		if len(info.Services) > 0 && len(services) == 0 {
			fmt.Fprintf(os.Stderr, "localci run: warning: job uses services (%s) — localci run does not start them unless you pass --service <image>; start them yourself first\n", strings.Join(info.Services, ", "))
		}
	} else {
		if fs.NArg() == 0 {
			fmt.Fprintln(os.Stderr, "localci run: usage: localci run [--image IMG] [--dry-run] -- <command...>")
			return 2, &failureInfo{kind: errKindUsage, msg: "usage: localci run [--image IMG] [--dry-run] -- <command...>"}
		}
		opts.Command = fs.Args()
	}
	if serviceDefs == nil {
		serviceDefs = workflowServiceDefs(*dir)
	}
	opts.ServiceSpecs = enrichServiceSpecs([]string(services), serviceDefs)

	if *fpPath != "" {
		fp, err := loadFingerprint(*fpPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci run: %v\n", err)
			return 2, &failureInfo{kind: errKindUsage, msg: err.Error()}
		}
		opts.Fingerprint = fp
	}
	if opts.DockerfileImage == "" {
		// Local Dockerfile, for image selection when nothing else applies.
		var dfNote string
		opts.DockerfileImage, dfNote = fingerprint.DockerfileBaseWithNote(*dir)
		if dfNote != "" {
			fmt.Fprintf(os.Stderr, "localci run: note: %s\n", dfNote)
		}
	}

	job := *runName
	if job == "" {
		if *jobName != "" {
			job = *jobName
		} else {
			job = strings.Join(opts.Command, " ")
		}
	}

	// Hermetic identity: capture the environment this run
	// executes under, and hash the working tree the job reads.
	// The fingerprint hash + tree hash key the cache and group
	// history for flaky detection.
	localFP, fpErr := fingerprint.Capture(*dir)
	fpHash := ""
	if fpErr != nil {
		if *useCache {
			fmt.Fprintf(os.Stderr, "localci run: --cache needs a fingerprint, capture failed: %v\n", fpErr)
			return 2, &failureInfo{kind: errKindInfra, msg: fmt.Sprintf("--cache needs a fingerprint, capture failed: %v", fpErr)}
		}
		fmt.Fprintf(os.Stderr, "localci run: warning: fingerprint capture failed (%v) — history will have no fingerprint\n", fpErr)
	} else {
		fpHash, _ = fingerprint.Hash(localFP)
	}
	resolvedImage, _, imgErr := container.ResolveImage(opts)
	if imgErr != nil {
		// Fail before any cache lookup: a cached outcome
		// must not replay for an environment that cannot
		// run here (e.g. a non-Linux fingerprint).
		fmt.Fprintf(os.Stderr, "localci run: %v\n", imgErr)
		return 2, &failureInfo{kind: errKindUsage, msg: imgErr.Error()}
	}
	if _, err := container.BuildArgs(opts, resolvedImage); err != nil {
		fmt.Fprintf(os.Stderr, "localci run: %v\n", err)
		return 2, &failureInfo{kind: errKindUsage, msg: err.Error()}
	}

	envHashes := hermetic.EnvKeyHashes(opts.Env)
	envHash := hermetic.EnvHash(opts.Env)
	envNames := hermetic.EnvNamesOf(opts.Env)
	serviceImages := hermetic.SortedServiceImages([]string(services))
	serviceEntries := hermetic.ServiceEntries([]string(services))

	var inputs map[string]string
	treeHash := ""
	dirty := false
	if localFP != nil {
		var excludeFiles []string
		if junitFile != "" {
			excludeFiles = append(excludeFiles, junitFile)
		}
		res, err := hermetic.CollectInputsDetailed(*dir, localFP, *workflowFile, []string(cacheInputs),
			[]string{cdir, artifactsDir}, excludeFiles)
		if err != nil {
			if *useCache {
				fmt.Fprintf(os.Stderr, "localci run: %v\n", err)
				return 2, &failureInfo{kind: errKindInfra, msg: err.Error()}
			}
			fmt.Fprintf(os.Stderr, "localci run: warning: collecting tree inputs: %v\n", err)
		} else {
			inputs = res.Inputs
			for _, w := range res.Warnings {
				fmt.Fprintf(os.Stderr, "localci run: %s\n", w)
			}
			if res.Git {
				treeHash = hermetic.TreeHash(inputs)
				d, derr := hermetic.GitDirty(*dir, []string{cdir, artifactsDir}, excludeFiles)
				if derr == nil {
					dirty = d
				}
			}
		}
	}

	var cacheKey string
	if *useCache {
		var err error
		specs, specErr := opts.EffectiveServiceSpecs()
		if specErr != nil {
			fmt.Fprintf(os.Stderr, "localci run: %v\n", specErr)
			return 2, &failureInfo{kind: errKindUsage, msg: specErr.Error()}
		}
		cacheKey, err = hermetic.CacheKeyWithContext(fpHash, job, opts.Command, opts.Script, resolvedImage, inputs, envHashes, serviceImages, hermetic.KeyContext{
			WorkDir: opts.WorkDir, Shell: opts.Shell,
			ServiceDetail: hermetic.ServiceKeyDetail(specs),
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci run: %v\n", err)
			return 2, &failureInfo{kind: errKindInfra, msg: err.Error()}
		}
	}

	// Snapshot the quarantine list BEFORE anything runs or is
	// restored: the container mounts the repo read-write, so a
	// job (or restored artifacts) must not be able to rewrite
	// .localci/quarantine.yaml and excuse its own failures.
	quarantineSnap := snapshotQuarantine(*dir, *useQuarantine)

	// Dry-run is handled before any cache effect: it prints
	// the would-be command and the cache state, restores
	// nothing, records nothing, and exits 0.
	if *dryRun {
		if *useCache {
			entry, _, found, err := hermetic.CacheGetBound(cdir, cacheKey, hermetic.CacheEntry{Job: job, Command: opts.Command, Script: opts.Script, Image: resolvedImage, FingerprintHash: fpHash})
			if err != nil {
				fmt.Fprintf(os.Stderr, "localci run: %v\n", err)
				return 2, &failureInfo{kind: errKindInfra, msg: err.Error()}
			}
			if found {
				fmt.Fprintf(os.Stderr, "localci run: dry-run: cache hit %s exists (exit %d, stored %s) — a real run would replay it without executing\n",
					fingerprint.ShortHashString(cacheKey), entry.ExitCode, entry.CreatedAt.Format(time.RFC3339))
			} else {
				fmt.Fprintf(os.Stderr, "localci run: dry-run: cache miss %s — a real run would execute and cache the outcome\n",
					fingerprint.ShortHashString(cacheKey))
			}
		}
		code, err := container.Run(opts, os.Stdout, os.Stderr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci run: %v\n", err)
			return 2, &failureInfo{kind: errKindInfra, msg: err.Error()}
		}
		return code, nil
	}

	if *useCache {
		entry, log, found, err := hermetic.CacheGetBound(cdir, cacheKey, hermetic.CacheEntry{Job: job, Command: opts.Command, Script: opts.Script, Image: resolvedImage, FingerprintHash: fpHash})
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci run: %v\n", err)
			return 2, &failureInfo{kind: errKindInfra, msg: err.Error()}
		}
		if found && artifactsDir != "" && !hermetic.EntryHasArtifacts(cdir, entry) {
			fmt.Fprintln(os.Stderr, "localci run: warning: cache entry stored no artifacts but --cache-artifacts was given — treating as a miss and running the job")
			found = false
		}
		if found {
			fmt.Fprintf(os.Stderr, "localci run: cache hit %s (job %q, fingerprint %s) — stored outcome from %s, not re-running\n",
				fingerprint.ShortHashString(cacheKey), job, fingerprint.ShortHashString(fpHash),
				entry.CreatedAt.Format(time.RFC3339))
			fmt.Fprintf(os.Stderr, "localci run: cached exit code %d, duration %dms; log tail:\n", entry.ExitCode, entry.DurationMS)
			fmt.Fprint(os.Stderr, hermetic.LogTail(log, 20))
			if artifactsDir != "" {
				restored, err := hermetic.CacheRestoreArtifacts(cdir, cacheKey, artifactsDir)
				if err != nil {
					fmt.Fprintf(os.Stderr, "localci run: restoring artifacts: %v\n", err)
					return 2, &failureInfo{kind: errKindInfra, msg: fmt.Sprintf("restoring artifacts: %v", err)}
				}
				if restored {
					fmt.Fprintf(os.Stderr, "localci run: artifacts restored to %s\n", artifactsDir)
				}
			}
			ev := hermetic.EvidenceFromTests(entry.Tests)
			finalCode := applyQuarantineSnapshot(quarantineSnap, *useQuarantine, entry.ExitCode, ev)
			rec := hermetic.RunRecord{
				Timestamp: time.Now().UTC(), Job: job,
				Command: opts.Command, Script: opts.Script,
				Image: resolvedImage, FingerprintHash: fpHash,
				Fingerprint: localFP, GitCommit: gitCommitOf(localFP),
				ExitCode: entry.ExitCode, DurationMS: entry.DurationMS,
				Tests: entry.Tests, Cached: true,
				EnvHash: envHash, EnvNames: envNames, Services: serviceEntries,
				Dirty: dirty, DirtyHash: treeHash, Incomplete: ev.Incomplete,
				QuarantinedOnly: finalCode == 0 && entry.ExitCode != 0,
			}
			if err := hermetic.AppendHistory(*dir, rec); err != nil {
				fmt.Fprintf(os.Stderr, "localci run: warning: recording history: %v\n", err)
			}
			return finalCode, commandFailure(finalCode, entry.ExitCode, fmt.Sprintf("cached outcome exit %d", entry.ExitCode))
		}
		fmt.Fprintf(os.Stderr, "localci run: cache miss %s — running\n", fingerprint.ShortHashString(cacheKey))
	}

	// JUnit freshness: remove any stale results file so only
	// this run's output can be read back.
	var junitFresh *hermetic.JUnitFreshness
	if junitFile != "" {
		junitFresh = hermetic.PrepareJUnitFile(junitFile)
	}

	// Run output streams to the terminal, a tail-capped memory
	// buffer, and a spill file holding the full log (the cache
	// log is taken from the spill file, tail-capped).
	buf := hermetic.NewOutputBuffer(hermetic.MaxRunOutputBytes)
	spill, spillErr := os.CreateTemp("", "localci-run-*.log")
	spillPath := ""
	var spillWriter io.Writer
	if spillErr == nil {
		spillPath = spill.Name()
		spillWriter = spill
		defer os.Remove(spillPath)
	} else {
		fmt.Fprintf(os.Stderr, "localci run: warning: could not create log spill file (%v) — keeping the output tail only\n", spillErr)
	}
	start := time.Now()
	code, err := container.Run(opts, fanoutWriter(os.Stdout, buf, spillWriter), fanoutWriter(os.Stderr, buf, spillWriter))
	duration := time.Since(start)
	if spill != nil {
		_ = spill.Close()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "localci run: %v\n", err)
		if container.IsInfraError(err) {
			fmt.Fprintln(os.Stderr, "localci run: docker infrastructure failure — the job did not run, so nothing was cached or recorded")
		}
		return 2, &failureInfo{kind: errKindInfra, msg: err.Error()}
	}
	if note := buf.SpillNote(); note != "" {
		fmt.Fprintf(os.Stderr, "localci run: %s\n", note)
	}

	ev := collectTestEvidence(opts, buf, spillPath, junitFile, junitFresh)
	finalCode := applyQuarantineSnapshot(quarantineSnap, *useQuarantine, code, ev)
	rec := hermetic.RunRecord{
		Timestamp: start.UTC(), Job: job,
		Command: opts.Command, Script: opts.Script,
		Image: resolvedImage, FingerprintHash: fpHash,
		Fingerprint: localFP, GitCommit: gitCommitOf(localFP),
		ExitCode: code, DurationMS: duration.Milliseconds(),
		Tests:           ev.Tests,
		EnvHash:         envHash,
		EnvNames:        envNames,
		Services:        serviceEntries,
		Dirty:           dirty,
		DirtyHash:       treeHash,
		Incomplete:      ev.Incomplete,
		QuarantinedOnly: finalCode == 0 && code != 0,
	}
	if err := hermetic.AppendHistory(*dir, rec); err != nil {
		fmt.Fprintf(os.Stderr, "localci run: warning: recording history: %v\n", err)
	}
	if *useCache {
		entry := hermetic.CacheEntry{
			Key: cacheKey, Job: job, Command: opts.Command, Script: opts.Script,
			Image: resolvedImage, FingerprintHash: fpHash, Inputs: inputs,
			ExitCode: code, DurationMS: duration.Milliseconds(),
			CreatedAt: time.Now().UTC(), Tests: ev.Tests,
		}
		var skipped []string
		var err error
		if spillPath != "" {
			skipped, err = hermetic.CachePutWithLogFile(cdir, entry, spillPath, artifactsDir)
		} else {
			skipped, err = hermetic.CachePutWithReport(cdir, entry, buf.String(), artifactsDir)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci run: warning: storing cache entry: %v\n", err)
		} else {
			fmt.Fprintf(os.Stderr, "localci run: cached %s (exit %d)\n", fingerprint.ShortHashString(cacheKey), code)
			for _, s := range skipped {
				fmt.Fprintf(os.Stderr, "localci run: warning: artifact %s not cached (symlink or special file)\n", s)
			}
		}
	}
	return finalCode, commandFailure(finalCode, code, fmt.Sprintf("command exited %d", code))
}

func gitCommitOf(fp *fingerprint.Fingerprint) string {
	if fp == nil {
		return ""
	}
	return fp.GitCommit
}

// fanoutWriter writes to the terminal plus any non-nil extra
// writers (memory buffer, spill file). Extra-writer errors are
// ignored: the terminal is the primary sink.
func fanoutWriter(terminal io.Writer, extra ...io.Writer) io.Writer {
	return writerFunc(func(p []byte) (int, error) {
		for _, w := range extra {
			if w != nil {
				_, _ = w.Write(p)
			}
		}
		return terminal.Write(p)
	})
}

type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// collectTestEvidence parses per-test outcomes from the run: a
// fresh JUnit file when --junit is given, else `go test -json`
// output (from the spill file when present, so output beyond
// the memory cap is still parsed whole). Incomplete-evidence
// reasons are printed as warnings.
func collectTestEvidence(opts container.Options, buf *hermetic.OutputBuffer, spillPath, junitFile string, junitFresh *hermetic.JUnitFreshness) hermetic.TestEvidence {
	if junitFile != "" {
		if fresh, why := junitFresh.Check(); !fresh {
			fmt.Fprintf(os.Stderr, "localci run: warning: %s\n", why)
			return hermetic.TestEvidence{Incomplete: []string{why}}
		}
		ev, err := hermetic.ParseJUnitFileEvidence(junitFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci run: warning: reading JUnit results: %v\n", err)
			return hermetic.TestEvidence{Incomplete: []string{fmt.Sprintf("reading JUnit results failed: %v", err)}}
		}
		for _, reason := range ev.Incomplete {
			fmt.Fprintf(os.Stderr, "localci run: warning: incomplete test evidence: %s\n", reason)
		}
		return ev
	}
	if hermetic.LooksLikeGoTestJSON(opts.Command, opts.Script) {
		var ev hermetic.TestEvidence
		if spillPath != "" {
			f, err := os.Open(spillPath)
			if err == nil {
				ev = hermetic.ParseGoTestJSONEvidence(f)
				_ = f.Close()
			} else {
				ev = hermetic.ParseGoTestJSONEvidence(strings.NewReader(buf.String()))
			}
		} else {
			ev = hermetic.ParseGoTestJSONEvidence(strings.NewReader(buf.String()))
		}
		for _, reason := range ev.Incomplete {
			fmt.Fprintf(os.Stderr, "localci run: warning: incomplete test evidence: %s\n", reason)
		}
		return ev
	}
	return hermetic.TestEvidence{}
}

// quarantineSnapshot is the quarantine list as it stood before
// the job ran. The gate must judge by this snapshot, never by a
// file the job itself could have rewritten through the
// read-write /work mount.
type quarantineSnapshot struct {
	entries  []hermetic.QuarantineEntry
	warnings []string
	err      error
}

func snapshotQuarantine(dir string, enabled bool) quarantineSnapshot {
	if !enabled {
		return quarantineSnapshot{}
	}
	entries, warnings, err := hermetic.LoadQuarantineDetailed(dir)
	return quarantineSnapshot{entries: entries, warnings: warnings, err: err}
}

// applyQuarantineSnapshot turns a failing run into exit 0 when
// every failing test is quarantined (per the pre-run snapshot)
// AND the test evidence is complete, printing exactly what was
// let through. Incomplete evidence (build failure, panic, count
// mismatch) can never be excused: real failures may be hiding
// behind it.
func applyQuarantineSnapshot(snap quarantineSnapshot, enabled bool, code int, ev hermetic.TestEvidence) int {
	if !enabled || code == 0 {
		return code
	}
	if snap.err != nil {
		fmt.Fprintf(os.Stderr, "localci run: warning: loading quarantine: %v\n", snap.err)
		return code
	}
	for _, w := range snap.warnings {
		fmt.Fprintf(os.Stderr, "localci run: warning: %s\n", w)
	}
	if len(snap.entries) == 0 {
		return code
	}
	only, qFails, _ := hermetic.EvaluateQuarantineEvidence(ev, snap.entries)
	if !only {
		if !ev.Complete() && len(qFails) > 0 {
			fmt.Fprintln(os.Stderr, "localci run: quarantined tests failed, but the test evidence is incomplete — quarantine cannot excuse this run")
		}
		return code
	}
	fmt.Fprintf(os.Stderr, "localci run: %d failing test(s) are quarantined — treating run as passed:\n", len(qFails))
	for _, tr := range qFails {
		fmt.Fprintf(os.Stderr, "  quarantined: %s\n", tr.ID())
	}
	return 0
}

// workflowServiceDefs reads service definitions from the
// repo's .github/workflows (best-effort: no workflows, no
// definitions).
func workflowServiceDefs(dir string) map[string]workflow.ServiceDef {
	usage, err := workflow.ParseDir(filepath.Join(dir, ".github", "workflows"))
	if err != nil || usage == nil {
		return nil
	}
	return usage.ServiceDefs
}

// enrichServiceSpecs turns --service entries into specs,
// filling env, ports and healthchecks from workflow service
// definitions with a matching name.
func enrichServiceSpecs(services []string, defs map[string]workflow.ServiceDef) []container.ServiceSpec {
	if len(services) == 0 {
		return nil
	}
	var specs []container.ServiceSpec
	for _, s := range services {
		if strings.TrimSpace(s) == "" {
			continue
		}
		spec := container.ParseServiceSpec(s)
		if def, ok := defs[spec.Name]; ok {
			applyServiceDef(&spec, def)
		} else {
			// Workflow service names may not be docker-safe;
			// match on the sanitised form too.
			names := make([]string, 0, len(defs))
			for n := range defs {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, n := range names {
				def := defs[n]
				if container.ParseServiceSpec(def.Name+"="+def.Image).Name == spec.Name {
					applyServiceDef(&spec, def)
					break
				}
			}
		}
		specs = append(specs, spec)
	}
	return specs
}

// applyServiceDef fills a spec's env/ports/health from a
// workflow definition, warning about expression env it skips.
func applyServiceDef(spec *container.ServiceSpec, def workflow.ServiceDef) {
	names := make([]string, 0, len(def.Env))
	for k := range def.Env {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		spec.Env = append(spec.Env, k+"="+def.Env[k])
	}
	if len(def.SkippedEnv) > 0 {
		fmt.Fprintf(os.Stderr, "localci: warning: service %s env %s reference secrets or expressions — not passed to the service container\n",
			def.Name, strings.Join(def.SkippedEnv, ", "))
	}
	spec.HealthCmd = def.HealthCmd
	spec.Ports = def.Ports
	if spec.ReadyTCP == "" && len(def.Ports) > 0 {
		if hostPort := hostPortOf(def.Ports[0]); hostPort != "" {
			spec.ReadyTCP = "127.0.0.1:" + hostPort
		}
	}
}

// hostPortOf extracts the host port from a "5432:5432" mapping.
func hostPortOf(mapping string) string {
	mapping = strings.TrimSpace(mapping)
	if i := strings.IndexByte(mapping, ':'); i >= 0 {
		return mapping[:i]
	}
	return mapping
}

func runCache(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "localci cache: usage: localci cache list|prune|keygen [--dir DIR]")
		return 2
	}
	sub := args[0]
	fs := flag.NewFlagSet("cache "+sub, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dir := fs.String("dir", ".", "repo directory")
	cacheDir := fs.String("cache-dir", "", "cache directory (default <dir>/.localci/cache; relative paths resolve against --dir)")
	olderThan := fs.String("older-than", "30d", "prune entries older than this age (e.g. 30d, 2w, 12h; 0 prunes all entries; corrupt entries are always pruned)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	cdir := *cacheDir
	if cdir == "" {
		cdir = filepath.Join(*dir, ".localci", "cache")
	} else {
		cdir = hermetic.ResolveAgainstDir(*dir, cdir)
	}
	switch sub {
	case "keygen":
		priv, pub, keyID, err := hermetic.GenerateCacheKeypair()
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci cache keygen: %v\n", err)
			return 2
		}
		fmt.Printf("Cache signing keypair created (key_id %s)\n  private: %s (0600, keep secret)\n  public:  %s (share with verifiers/runners)\nEntries are signed on write and verified on read from now on.\n", keyID, priv, pub)
		return 0
	case "list":
		infos, err := hermetic.CacheList(cdir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci cache: %v\n", err)
			return 2
		}
		if len(infos) == 0 {
			fmt.Println("Cache is empty.")
			return 0
		}
		fmt.Printf("%-14s %-28s %-6s %-10s %-12s %s\n", "KEY", "JOB", "EXIT", "DURATION", "AGE", "SIZE")
		for _, info := range infos {
			e := info.Entry
			if info.Corrupt {
				fmt.Printf("%-14s %-28s %-6s %-10s %-12s %d bytes (corrupt: %s — prune removes it)\n",
					fingerprint.ShortHashString(info.DirName), "(corrupt entry)", "-", "-", "-", info.Size, info.Reason)
				continue
			}
			fmt.Printf("%-14s %-28s %-6d %-10s %-12s %d bytes\n",
				fingerprint.ShortHashString(e.Key), truncateStr(e.Job, 28), e.ExitCode,
				fmt.Sprintf("%dms", e.DurationMS),
				time.Since(e.CreatedAt).Round(time.Minute).String(), info.Size)
		}
		return 0
	case "prune":
		age, err := hermetic.ParseAge(*olderThan)
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci cache: --older-than: %v\n", err)
			return 2
		}
		removed, err := hermetic.CachePrune(cdir, age, time.Now())
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci cache: %v\n", err)
			return 2
		}
		fmt.Printf("Pruned %d cache entr%s older than %s (corrupt entries included).\n", removed, plural(removed, "y", "ies"), *olderThan)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "localci cache: unknown subcommand %q (list|prune)\n", sub)
		return 2
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func truncateStr(s string, n int) string {
	if len(s) > n {
		return s[:n-1] + "…"
	}
	return s
}

func runFlaky(args []string) int {
	quarantine := false
	if len(args) > 0 && args[0] == "quarantine" {
		quarantine = true
		args = args[1:]
	}
	fs := flag.NewFlagSet("flaky", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dir := fs.String("dir", ".", "repo directory")
	runs := fs.Int("runs", 20, "consider only the last N fresh runs of each job")
	minFlips := fs.Int("min-flips", 2, "quarantine entries need at least this many outcome flips within one group (same fingerprint + commit + image + command + env + tree)")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	records, histWarnings, err := hermetic.LoadHistoryDetailed(*dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "localci flaky: %v\n", err)
		return 2
	}
	for _, w := range histWarnings {
		fmt.Fprintf(os.Stderr, "localci flaky: warning: %s\n", w)
	}
	if len(records) == 0 {
		fmt.Println("No run history yet — run something with `localci run` first.")
		return 0
	}
	detected, flakyWarnings := hermetic.DetectFlakyDetailed(records, *runs)
	entries, qWarnings, err := hermetic.LoadQuarantineDetailed(*dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "localci flaky: %v\n", err)
		return 2
	}
	warnings := append(append([]string{}, histWarnings...), flakyWarnings...)
	warnings = append(warnings, qWarnings...)
	if quarantine {
		merged := hermetic.MergeQuarantine(entries, detected, *minFlips)
		if err := hermetic.SaveQuarantine(*dir, merged); err != nil {
			fmt.Fprintf(os.Stderr, "localci flaky: %v\n", err)
			return 2
		}
		fmt.Printf("Quarantine written to %s (%d entr%s, min flips %d per group). Commit it to share with your team.\n",
			hermetic.QuarantinePath(*dir), len(merged), plural(len(merged), "y", "ies"), *minFlips)
		entries = merged
	}
	candidates := hermetic.StablePassingCandidates(records, entries, 3)
	if *asJSON {
		out, _ := json.MarshalIndent(map[string]any{
			"flaky": detected, "quarantined": entries, "unquarantine_candidates": candidates, "warnings": warnings,
		}, "", "  ")
		fmt.Println(string(out))
		return 0
	}
	fmt.Print(hermetic.FormatFlakyDetailed(detected, entries, candidates, warnings))
	if !quarantine && len(detected) > 0 {
		fmt.Println("\nRun `localci flaky quarantine` to write these to .localci/quarantine.yaml.")
	}
	return 0
}

// runReplay wraps runReplayImpl with the CCR-2 structured
// error line (opt-in --error-json / LOCALCI_ERROR_JSON=1).
func stdinIsTerminal() bool {
	info, err := os.Stdin.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func runReplay(args []string) int {
	rep := newErrorReporter(args)
	code, fail := runReplayImpl(args)
	rep.emit(fail, code)
	return code
}

func runReplayImpl(args []string) (int, *failureInfo) {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dir := fs.String("dir", ".", "repo directory to mount at /work")
	lastFailed := fs.Bool("last-failed", false, "replay the most recent failed run from history")
	fpPath := fs.String("fingerprint", "", "CI fingerprint JSON to replay against")
	fromPlatform := fs.String("from-platform", "", "platform replay bundle JSON (JobResult v1.2); - reads stdin")
	jobSpecPath := fs.String("jobspec", "", "with --from-platform: JobSpec JSON supplying job name / step echoes for pre-v1.2 bundles")
	stepName := fs.String("step", "", "with --from-platform: step to replay (default: first failed step)")
	jobName := fs.String("job", "", "job name (replay its latest command under its failed run's environment; with --fingerprint, the fingerprint file supplies the environment)")
	image := fs.String("image", "", "container image override")
	dryRun := fs.Bool("dry-run", false, "print the docker command instead of running it")
	replayYes := fs.Bool("yes", false, "confirm executing a --from-platform bundle command (bundles are unauthenticated; without --yes or LOCALCI_REPLAY_YES=1, a terminal prompt is required and non-terminal runs refuse)")
	replayTimeout := fs.Duration("timeout", 0, "container run timeout (default 2h; the container is removed on expiry)")
	_ = fs.Bool("error-json", false, "on failure, emit one final structured error line (localci-error: {json}) to stderr; exit codes unchanged")
	var envs envFlag
	fs.Var(&envs, "env", "extra env var for the container: NAME or NAME=VALUE; repeatable")
	if err := fs.Parse(args); err != nil {
		return 2, &failureInfo{kind: errKindUsage, msg: err.Error()}
	}

	var fp *fingerprint.Fingerprint
	var command []string
	script := false
	job := *jobName
	var contextRec *hermetic.RunRecord // supplies recorded image/services/env context

	if *fromPlatform != "" {
		var fail *failureInfo
		fp, command, script, job, contextRec, fail = platformReplaySelection(*fromPlatform, *jobSpecPath, *stepName, *jobName, *lastFailed, *fpPath, fs.Args())
		if fail != nil {
			return 2, fail
		}
	} else {
		records, histWarnings, err := hermetic.LoadHistoryDetailed(*dir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci replay: %v\n", err)
			return 2, &failureInfo{kind: errKindInfra, msg: err.Error()}
		}
		for _, w := range histWarnings {
			fmt.Fprintf(os.Stderr, "localci replay: warning: %s\n", w)
		}

		switch {
		case *lastFailed:
			rec, ok := hermetic.SelectLastFailed(records)
			if !ok {
				fmt.Fprintln(os.Stderr, "localci replay: no failed runs in history — nothing to replay")
				return 2, &failureInfo{kind: errKindUsage, msg: "no failed runs in history — nothing to replay"}
			}
			contextRec = rec
			job = rec.Job
			command = rec.Command
			script = rec.Script
			fp = rec.Fingerprint
			fmt.Fprintf(os.Stderr, "localci replay: last failed run: job %q at %s (exit %d, fingerprint %s)\n",
				rec.Job, rec.Timestamp.Format(time.RFC3339), rec.ExitCode, fingerprint.ShortHashString(rec.FingerprintHash))
			if fp == nil {
				fmt.Fprintln(os.Stderr, "localci replay: warning: that run recorded no fingerprint — capturing the current environment instead")
				fp, err = fingerprint.Capture(*dir)
				if err != nil {
					fmt.Fprintf(os.Stderr, "localci replay: %v\n", err)
					return 2, &failureInfo{kind: errKindInfra, msg: err.Error()}
				}
			}
		case *fpPath != "":
			fp, err = loadFingerprint(*fpPath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "localci replay: %v\n", err)
				return 2, &failureInfo{kind: errKindUsage, msg: err.Error()}
			}
			if fs.NArg() > 0 {
				command = fs.Args()
			} else if *jobName != "" {
				latest, failed, ok := hermetic.SelectJobReplay(records, *jobName)
				if !ok {
					fmt.Fprintf(os.Stderr, "localci replay: no history for job %q — pass the command after --, or run the job once with localci run\n", *jobName)
					return 2, &failureInfo{kind: errKindUsage, msg: fmt.Sprintf("no history for job %q — pass the command after --, or run the job once with localci run", *jobName)}
				}
				// The latest run supplies the command; the failed
				// run supplies the recorded image/service context.
				command = latest.Command
				script = latest.Script
				contextRec = failed
				if contextRec == nil {
					contextRec = latest
				}
			} else {
				fmt.Fprintln(os.Stderr, "localci replay: --fingerprint needs --job JOB (command from history) or a command after --")
				return 2, &failureInfo{kind: errKindUsage, msg: "--fingerprint needs --job JOB (command from history) or a command after --"}
			}
		case *jobName != "":
			latest, failed, ok := hermetic.SelectJobReplay(records, *jobName)
			if !ok {
				fmt.Fprintf(os.Stderr, "localci replay: no history for job %q — run the job once with localci run first\n", *jobName)
				return 2, &failureInfo{kind: errKindUsage, msg: fmt.Sprintf("no history for job %q — run the job once with localci run first", *jobName)}
			}
			command = latest.Command
			script = latest.Script
			contextRec = failed
			if contextRec == nil {
				contextRec = latest
				fmt.Fprintf(os.Stderr, "localci replay: job %q has no failed run — replaying its latest run under its own environment\n", *jobName)
			} else {
				fmt.Fprintf(os.Stderr, "localci replay: job %q: latest command, environment context from its failed run at %s (exit %d)\n",
					*jobName, contextRec.Timestamp.Format(time.RFC3339), contextRec.ExitCode)
			}
			fp = contextRec.Fingerprint
			if fp == nil {
				fmt.Fprintln(os.Stderr, "localci replay: warning: that run recorded no fingerprint — capturing the current environment instead")
				fp, err = fingerprint.Capture(*dir)
				if err != nil {
					fmt.Fprintf(os.Stderr, "localci replay: %v\n", err)
					return 2, &failureInfo{kind: errKindInfra, msg: err.Error()}
				}
			}
		default:
			fmt.Fprintln(os.Stderr, "localci replay: usage: localci replay --last-failed | --job JOB | --fingerprint ci.json --job JOB | --from-platform bundle.json [--step STEP] [--jobspec spec.json] [-- <command...>]")
			return 2, &failureInfo{kind: errKindUsage, msg: "usage: localci replay --last-failed | --job JOB | --fingerprint ci.json --job JOB | --from-platform bundle.json [--step STEP] [--jobspec spec.json] [-- <command...>]"}
		}
	}
	if len(command) == 0 {
		fmt.Fprintln(os.Stderr, "localci replay: no command recorded for that run — pass one after --")
		return 2, &failureInfo{kind: errKindUsage, msg: "no command recorded for that run — pass one after --"}
	}

	img := *image
	if img == "" {
		var warnings []string
		img, warnings = hermetic.ReplayImageForRecord(contextRec, fp, command, script)
		for _, w := range warnings {
			fmt.Fprintf(os.Stderr, "localci replay: warning: %s\n", w)
		}
	} else if contextRec != nil && contextRec.Image != "" && contextRec.Image != img {
		fmt.Fprintf(os.Stderr, "localci replay: warning: --image %s overrides the recorded image %s\n", img, contextRec.Image)
	}
	replayEnv, envWarnings := hermetic.ReplayEnvWithWarnings(fp)
	for _, w := range envWarnings {
		fmt.Fprintf(os.Stderr, "localci replay: warning: %s\n", w)
	}
	env := append(replayEnv, []string(envs)...)
	if contextRec != nil && len(contextRec.EnvNames) > 0 {
		provided := map[string]bool{}
		for _, n := range hermetic.EnvNamesOf([]string(envs)) {
			provided[n] = true
		}
		var missing []string
		for _, n := range contextRec.EnvNames {
			if !provided[n] {
				missing = append(missing, n)
			}
		}
		if len(missing) > 0 {
			fmt.Fprintf(os.Stderr, "localci replay: warning: the recorded run had env vars %s — their values were not stored and are not restored; pass --env NAME=VALUE to provide them\n",
				strings.Join(missing, ", "))
		}
	}
	serviceEntries := hermetic.ReplayServicesForRecord(contextRec, fp)
	opts := container.Options{
		Image:        img,
		Dir:          *dir,
		Env:          env,
		Services:     serviceEntries,
		ServiceSpecs: enrichServiceSpecs(serviceEntries, workflowServiceDefs(*dir)),
		Command:      command,
		Script:       script,
		DryRun:       *dryRun,
		Timeout:      *replayTimeout,
	}
	fmt.Fprintf(os.Stderr, "localci replay: job %q in %s (recorded fingerprint %s)\n",
		job, img, fingerprint.ShortHash(fp))
	// The recorded command comes from history/bundle data: show
	// exactly what will execute before it runs.
	fmt.Fprintf(os.Stderr, "localci replay: command to execute: %s\n", strings.Join(command, " "))
	if !*dryRun {
		fmt.Fprintln(os.Stderr, "localci replay: note: re-run with --dry-run to preview without executing")
	}
	// A platform bundle is unauthenticated input: its command
	// must never execute on a bare invocation. --yes or
	// LOCALCI_REPLAY_YES=1 confirms (scriptable); otherwise a
	// terminal prompt is required and non-terminal runs refuse.
	// History/fingerprint replays are the operator's own records
	// and keep the scriptable no-prompt behaviour.
	if *fromPlatform != "" && !*dryRun && !*replayYes && os.Getenv("LOCALCI_REPLAY_YES") != "1" {
		if !stdinIsTerminal() || *fromPlatform == "-" {
			msg := "refusing to execute an unauthenticated --from-platform bundle command without confirmation: pass --yes or set LOCALCI_REPLAY_YES=1 (or use --dry-run to preview)"
			fmt.Fprintln(os.Stderr, "localci replay: "+msg)
			return 2, &failureInfo{kind: errKindUsage, msg: msg}
		}
		fmt.Fprint(os.Stderr, "localci replay: this command comes from an unauthenticated bundle and will run in a container with your working tree mounted read-write. Execute it? [y/N] ")
		answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
			fmt.Fprintln(os.Stderr, "localci replay: not confirmed — nothing executed")
			return 2, &failureInfo{kind: errKindUsage, msg: "replay not confirmed"}
		}
	}

	// Capture the current environment BEFORE the replay run:
	// the run may write files (build outputs, test artefacts)
	// that would otherwise pollute the diff.
	current, capErr := fingerprint.Capture(*dir)
	if capErr != nil {
		fmt.Fprintf(os.Stderr, "localci replay: warning: could not capture current fingerprint for the diff: %v\n", capErr)
	} else if fp != nil && fp.GitCommit != "" && current.GitCommit != "" && fp.GitCommit != current.GitCommit {
		fmt.Fprintf(os.Stderr, "localci replay: COMMIT MISMATCH: recorded run was at commit %s, current HEAD is %s — replay runs the current code under the recorded environment\n",
			fingerprint.ShortHashString(fp.GitCommit), fingerprint.ShortHashString(current.GitCommit))
	}

	code, err := container.Run(opts, os.Stdout, os.Stderr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "localci replay: %v\n", err)
		return 2, &failureInfo{kind: errKindInfra, msg: err.Error()}
	}
	if capErr != nil {
		return code, commandFailure(code, code, fmt.Sprintf("command exited %d", code))
	}

	// Show how the recorded environment differs from this machine
	// (as captured before the run) — the container above is
	// what compensates for the diff.
	diffs, diffNotes := fingerprint.DiffWithNotes(fp, current)
	for _, n := range diffNotes {
		fmt.Fprintf(os.Stderr, "localci replay: note: %s\n", n)
	}
	fmt.Fprintf(os.Stderr, "\nFingerprint diff — recorded (original run) vs local now:\n")
	fmt.Fprint(os.Stderr, fingerprint.FormatHuman(diffs, "recorded", "local"))
	if len(diffs) > 0 {
		fmt.Fprintln(os.Stderr, "The replay container matches the recorded side (image, TZ, locale, services); differences above are what it compensates for.")
	}
	return code, commandFailure(code, code, fmt.Sprintf("command exited %d", code))
}

// platformReplaySelection loads a platform replay bundle,
// transforms it to history records, and selects the record to
// replay. All bundle problems are usage errors (exit 2): the
// bundle is operator-supplied input, and the transform fails
// closed rather than guessing.
func platformReplaySelection(bundlePath, jobSpecPath, stepName, jobFlag string, lastFailed bool, fpPath string, positional []string) (*fingerprint.Fingerprint, []string, bool, string, *hermetic.RunRecord, *failureInfo) {
	usage := func(format string, a ...any) *failureInfo {
		msg := fmt.Sprintf(format, a...)
		fmt.Fprintf(os.Stderr, "localci replay: %s\n", msg)
		return &failureInfo{kind: errKindUsage, msg: msg}
	}
	if lastFailed || fpPath != "" {
		return nil, nil, false, "", nil, usage("--from-platform cannot be combined with --last-failed or --fingerprint")
	}
	if len(positional) > 0 {
		return nil, nil, false, "", nil, usage("with --from-platform the command comes from the bundle — pass no command after --")
	}
	data, err := readPlatformInput(bundlePath)
	if err != nil {
		return nil, nil, false, "", nil, usage("%v", err)
	}
	bundle, err := hermetic.ParsePlatformBundle(data)
	if err != nil {
		return nil, nil, false, "", nil, usage("%v", err)
	}
	var jobSpec *hermetic.PlatformJobSpec
	if jobSpecPath != "" {
		jsData, err := readPlatformInput(jobSpecPath)
		if err != nil {
			return nil, nil, false, "", nil, usage("%v", err)
		}
		jobSpec, err = hermetic.ParsePlatformJobSpec(jsData)
		if err != nil {
			return nil, nil, false, "", nil, usage("%v", err)
		}
	}
	jr := bundle.JobResult
	if jobFlag != "" && jobFlag != jr.JobName && jobFlag != jr.JobID {
		return nil, nil, false, "", nil, usage("--job %q does not match bundle job %q (%s)", jobFlag, jr.JobName, jr.JobID)
	}
	records, recordSteps, warnings, err := hermetic.BundleToRecords(bundle, jobSpec)
	if err != nil {
		return nil, nil, false, "", nil, usage("%v", err)
	}
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "localci replay: warning: %s\n", w)
	}
	idx, note, err := hermetic.SelectPlatformStep(bundle, records, recordSteps, stepName)
	if err != nil {
		return nil, nil, false, "", nil, usage("%v", err)
	}
	rec := records[idx]
	fmt.Fprintf(os.Stderr, "localci replay: platform bundle: job %q (%s, attempt %d, status %s) — %s; recorded exit %d at %s\n",
		rec.Job, jr.JobID, jr.Attempt, jr.Status, note, rec.ExitCode, jr.StartedAt.Format(time.RFC3339))
	return rec.Fingerprint, rec.Command, rec.Script, rec.Job, &rec, nil
}

// readPlatformInput reads a bundle/jobspec file (or stdin for
// "-") with a size cap: bundles are operator-supplied but must
// not exhaust memory.
func readPlatformInput(path string) ([]byte, error) {
	const maxBundleBytes = 64 << 20
	var r io.Reader
	if path == "-" {
		r = os.Stdin
	} else {
		fh, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", path, err)
		}
		defer fh.Close()
		r = fh
	}
	data, err := io.ReadAll(io.LimitReader(r, maxBundleBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	if len(data) > maxBundleBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, maxBundleBytes)
	}
	return data, nil
}

func loadFingerprint(path string) (*fingerprint.Fingerprint, error) {
	return fingerprint.LoadFingerprintFile(path)
}

func runReview(args []string) int {
	fs := flag.NewFlagSet("review", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dir := fs.String("dir", ".", "repo directory")
	staged := fs.Bool("staged", false, "review staged changes only")
	base := fs.String("base", "", "review branch vs base ref (git diff <base>...HEAD)")
	pr := fs.Bool("pr", false, "post-PR mode: post inline review comments + walkthrough (CI only)")
	asJSON := fs.Bool("json", false, "print findings as JSON")
	fix := fs.Bool("fix", false, "apply confirmed suggestions locally (evidence-checked)")
	verify := fs.Bool("verify", false, "verify suggested fixes (parse/build + affected tests in a container); with --fix, only verified fixes are applied")
	failOn := fs.String("fail-on", "", "exit 1 on findings at/above: critical, warning, info, never (default from config)")
	noModel := fs.Bool("no-model", false, "deterministic layer only (rules + linters), no model calls")
	noContext := fs.Bool("no-context", false, "disable repo index context + cross-file checks for this run")
	evalDir := fs.String("eval", "", "run the eval harness over golden fixtures in DIR")
	dismiss := fs.String("dismiss", "", "dismiss a finding ID from the last review (adds a learning)")
	generalize := fs.Bool("generalize", false, "with --dismiss: generalise the learning to the whole category+path (default: this exact evidence only)")
	note := fs.String("note", "", "note stored with --dismiss learning")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "localci review: takes no positional arguments \u2014 review the current directory with `localci review`, or another repo with `localci review -dir DIR`%s\n", positionalFlagHint(fs.Args()))
		return 2
	}
	ctx := context.Background()

	// PR mode never trusts the PR head's .localci/review.yaml:
	// gate + provider configuration comes from the base ref (or
	// defaults), so a hostile PR cannot redirect model traffic,
	// name a CI token as the API key, or disable the gate.
	prBaseRef := ""
	var cfg review.Config
	var cfgNotes []string
	var err error
	var prTarget review.PRTarget
	if *pr {
		prBaseRef = review.PRBaseRef(*base)
		if prBaseRef == "" {
			// Comment-triggered runs (issue_comment) have no
			// GITHUB_BASE_REF: resolve the base from the API.
			if t, terr := review.DetectPRTarget(); terr == nil {
				prTarget = t
				poster := &review.PRPoster{Target: t, Dir: *dir}
				if sha, ferr := poster.FetchBaseSHA(ctx); ferr == nil {
					prBaseRef = sha
				}
			}
		}
		cfg, cfgNotes, err = review.LoadConfigPR(*dir, prBaseRef)
	} else {
		cfg, err = review.LoadConfig(*dir)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "localci review: %v\n", err)
		return 2
	}
	for _, w := range cfg.Warnings {
		fmt.Fprintf(os.Stderr, "localci review: warning: %s\n", w)
	}
	if *failOn != "" {
		cfg.FailOn = *failOn
		if cfg.FailOn != "never" {
			if _, err := review.ParseSeverity(cfg.FailOn); err != nil {
				fmt.Fprintf(os.Stderr, "localci review: --fail-on: %v\n", err)
				return 2
			}
		}
	}
	if *noModel {
		cfg.NoModel = true
	}
	if *noContext {
		cfg.Context.Enabled = false
	}

	if *dismiss != "" {
		last, err := review.LoadLastReview(*dir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci review: no last review to dismiss from (%v) — run localci review first\n", err)
			return 2
		}
		f, rerr := review.ResolveFindingID(last.Findings, *dismiss)
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "localci review: %v\n", rerr)
			return 2
		}
		if err := review.AppendLearningGeneralized(*dir, f, *note, *generalize); err != nil {
			fmt.Fprintf(os.Stderr, "localci review: %v\n", err)
			return 2
		}
		fmt.Printf("Dismissed %s (%s %s:%d). Learning saved to .localci/learnings.yaml — commit it to share with your team.\n",
			f.ID, f.Category, f.File, f.Line)
		return 0
	}

	if *evalDir != "" {
		cases, err := review.LoadEvalCases(*evalDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci review: %v\n", err)
			return 2
		}
		scores, agg, err := review.RunEval(ctx, cases, cfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci review: %v\n", err)
			return 2
		}
		if *asJSON {
			data, _ := json.MarshalIndent(map[string]any{"cases": scores, "aggregate": agg}, "", "  ")
			fmt.Println(string(data))
		} else {
			fmt.Print(review.FormatEval(scores, agg))
		}
		return 0
	}

	// PR mode: fetch prior state for incremental re-review.
	var poster *review.PRPoster
	var prevState review.PRState
	var walkthroughID string
	var prMeta review.PRMeta
	var commands []review.Command
	fullReview := false
	diffOpts := review.DiffOptions{Dir: *dir, Staged: *staged, Base: *base}
	if *pr {
		target := prTarget
		if target.Platform == "" {
			var err error
			target, err = review.DetectPRTarget()
			if err != nil {
				fmt.Fprintf(os.Stderr, "localci review: %v\n", err)
				return 2
			}
		}
		poster = &review.PRPoster{Target: target, Dir: *dir}
		prevState, walkthroughID, err = poster.FetchState(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci review: %v\n", err)
			return 2
		}
		prMeta, err = poster.FetchPRMeta(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci review: %v\n", err)
			return 2
		}
		// @localci commands from the PR author (Phase 3).
		comments, cerr := poster.FetchComments(ctx)
		if cerr != nil {
			fmt.Fprintf(os.Stderr, "localci review: warning: could not fetch PR comments for @localci commands: %v\n", cerr)
		} else {
			commands = review.NewCommands(comments, prMeta.Author, prevState.ProcessedCommands)
			for _, cmd := range commands {
				switch cmd.Kind {
				case review.CmdReview:
					fullReview = true
				case review.CmdDismiss:
					// Resolve the typed/prefix ID to the full
					// finding ID before storing it; ambiguous
					// or unknown IDs dismiss nothing (the
					// post-review command pass replies with
					// the reason).
					if f, rerr := resolveDismissTarget(prevState, cmd.FindingID); rerr == nil {
						if !containsString(prevState.Dismissed, f.ID) {
							prevState.Dismissed = append(prevState.Dismissed, f.ID)
						}
					}
				}
			}
			if fullReview {
				prevState.Posted = nil // re-post everything (marker dedupe still applies)
				prevState.PostedDetails = nil
			}
		}
		// Findings, review state and exit code are always
		// computed over the FULL PR diff (base..HEAD). The
		// incremental slice (previous head..HEAD) only
		// prioritises which inline comments are new — a clean
		// incremental slice must never approve over a critical
		// finding from an earlier commit.
		if diffOpts.Base == "" {
			diffOpts.Base = prBaseRef
		}
		if prevState.HeadSHA != "" && !fullReview {
			if incDiff, ierr := review.GitDiff(review.DiffOptions{Dir: *dir, FromSHA: prevState.HeadSHA}); ierr == nil {
				incCS := review.BuildChangeSet(*dir, incDiff, cfg)
				poster.IncrementalLines = map[string]map[int]bool{}
				for _, fd := range incCS.Files {
					poster.IncrementalLines[fd.Path] = fd.AddedSet()
				}
			}
		}
	}

	diff, err := review.GitDiff(diffOpts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "localci review: %v\n", err)
		return 2
	}
	cs := review.BuildChangeSet(*dir, diff, cfg)
	if len(cs.Files) == 0 && len(cs.DeletedFiles) == 0 && !*pr {
		fmt.Println("LocalCI Review: no reviewable changes. Review looks at your diff \u2014 stage a change (git add) and run `localci review -staged`, or compare a branch with `localci review -base <ref>`.")
		return 0
	}
	// PR mode with no reviewable files still runs: pending
	// @localci commands are processed, pre-merge checks are
	// evaluated over the (empty) full PR diff, the walkthrough
	// is updated, and the exit code comes from the checks.

	pipe := &review.Pipeline{Cfg: cfg, Dir: *dir, PRMeta: prMeta, PRMode: *pr, BaseRef: prBaseRef}
	if *pr {
		pipe.Notes = append(pipe.Notes, cfgNotes...)
		for _, w := range cfg.Warnings {
			pipe.Notes = append(pipe.Notes, "Config warning: "+w)
		}
	}
	if prMeta.Title != "" {
		pipe.Summary = "PR title: " + prMeta.Title + "\n\n" + prMeta.Body
	}
	if len(prevState.Dismissed) > 0 {
		pipe.DismissedIDs = map[string]bool{}
		for _, id := range prevState.Dismissed {
			pipe.DismissedIDs[id] = true
		}
	}
	if cfg.Context.Enabled {
		// Repo context is an enhancement, never a blocker: an
		// index failure warns and the review proceeds without it.
		embedder := review.NewHTTPEmbedder(cfg.Provider)
		var emb review.Embedder
		if embedder != nil {
			emb = embedder
		}
		// PR mode: the checkout is untrusted — never reuse a
		// committed/planted .localci/index; rebuild from contents.
		buildIndex := review.BuildOrRefreshIndex
		if *pr {
			buildIndex = review.BuildOrRefreshIndexUntrusted
		}
		ix, stats, err := buildIndex(ctx, *dir, cfg, emb)
		if err != nil && ix == nil {
			fmt.Fprintf(os.Stderr, "localci review: repo index unavailable (%v) — continuing without context\n", err)
		} else {
			if err != nil {
				fmt.Fprintf(os.Stderr, "localci review: embeddings unavailable (%v) — lexical context only\n", err)
			}
			if stats.Reindexed > 0 {
				fmt.Fprintf(os.Stderr, "localci review: index refreshed (%d file(s), %d symbol(s))\n", stats.Files, stats.Symbols)
			}
			pipe.Index = ix
			pipe.Embedder = emb
			pipe.BaseContents = loadBaseContents(*dir, diffOpts, cs)
		}
	}
	if !cfg.NoModel {
		pipe.Provider = review.NewHTTPProvider(cfg.Provider).WithTier(cfg.Tier)
		if cfg.Frontier != nil {
			pipe.Frontier = review.NewHTTPProvider(*cfg.Frontier).WithTier(review.ModelTierFrontier)
			// Verification prefers the frontier model when available
			// (discovery/validation split, Cloudflare pattern).
			pipe.Verifier = pipe.Frontier
		}
	}
	prevLast, _ := review.LoadLastReview(*dir) // for @localci dismiss lookups
	res, err := pipe.Run(ctx, cs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "localci review: %v\n", err)
		fmt.Fprintln(os.Stderr, "hint: check the model endpoint in .localci/review.yaml, or run with --no-model for the deterministic layer only")
		return 2
	}
	_ = review.SaveLastReview(*dir, res)

	// Fix verification: explicit --verify, or automatic in PR
	// mode when configured (verify_fixes).
	if *verify || (*pr && cfg.VerifyFixes) {
		review.VerifyFixes(ctx, *dir, pipe.Index, &res, review.FixVerifyOptions{})
		// Verification may have downgraded suggestions; the
		// review state does not change (findings unchanged).
		_ = review.SaveLastReview(*dir, res)
	}

	if *fix {
		if !*verify {
			fmt.Fprintln(os.Stderr, "localci review: warning: --fix without --verify applies unverified model suggestions (evidence-checked only); use --verify to apply only fixes that passed build/test verification")
		}
		var applied, skipped []string
		var err error
		if *verify {
			applied, skipped, err = review.ApplyVerifiedFixes(*dir, res)
		} else {
			var warnings []string
			applied, skipped, warnings, err = review.ApplyFixesDetailed(*dir, res)
			for _, w := range warnings {
				fmt.Fprintf(os.Stderr, "localci review: warning: %s\n", w)
			}
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci review: %v\n", err)
			return 2
		}
		fmt.Fprintf(os.Stderr, "localci review: applied %d fix(es), skipped %d (evidence changed or missing)\n", len(applied), len(skipped))
	}

	if *pr {
		// Process @localci commands before posting, so replies
		// can reference this run's findings; processed IDs are
		// recorded in the state the walkthrough persists.
		for _, cmd := range commands {
			review.AddProcessedCommand(&prevState, cmd.Comment.ID)
			switch cmd.Kind {
			case review.CmdReview:
				_ = poster.PostReply(ctx, cmd, "Full re-review requested — running it now; results are in the walkthrough comment.")
			case review.CmdExplain:
				if f, rerr := review.ResolveFindingID(res.Findings, cmd.FindingID); rerr == nil {
					content := ""
					if pipe.Index != nil {
						content, _ = pipe.Index.Content(f.File)
					}
					_ = poster.PostReply(ctx, cmd, review.ExplainFinding(f, content))
				} else {
					_ = poster.PostReply(ctx, cmd, "Finding `"+cmd.FindingID+"` could not be resolved: "+rerr.Error())
				}
			case review.CmdFix:
				if f, rerr := review.ResolveFindingID(res.Findings, cmd.FindingID); rerr == nil && review.OneClickAllowed(f) {
					if err := poster.PostSuggestionComment(ctx, f, res.HeadSHA); err != nil {
						fmt.Fprintf(os.Stderr, "localci review: warning: @localci fix: %v\n", err)
					}
				} else if rerr == nil {
					_ = poster.PostReply(ctx, cmd, "No verified one-click fix is available for finding `"+cmd.FindingID+"`."+fixNoteSuffix(f))
				} else {
					_ = poster.PostReply(ctx, cmd, "Finding `"+cmd.FindingID+"` could not be resolved: "+rerr.Error())
				}
			case review.CmdDocstring:
				if pipe.Index == nil {
					_ = poster.PostReply(ctx, cmd, "Docstring generation needs the repo index, which is unavailable for this review.")
					break
				}
				var doc review.Docstringer
				if !cfg.NoModel {
					doc = review.NewHTTPProvider(cfg.Provider).WithTier(cfg.Tier)
				}
				dfs := review.DocstringFindings(ctx, cs, pipe.Index, doc)
				if len(dfs) == 0 {
					_ = poster.PostReply(ctx, cmd, "No changed exported symbols are missing doc comments.")
					break
				}
				for _, df := range dfs {
					if err := poster.PostSuggestionComment(ctx, df, res.HeadSHA); err != nil {
						_ = poster.PostReply(ctx, cmd, "Proposed doc comment for `"+df.Symbol+"` ("+df.File+":"+fmt.Sprint(df.Line)+"):\n\n```\n"+df.Suggestion+"\n```")
					}
				}
				_ = poster.PostReply(ctx, cmd, fmt.Sprintf("Posted %d docstring suggestion(s). Apply the ones you like; edit freely — they are starting points.", len(dfs)))
			case review.CmdDismiss:
				note := cmd.Note
				f, rerr := review.ResolveFindingID(res.Findings, cmd.FindingID)
				if rerr != nil {
					f, rerr = review.ResolveFindingID(prevLast.Findings, cmd.FindingID)
				}
				if rerr != nil {
					f, rerr = resolveDismissTarget(prevState, cmd.FindingID)
				}
				if rerr != nil {
					// Ambiguous/unknown ID: dismiss nothing.
					_ = poster.PostReply(ctx, cmd, "Dismissal not applied: "+rerr.Error())
					continue
				}
				if !containsString(prevState.Dismissed, f.ID) {
					prevState.Dismissed = append(prevState.Dismissed, f.ID)
					// Suppress it from this run's result too.
					kept := res.Findings[:0]
					for _, rf := range res.Findings {
						if rf.ID != f.ID {
							kept = append(kept, rf)
						}
					}
					res.Findings = kept
					res.Suppressed++
					review.RefreshSummary(&res)
					res.ReviewState = review.DecideReviewState(res, cfg)
				}
				// Best effort: record a learning locally too
				// (in CI this only affects this checkout; the
				// walkthrough state carries the dismissal).
				_ = review.AppendLearning(*dir, f, note)
				resolved, rerr2 := poster.ResolveThread(ctx, cmd)
				msg := "Dismissed finding `" + f.ID + "`. It will not be flagged again on this PR; commit the learning (`.localci/learnings.yaml`) to share it repo-wide."
				if resolved {
					msg += " Thread resolved."
				} else if rerr2 != nil {
					msg += " (Thread could not be auto-resolved: " + rerr2.Error() + ")"
				}
				_ = poster.PostReply(ctx, cmd, msg)
			}
		}
		if _, err := poster.Post(ctx, res, prevState, walkthroughID); err != nil {
			fmt.Fprintf(os.Stderr, "localci review: posting PR review: %v\n", err)
			return 2
		}
		for _, w := range poster.Warnings {
			fmt.Fprintf(os.Stderr, "localci review: warning: %s\n", w)
		}
		fmt.Fprintln(os.Stderr, "localci review: PR review posted")
	}

	if *asJSON {
		out, err := review.FormatJSON(res)
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci review: %v\n", err)
			return 2
		}
		fmt.Print(out)
	} else {
		fmt.Print(review.FormatTerminal(res))
	}
	return review.ExitCode(res, cfg.FailThreshold())
}

// resolveDismissTarget resolves a typed finding ID against the
// findings persisted in the PR state (the ones actually posted
// on this PR).
func resolveDismissTarget(state review.PRState, typed string) (review.Finding, error) {
	var findings []review.Finding
	for _, r := range state.PostedDetails {
		findings = append(findings, review.Finding{
			ID: r.ID, File: r.File, Line: r.Line, Category: r.Category,
			Title: r.Title, Evidence: r.Evidence, Symbol: r.Symbol,
		})
	}
	return review.ResolveFindingID(findings, typed)
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func fixNoteSuffix(f review.Finding) string {
	if f.Suggestion != "" && f.SuggestionReady && review.SensitivePath(f.File) && !f.FixVerified {
		return " One-click fixes on sensitive paths require fix verification to pass first."
	}
	if f.FixNote != "" {
		return " " + f.FixNote
	}
	return ""
}

// loadBaseContents fetches pre-change versions of changed and
// deleted files for cross-file comparison.
func loadBaseContents(dir string, opts review.DiffOptions, cs review.ChangeSet) map[string]string {
	ref := review.BaseRefFor(opts)
	base := map[string]string{}
	for _, fd := range cs.Files {
		if fd.IsNew {
			continue
		}
		if content, ok := review.BaseContent(dir, ref, fd.Path); ok {
			base[fd.Path] = content
		}
	}
	for _, path := range cs.DeletedFiles {
		if content, ok := review.BaseContent(dir, ref, path); ok {
			base[path] = content
		}
	}
	return base
}

func runIndex(args []string) int {
	fs := flag.NewFlagSet("index", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dir := fs.String("dir", ".", "repo directory")
	status := fs.Bool("status", false, "report index state without rebuilding")
	rebuild := fs.Bool("rebuild", false, "force a full rebuild (ignore the existing index)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "localci index: takes no positional arguments")
		return 2
	}
	cfg, err := review.LoadConfig(*dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "localci index: %v\n", err)
		return 2
	}
	if *status {
		stats, exists, err := review.IndexStatus(*dir, cfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "localci index: %v\n", err)
			return 2
		}
		if !exists {
			fmt.Println("No repo index yet. Run `localci index` to build one.")
			return 0
		}
		fmt.Print(review.FormatIndexStats(stats))
		return 0
	}
	if *rebuild {
		if err := review.RemoveIndexDir(*dir); err != nil {
			fmt.Fprintf(os.Stderr, "localci index: refusing to remove index: %v\n", err)
			return 2
		}
	}
	ctx := context.Background()
	embedder := review.NewHTTPEmbedder(cfg.Provider)
	var emb review.Embedder
	if embedder != nil {
		emb = embedder
	}
	_, stats, err := review.BuildOrRefreshIndex(ctx, *dir, cfg, emb)
	if err != nil && stats.Files == 0 {
		fmt.Fprintf(os.Stderr, "localci index: %v\n", err)
		return 2
	}
	fmt.Print(review.FormatIndexStats(stats))
	if err != nil {
		// Embeddings were configured but failed; the lexical
		// index above is saved and usable.
		fmt.Fprintf(os.Stderr, "localci index: embeddings failed: %v\n", err)
		return 2
	}
	return 0
}

// runServe runs the always-on review service (Phase 4).
func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", "", "serve config file (YAML); see docs/SERVE.md")
	check := fs.Bool("check", false, "validate config, token and provider, then exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "localci serve: takes no positional arguments")
		return 2
	}
	if *configPath == "" {
		fmt.Fprintln(os.Stderr, "localci serve: --config is required")
		return 2
	}
	cfg, err := serve.LoadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "localci serve: %v\n", err)
		return 2
	}
	for _, w := range cfg.Warnings {
		fmt.Fprintf(os.Stderr, "localci serve: warning: %s\n", w)
	}
	if *check {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if err := serve.Check(ctx, cfg); err != nil {
			fmt.Fprintf(os.Stderr, "localci serve --check: %v\n", err)
			return 2
		}
		fmt.Println("localci serve --check: all checks passed")
		return 0
	}
	srv, err := serve.NewServer(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "localci serve: %v\n", err)
		return 2
	}
	ctx, stop := signalContext()
	defer stop()
	if err := srv.Run(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "localci serve: %v\n", err)
		return 2
	}
	return 0
}

// signalContext returns a context cancelled on SIGINT/SIGTERM.
func signalContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case <-ch:
			cancel()
		case <-ctx.Done():
		}
		signal.Stop(ch)
	}()
	return ctx, cancel
}
