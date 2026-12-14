package fingerprint

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Severities, most to least dangerous:
//   - "critical": will very likely break CI (missing env var or
//     runtime, major version change, lockfile drift).
//   - "warning": may break CI (minor version drift, OS/timezone/
//     locale mismatch, different commit).
//   - "info": usually harmless (CPU / memory — a laptop and a CI
//     runner rarely have the same hardware).
const (
	SeverityCritical = "critical"
	SeverityWarning  = "warning"
	SeverityInfo     = "info"
)

// Difference is one mismatch between two fingerprints.
// A is the first file (usually local), B is the second (usually CI).
type Difference struct {
	Field string `json:"field"`
	// A and B hold the differing values, as human-readable strings.
	// git_commit carries the full commit; human output truncates.
	A string `json:"a,omitempty"`
	B string `json:"b,omitempty"`
	// Detail explains the mismatch, e.g. "missing in CI".
	Detail string `json:"detail,omitempty"`
	// Severity is "critical", "warning", or "info".
	Severity string `json:"severity"`
	// Fix is a concrete suggested fix, when one applies.
	Fix string `json:"fix,omitempty"`
	// Hidden marks a difference hidden by workflow-aware
	// filtering but shown via --show-unused.
	Hidden bool `json:"hidden,omitempty"`
}

// Diff compares a (local) with b (CI) and returns every difference,
// sorted by severity (critical first) then field. Each difference
// carries a severity and a suggested fix. A field is compared
// only when present in both fingerprints (absent is not zero);
// pre-format fingerprints skip runtime/tool/case/executable/
// symlink comparisons (see DiffWithNotes for the note).
func Diff(a, b *Fingerprint) []Difference {
	diffs, _ := DiffWithNotes(a, b)
	return diffs
}

// DiffWithNotes is Diff plus notes about comparisons that were
// skipped (e.g. older fingerprint format), for display.
func DiffWithNotes(a, b *Fingerprint) ([]Difference, []string) {
	out := []Difference{}
	if a == nil || b == nil {
		return out, nil
	}
	add := func(field, av, bv, detail, severity string) {
		d := Difference{Field: field, A: av, B: bv, Detail: detail, Severity: severity}
		d.Fix = Suggest(d)
		out = append(out, d)
	}
	both := func(name string) bool { return a.HasField(name) && b.HasField(name) }
	preFormat := a.IsPreFormat() || b.IsPreFormat()
	skipped := 0

	if both("os") && a.OS != b.OS {
		add("os", a.OS, b.OS, "", SeverityWarning)
	}
	if both("arch") && a.Arch != b.Arch {
		add("arch", a.Arch, b.Arch, "", SeverityWarning)
	}
	if both("timezone") && a.Timezone != b.Timezone {
		add("timezone", a.Timezone, b.Timezone, "", SeverityWarning)
	}
	if both("locale") && a.Locale != b.Locale {
		add("locale", a.Locale, b.Locale, "", SeverityWarning)
	}
	if both("git_commit") && a.GitCommit != b.GitCommit {
		add("git_commit", a.GitCommit, b.GitCommit, "different commits — are you comparing the same push?", SeverityWarning)
	}
	// Case sensitivity: unknown (nil) on either side skips the
	// comparison; pre-format fingerprints skip it too.
	if preFormat {
		if a.CaseSensitive != nil || b.CaseSensitive != nil {
			skipped++
		}
	} else if both("case_sensitive") {
		av, aok := a.CaseSensitiveValue()
		bv, bok := b.CaseSensitiveValue()
		if aok && bok && av != bv {
			add("case_sensitive", strconv.FormatBool(av), strconv.FormatBool(bv), "a file that differs only by case will fail on one side", SeverityCritical)
		}
	}
	if both("cpu_count") && a.CPUCount != b.CPUCount {
		add("cpu_count", strconv.Itoa(a.CPUCount), strconv.Itoa(b.CPUCount), "hardware differs — usually harmless", SeverityInfo)
	}
	if both("memory_mb") && a.MemoryMB != b.MemoryMB && a.MemoryMB != 0 && b.MemoryMB != 0 {
		add("memory_mb", strconv.FormatInt(a.MemoryMB, 10), strconv.FormatInt(b.MemoryMB, 10), "hardware differs — usually harmless", SeverityInfo)
	}
	if both("runner_image") && a.RunnerImage != b.RunnerImage && (a.RunnerImage != "" || b.RunnerImage != "") {
		add("runner_image", orMissing(a.RunnerImage), orMissing(b.RunnerImage), "runner image changed — the baseline may be stale", SeverityWarning)
	}
	if both("os_release") && a.OSRelease != b.OSRelease && (a.OSRelease != "" || b.OSRelease != "") {
		add("os_release", orMissing(a.OSRelease), orMissing(b.OSRelease), "OS release differs — system packages may differ too", SeverityWarning)
	}
	if both("container_image") && a.ContainerImage != b.ContainerImage && (a.ContainerImage != "" || b.ContainerImage != "") {
		add("container_image", orMissing(a.ContainerImage), orMissing(b.ContainerImage), "Dockerfile base image differs", SeverityWarning)
	}
	if both("line_endings") && a.LineEndings != b.LineEndings && (a.LineEndings != "" || b.LineEndings != "") {
		add("line_endings", orMissing(a.LineEndings), orMissing(b.LineEndings), "line endings differ — check .gitattributes / core.autocrlf", SeverityWarning)
	}
	if preFormat {
		skipped += 2 // executable_files + symlinks
	} else {
		if both("executable_files") && a.ExecutableFiles != b.ExecutableFiles {
			add("executable_files", strconv.Itoa(a.ExecutableFiles), strconv.Itoa(b.ExecutableFiles), "executable file count differs — a chmod may have been lost", SeverityWarning)
		}
		if both("symlinks") && a.Symlinks != b.Symlinks {
			add("symlinks", strconv.Itoa(a.Symlinks), strconv.Itoa(b.Symlinks), "symlink count differs — symlinks break on Windows runners", SeverityWarning)
		}
	}

	// Services: union of names, from the workflow's services: block.
	if both("services") {
		for _, name := range unionKeys(a.Services, b.Services) {
			av, aok := a.Services[name]
			bv, bok := b.Services[name]
			switch {
			case !aok:
				add("service:"+name, "(missing)", bv, "service only in CI", SeverityWarning)
			case !bok:
				add("service:"+name, av, "(missing)", "service only locally", SeverityWarning)
			case av != bv:
				add("service:"+name, av, bv, "service image differs", SeverityWarning)
			}
		}
	}

	// Runtimes: compared only when both sides recorded the
	// runtimes map and neither is pre-format. A runtime missing
	// on a side that recorded runtimes (format >= 1) is
	// critical; a side that recorded nothing cannot convict.
	if preFormat {
		skipped += len(unionKeys(a.Runtimes, b.Runtimes))
	} else if both("runtimes") {
		for _, name := range unionKeys(a.Runtimes, b.Runtimes) {
			av, aok := a.Runtimes[name]
			bv, bok := b.Runtimes[name]
			switch {
			case !aok:
				add("runtime:"+name, "(missing)", bv, "missing locally", SeverityCritical)
			case !bok:
				add("runtime:"+name, av, "(missing)", "missing in CI", SeverityCritical)
			case !versionsEqual(av, bv):
				add("runtime:"+name, av, bv, "", runtimeSeverity(av, bv))
			}
		}
	}

	// Tools: an absent tools field skips the comparison, but a
	// present-but-empty one compares (a missing tool is
	// critical). Pre-format fingerprints skip tools entirely.
	if preFormat {
		skipped += len(unionKeys(a.Tools, b.Tools))
	} else if both("tools") {
		for _, name := range unionKeys(a.Tools, b.Tools) {
			av, aok := a.Tools[name]
			bv, bok := b.Tools[name]
			switch {
			case !aok:
				add("tool:"+name, "(missing)", bv, "missing locally", SeverityCritical)
			case !bok:
				add("tool:"+name, av, "(missing)", "missing in CI", SeverityCritical)
			case !versionsEqual(av, bv):
				add("tool:"+name, av, bv, "", SeverityWarning)
			}
		}
	}

	// Env names: names only, never values. When either side is
	// Windows, names compare case-insensitively (Windows env
	// names are case-insensitive): a case-only difference is
	// one warning, not two missing-var criticals.
	if both("env_names") {
		foldCase := strings.EqualFold(a.OS, "windows") || strings.EqualFold(b.OS, "windows")
		for _, e := range envNameDiffs(a.EnvNames, b.EnvNames, foldCase) {
			add(e.field, e.a, e.b, e.detail, e.severity)
		}
	}

	// Env values: only for vars the user explicitly opted in to
	// with --include-values. A wrong value (e.g. NODE_ENV) is a
	// critical mismatch — the name matched, the value didn't.
	if both("env_values") {
		for _, name := range unionKeys(a.EnvValues, b.EnvValues) {
			av, aok := a.EnvValues[name]
			bv, bok := b.EnvValues[name]
			switch {
			case aok && bok && av != bv:
				add("env_value:"+name, av, bv, "value differs", SeverityCritical)
			case aok && !bok:
				add("env_value:"+name, av, "(missing)", "value not recorded in CI — re-capture with --include-values "+name, SeverityWarning)
			case !aok && bok:
				add("env_value:"+name, "(missing)", bv, "value not recorded locally — re-capture with --include-values "+name, SeverityWarning)
			}
		}
	}

	// Lockfiles: union of paths, compare hashes (first 12 chars in output).
	// When both sides recorded package versions, the detail names
	// the packages that changed instead of just saying "hash changed".
	if both("lockfiles") {
		for _, p := range unionKeys(a.Lockfiles, b.Lockfiles) {
			av, aok := a.Lockfiles[p]
			bv, bok := b.Lockfiles[p]
			switch {
			case !aok:
				add("lockfile:"+p, "(missing)", shortHash(bv), "missing locally", SeverityCritical)
			case !bok:
				add("lockfile:"+p, shortHash(av), "(missing)", "missing in CI", SeverityCritical)
			case av != bv:
				detail := "lockfile changed — run the package manager install step again"
				if changes := lockfilePackageChanges(a.LockfilePackages[p], b.LockfilePackages[p]); len(changes) > 0 {
					detail = "lockfile changed: " + strings.Join(changes, ", ")
				}
				add("lockfile:"+p, shortHash(av), shortHash(bv), detail, SeverityCritical)
			}
		}
	}

	SortDifferences(out)
	var notes []string
	if preFormat && skipped > 0 {
		notes = append(notes, fmt.Sprintf("older fingerprint format: %d comparisons skipped (runtime/tool/case_sensitive/executable/symlink checks need format_version 1 fingerprints — re-capture to enable them)", skipped))
	}
	return out, notes
}

type envDiff struct {
	field, a, b, detail, severity string
}

// envNameDiffs computes env name differences, honouring
// case-insensitive comparison when foldCase is set.
func envNameDiffs(aNames, bNames []string, foldCase bool) []envDiff {
	key := func(s string) string {
		if foldCase {
			return strings.ToUpper(s)
		}
		return s
	}
	aBy := map[string]string{}
	for _, n := range aNames {
		if _, ok := aBy[key(n)]; !ok {
			aBy[key(n)] = n
		}
	}
	bBy := map[string]string{}
	for _, n := range bNames {
		if _, ok := bBy[key(n)]; !ok {
			bBy[key(n)] = n
		}
	}
	var keys []string
	seen := map[string]bool{}
	for k := range aBy {
		seen[k] = true
		keys = append(keys, k)
	}
	for k := range bBy {
		if !seen[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var out []envDiff
	for _, k := range keys {
		an, inA := aBy[k]
		bn, inB := bBy[k]
		switch {
		case inA && inB:
			if foldCase && an != bn {
				out = append(out, envDiff{
					field: "env:" + an, a: "set as " + an, b: "set as " + bn,
					detail:   "env var name differs only by case (same var on Windows)",
					severity: SeverityWarning,
				})
			}
		case inA && !inB:
			out = append(out, envDiff{
				field: "env:" + an, a: "set", b: "(missing)",
				detail: "missing in CI", severity: envSeverity(an),
			})
		case !inA && inB:
			out = append(out, envDiff{
				field: "env:" + bn, a: "(missing)", b: "set",
				detail: "missing locally", severity: envSeverity(bn),
			})
		}
	}
	return out
}

// envSeverity ranks a one-sided env var: known CI-injected
// names (set by the CI system itself, not the repo) are
// warnings in either direction; everything else is critical.
// Workflow-referenced names are upgraded back to critical by
// ApplyWorkflow.
func envSeverity(name string) string {
	if IsCIInjectedEnv(name) {
		return SeverityWarning
	}
	return SeverityCritical
}

// IsCIInjectedEnv reports whether a name matches a known
// CI-injected env var pattern (GitHub Actions, GitLab CI,
// CircleCI, Travis, Jenkins, Azure DevOps).
func IsCIInjectedEnv(name string) bool {
	switch name {
	case "CI", "ImageOS", "ImageVersion", "TF_BUILD", "GITLAB_CI", "CIRCLECI", "TRAVIS":
		return true
	}
	upper := strings.ToUpper(name)
	for _, prefix := range []string{"GITHUB_", "RUNNER_", "AGENT_", "BUILD_", "SYSTEM_", "JENKINS_"} {
		if strings.HasPrefix(upper, prefix) {
			return true
		}
	}
	return false
}

// severityRank orders severities for display: critical first.
func severityRank(s string) int {
	switch s {
	case SeverityCritical:
		return 0
	case SeverityWarning:
		return 1
	case SeverityInfo:
		return 2
	default:
		return 3
	}
}

// SortDifferences sorts diffs by severity (critical, warning,
// info) then field, for stable display.
func SortDifferences(diffs []Difference) {
	sort.SliceStable(diffs, func(i, j int) bool {
		ri, rj := severityRank(diffs[i].Severity), severityRank(diffs[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return diffs[i].Field < diffs[j].Field
	})
}

// HasActionable reports whether any difference is likely to cause a
// CI failure — i.e. any critical difference.
func HasActionable(diffs []Difference) bool {
	for _, d := range diffs {
		if d.Severity == SeverityCritical {
			return true
		}
	}
	return false
}

// HasCritical is the same as HasActionable, with a clearer name.
func HasCritical(diffs []Difference) bool { return HasActionable(diffs) }

// ignoreFamilies are field families that --ignore can name as a
// whole ("lockfile" ignores every lockfile: diff).
var ignoreFamilies = map[string]bool{
	"lockfile": true, "env": true, "runtime": true, "tool": true, "service": true,
	"env_value": true,
}

// ignoreMatches reports whether an --ignore entry matches a diff
// field: exact match, a family name ("env" matches "env:FOO"),
// a family prefix ("env:"), or a field prefix ending at a
// family boundary.
func ignoreMatches(entry, field string) bool {
	if entry == field {
		return true
	}
	if strings.HasSuffix(entry, ":") && strings.HasPrefix(field, entry) {
		return true
	}
	if ignoreFamilies[entry] && strings.HasPrefix(field, entry+":") {
		return true
	}
	return false
}

// IgnoreFields drops diffs whose field is in ignore (e.g.
// "git_commit"). Family entries match by prefix: "lockfile"
// drops every lockfile: diff. A baseline is an environment
// snapshot, not a commit pointer: in CI the baseline's commit
// always differs from the PR head, so the Action ignores
// git_commit — otherwise every PR would fail on the commit
// alone. Standalone `localci diff` keeps git_commit unless
// asked, via --ignore.
func IgnoreFields(diffs []Difference, ignore []string) []Difference {
	out, _ := IgnoreFieldsWithWarnings(diffs, ignore)
	return out
}

// IgnoreFieldsWithWarnings is IgnoreFields plus a warning for
// every ignore entry that matched nothing (usually a typo).
func IgnoreFieldsWithWarnings(diffs []Difference, ignore []string) ([]Difference, []string) {
	var entries []string
	for _, f := range ignore {
		if f = strings.TrimSpace(f); f != "" {
			entries = append(entries, f)
		}
	}
	if len(entries) == 0 {
		return diffs, nil
	}
	matched := make([]bool, len(entries))
	out := []Difference{}
	for _, d := range diffs {
		ignored := false
		for i, e := range entries {
			if ignoreMatches(e, d.Field) {
				matched[i] = true
				ignored = true
			}
		}
		if !ignored {
			out = append(out, d)
		}
	}
	var warnings []string
	for i, e := range entries {
		if !matched[i] {
			warnings = append(warnings, fmt.Sprintf("--ignore entry %q matched no differences", e))
		}
	}
	return out, warnings
}

// WorkflowUsage is the minimal interface Diff needs from a parsed
// workflow directory, so this package does not depend on YAML.
type WorkflowUsage interface {
	// UsedRuntime reports whether any workflow uses this runtime.
	UsedRuntime(name string) bool
	// UsedEnv reports whether any workflow references this env var.
	UsedEnv(name string) bool
	// RunsOn reports the runner labels the workflows ask for.
	RunsOnLabels() []string
	// HasWorkflows reports whether any workflow file was parsed at all.
	HasWorkflows() bool
}

// ToolUsage is optionally implemented by workflow usage to
// filter tool: diffs by actual tool usage.
type ToolUsage interface {
	UsedTool(name string) bool
}

// ServiceUsage is optionally implemented by workflow usage to
// filter service: diffs.
type ServiceUsage interface {
	UsedService(name string) bool
}

// ApplyWorkflow splits diffs into shown and hidden, based on what
// the workflows actually use. Hidden diffs are the false positives
// Phase 3 removes: a mismatch in something no job touches.
//
// Rules:
//   - cpu/memory: always hidden (info only).
//   - runner_image: always hidden. GitHub updates runner images
//     roughly weekly, so a baseline's image drifts on every PR;
//     showing it would fail every PR on image drift alone (dogfood
//     caught this: baseline ubuntu26/20261116.88.1 vs CI
//     ubuntu26/20261116.202.1, two days apart). The os field and
//     runtime versions still catch meaningful platform change, and
//     the baseline-staleness warning covers age. Standalone diff
//     (no --workflows) still shows it.
//   - runtime:X: shown only if a workflow uses X.
//   - env:X / env_value:X: shown only if a workflow references X;
//     a workflow-referenced env var is critical even when its
//     name matches a CI-injected pattern.
//   - tool:X: shown only if a workflow uses tool X.
//   - service:X: shown only if a workflow declares services or
//     references the service name.
//   - timezone: shown only if a workflow sets TZ; locale: only if
//     it sets LANG / LC_ALL / LC_CTYPE.
//   - os/arch: shown only if the CI platform doesn't match any
//     runs-on label (e.g. workflow says macos-latest but CI ran
//     ubuntu) — a macOS laptop vs an Ubuntu runner is expected.
//   - lockfile, git_commit, case_sensitive: always shown.
//   - No workflows found: everything is shown (fail-open).
func ApplyWorkflow(diffs []Difference, usage WorkflowUsage) (shown, hidden []Difference) {
	if usage == nil || !usage.HasWorkflows() {
		return diffs, nil
	}
	shown = []Difference{}
	hidden = []Difference{}
	for _, d := range diffs {
		if workflowUses(d, usage) {
			// A workflow-referenced missing env var stays
			// critical even if its name looks CI-injected.
			// (A case-only name difference stays a warning:
			// it is the same var on Windows.)
			if strings.HasPrefix(d.Field, "env:") && d.Severity != SeverityCritical &&
				(d.Detail == "missing in CI" || d.Detail == "missing locally") {
				d.Severity = SeverityCritical
				d.Fix = Suggest(d)
			}
			shown = append(shown, d)
		} else {
			hidden = append(hidden, d)
		}
	}
	SortDifferences(shown)
	SortDifferences(hidden)
	return shown, hidden
}

func workflowUses(d Difference, usage WorkflowUsage) bool {
	switch {
	case d.Field == "cpu_count" || d.Field == "memory_mb" ||
		d.Field == "runner_image":
		return false
	case strings.HasPrefix(d.Field, "runtime:"):
		return usage.UsedRuntime(strings.TrimPrefix(d.Field, "runtime:"))
	case strings.HasPrefix(d.Field, "env:"):
		return usage.UsedEnv(strings.TrimPrefix(d.Field, "env:"))
	case strings.HasPrefix(d.Field, "env_value:"):
		return usage.UsedEnv(strings.TrimPrefix(d.Field, "env_value:"))
	case strings.HasPrefix(d.Field, "lockfile:"):
		return true
	case strings.HasPrefix(d.Field, "tool:"):
		if tu, ok := usage.(ToolUsage); ok {
			return tu.UsedTool(strings.TrimPrefix(d.Field, "tool:"))
		}
		return true
	case strings.HasPrefix(d.Field, "service:"):
		if su, ok := usage.(ServiceUsage); ok {
			return su.UsedService(strings.TrimPrefix(d.Field, "service:"))
		}
		return true
	case d.Field == "git_commit" || d.Field == "case_sensitive" ||
		d.Field == "container_image" || d.Field == "line_endings" ||
		d.Field == "executable_files" || d.Field == "symlinks":
		return true
	case d.Field == "os_release":
		return !osReleaseMatches(usage.RunsOnLabels(), d.B)
	case d.Field == "timezone":
		return usage.UsedEnv("TZ") || usage.UsedEnv("TIMEZONE")
	case d.Field == "locale":
		return usage.UsedEnv("LANG") || usage.UsedEnv("LC_ALL") || usage.UsedEnv("LC_CTYPE")
	case d.Field == "os" || d.Field == "arch":
		return !runsOnMatches(usage.RunsOnLabels(), d.B)
	}
	return true
}

// osReleaseMatches reports whether a runs-on label implies the
// given OS release string (the CI side), e.g. "ubuntu 24.04"
// matches "ubuntu-latest" and "ubuntu-24.04" but not
// "ubuntu-22.04": a versioned label requires a version match,
// a -latest label requires only a distro match.
func osReleaseMatches(labels []string, osRelease string) bool {
	fields := strings.Fields(strings.ToLower(osRelease))
	if len(fields) == 0 {
		return false
	}
	distro := fields[0]
	release := ""
	if len(fields) > 1 {
		release = fields[1]
	}
	for _, label := range labels {
		l := strings.ToLower(label)
		if !strings.Contains(l, distro) {
			continue
		}
		ver := labelVersion(l, distro)
		if ver == "" || ver == "latest" {
			return true
		}
		if release == ver || strings.HasPrefix(release, ver+".") {
			return true
		}
		// macos-14 implies any 14.x release.
		if major := strings.SplitN(release, ".", 2)[0]; major == ver {
			return true
		}
	}
	return false
}

// labelVersion extracts the version suffix of a runs-on label
// for a distro: "ubuntu-22.04" -> "22.04", "macos-latest" ->
// "latest", "ubuntu-latest-arm" -> "latest".
func labelVersion(label, distro string) string {
	i := strings.Index(label, distro)
	if i < 0 {
		return ""
	}
	rest := label[i+len(distro):]
	rest = strings.TrimPrefix(rest, "-")
	rest = strings.TrimSuffix(rest, "-arm")
	rest = strings.TrimSuffix(rest, "-arm64")
	rest = strings.TrimSuffix(rest, "-intel")
	rest = strings.TrimSuffix(rest, "-x64")
	return rest
}

// runsOnPlatform maps a runs-on label to its (GOOS, GOARCH).
// Unknown labels return ("", "").
func runsOnPlatform(label string) (string, string) {
	l := strings.ToLower(label)
	arm := strings.Contains(l, "-arm") || strings.Contains(l, "arm64")
	switch {
	case strings.Contains(l, "ubuntu"):
		if arm {
			return "linux", "arm64"
		}
		return "linux", "amd64"
	case strings.Contains(l, "macos"):
		if arm {
			return "darwin", "arm64"
		}
		ver := labelVersion(l, "macos")
		if ver == "latest" || ver == "" {
			return "darwin", "arm64"
		}
		if n, err := strconv.Atoi(strings.SplitN(ver, ".", 2)[0]); err == nil {
			if n <= 13 {
				return "darwin", "amd64"
			}
			return "darwin", "arm64"
		}
		return "darwin", "arm64"
	case strings.Contains(l, "windows"):
		if arm {
			return "windows", "arm64"
		}
		return "windows", "amd64"
	}
	return "", ""
}

// runsOnMatches reports whether a runs-on label implies the given
// platform string (the CI side's OS or arch). "ubuntu-latest"
// implies linux/amd64, "macos-13" implies darwin/amd64,
// "macos-latest" implies darwin/arm64, and so on.
func runsOnMatches(labels []string, platform string) bool {
	for _, label := range labels {
		osName, arch := runsOnPlatform(label)
		if platform == osName || platform == arch {
			return true
		}
	}
	return false
}

func unionKeys(a, b map[string]string) []string {
	seen := map[string]bool{}
	var out []string
	for k := range a {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	for k := range b {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func unionStrings(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(append([]string{}, a...), b...) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// lockfilePackageChanges describes which packages changed between
// two versions of one lockfile, e.g. ["react 18.2.0 → 18.3.0",
// "lodash added", "moment removed"]. At most 5 entries, plus a
// "+N more" tail. Empty when there is nothing to compare.
func lockfilePackageChanges(a, b map[string]string) []string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	var changes []string
	for _, name := range unionKeys(a, b) {
		av, aok := a[name]
		bv, bok := b[name]
		switch {
		case !aok:
			changes = append(changes, name+" added ("+bv+")")
		case !bok:
			changes = append(changes, name+" removed")
		case av != bv:
			changes = append(changes, name+" "+av+" → "+bv)
		}
	}
	if len(changes) > 5 {
		changes = append(changes[:5], fmt.Sprintf("+%d more", len(changes)-5))
	}
	return changes
}

func orMissing(s string) string {
	if s == "" {
		return "(missing)"
	}
	return s
}

func shortSHA(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func shortHash(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// FormatHuman renders diffs as the CLI's human output.
// aLabel / bLabel are e.g. "local" and "CI".
func FormatHuman(diffs []Difference, aLabel, bLabel string) string {
	return FormatHumanWithHidden(diffs, nil, aLabel, bLabel)
}

// FormatHumanWithHidden is FormatHuman plus a note about diffs
// hidden by workflow-aware filtering.
func FormatHumanWithHidden(diffs, hidden []Difference, aLabel, bLabel string) string {
	if len(diffs) == 0 {
		out := fmt.Sprintf("No differences — %s and %s fingerprints match.\n", aLabel, bLabel)
		if len(hidden) > 0 {
			out += fmt.Sprintf("%d difference(s) hidden — not used by any workflow job.\n", len(hidden))
		}
		return out
	}
	var critical, warning, info int
	for _, d := range diffs {
		switch d.Severity {
		case SeverityCritical:
			critical++
		case SeverityWarning:
			warning++
		default:
			info++
		}
	}
	out := fmt.Sprintf("Found %d difference(s) — %s vs %s (%d critical, %d warning, %d info):\n",
		len(diffs), aLabel, bLabel, critical, warning, info)
	for _, d := range diffs {
		av, bv := d.A, d.B
		if d.Field == "git_commit" {
			// Human output truncates commits; JSON keeps them full.
			av, bv = shortSHA(av), shortSHA(bv)
		}
		line := fmt.Sprintf("  [%s] %s: %s = %s, %s = %s", d.Severity, d.Field, aLabel, av, bLabel, bv)
		if d.Detail != "" {
			line += fmt.Sprintf("  (%s)", d.Detail)
		}
		if d.Hidden {
			line += "  (hidden — not used by any workflow job)"
		}
		out += line + "\n"
		if d.Fix != "" {
			out += fmt.Sprintf("      Fix: %s\n", d.Fix)
		}
	}
	if len(hidden) > 0 {
		out += fmt.Sprintf("%d difference(s) hidden — not used by any workflow job (use --show-unused to see them).\n", len(hidden))
	}
	return out
}
