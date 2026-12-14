package hermetic

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/Ciago-Technologies/local-ci/internal/container"
	"github.com/Ciago-Technologies/local-ci/internal/fingerprint"
)

// SelectLastFailed returns the most recent genuinely failed
// run. Cached records (not fresh evidence) and
// quarantine-excused runs (reported as passed) are skipped:
// replaying either would chase a failure that was never a
// fresh, unexcused outcome.
func SelectLastFailed(records []RunRecord) (*RunRecord, bool) {
	for i := len(records) - 1; i >= 0; i-- {
		r := records[i]
		if r.ExitCode == 0 || r.Cached || r.QuarantinedOnly {
			continue
		}
		return &r, true
	}
	return nil, false
}

// SelectForJob returns the most recent failed run of a job, or
// its most recent run when it never failed. Replay's --job
// mode uses SelectJobReplay instead (latest command, failed
// run as context).
func SelectForJob(records []RunRecord, job string) (*RunRecord, bool) {
	var latest *RunRecord
	for i := len(records) - 1; i >= 0; i-- {
		if records[i].Job != job {
			continue
		}
		if records[i].ExitCode != 0 {
			r := records[i]
			return &r, true
		}
		if latest == nil {
			r := records[i]
			latest = &r
		}
	}
	if latest != nil {
		return latest, true
	}
	return nil, false
}

// SelectJobReplay selects the records replay --job needs: the
// latest fresh run of the job supplies the command (the job's
// current invocation), and the most recent genuinely failed
// fresh run supplies the environment context (fingerprint,
// image, services) to reproduce. failed is nil when the job
// never failed; ok is false when the job has no fresh runs.
func SelectJobReplay(records []RunRecord, job string) (latest, failed *RunRecord, ok bool) {
	for i := len(records) - 1; i >= 0; i-- {
		r := records[i]
		if r.Job != job || r.Cached {
			continue
		}
		if latest == nil {
			lr := r
			latest = &lr
		}
		if failed == nil && r.ExitCode != 0 && !r.QuarantinedOnly {
			fr := r
			failed = &fr
		}
		if latest != nil && failed != nil {
			break
		}
	}
	return latest, failed, latest != nil
}

// runtimeImage maps a fingerprint runtime name to its official
// Docker image repository.
var runtimeImage = map[string]string{
	"go":     "golang",
	"node":   "node",
	"python": "python",
	"rust":   "rust",
	"java":   "eclipse-temurin",
	"ruby":   "ruby",
	"dotnet": "mcr.microsoft.com/dotnet/sdk",
	"bun":    "oven/bun",
	"deno":   "denoland/deno",
}

// runtimePriority orders runtimes when the command names none.
var runtimePriority = []string{"go", "node", "python", "rust", "java", "ruby", "dotnet", "bun", "deno"}

// commandRuntime detects which runtime a command exercises,
// including build-tool wrappers (mvnw/gradlew run Java,
// gotestsum runs Go tests).
func commandRuntime(command []string, script bool) string {
	joined := " " + strings.ToLower(strings.Join(command, " ")) + " "
	switch {
	case containsAny(joined, " go test", " go build", " go run", " golangci", " go vet", " gotestsum"):
		return "go"
	case containsAny(joined, " npm ", " yarn ", " pnpm ", " node ", " npx ", " jest", " vitest"):
		return "node"
	case containsAny(joined, " pytest", " python", " pip ", " pip3 "):
		return "python"
	case containsAny(joined, " cargo "):
		return "rust"
	case containsAny(joined, " mvn ", " mvnw", " gradle", " gradlew", " java ", " javac "):
		return "java"
	case containsAny(joined, " bundle ", " rspec", " ruby ", " rake "):
		return "ruby"
	case containsAny(joined, " dotnet "):
		return "dotnet"
	case containsAny(joined, " bun "):
		return "bun"
	case containsAny(joined, " deno "):
		return "deno"
	}
	return ""
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

var versionRe = regexp.MustCompile(`^v?(\d+)\.(\d+)(?:\.(\d+))?`)
var majorRe = regexp.MustCompile(`^v?(\d+)`)

// imageTag derives a Docker tag from a recorded runtime
// version: major.minor where the official image publishes it,
// major for Java (temurin tags are major-based; legacy Java
// 1.8.x maps to 8). truncated reports whether the tag drops
// recorded precision (1.23.4 -> 1.23) — replay warns, because
// the patch version is not reproduced. ok=false when no
// version could be parsed.
func imageTag(runtimeName, version string) (tag string, truncated, ok bool) {
	v := strings.TrimSpace(version)
	if runtimeName == "java" {
		m := versionRe.FindStringSubmatch(v)
		if m == nil {
			if mj := majorRe.FindStringSubmatch(v); mj != nil {
				return mj[1], false, true
			}
			return "", false, false
		}
		major, minor := m[1], m[2]
		if major == "1" {
			// Legacy numbering: 1.8.x is Java 8.
			return minor, m[3] != "", true
		}
		return major, true, true // temurin tags drop minor+patch
	}
	m := versionRe.FindStringSubmatch(v)
	if m != nil {
		return m[1] + "." + m[2], m[3] != "", true
	}
	if mj := majorRe.FindStringSubmatch(v); mj != nil {
		return mj[1], false, true
	}
	return "", false, false
}

// ReplayImage picks the container image that best reproduces a
// recorded fingerprint for a command: the official image of
// the runtime the command exercises, tagged with the recorded
// version. Warnings explain every approximation (patch
// truncation, dropped additional runtimes, unparseable
// versions) — replay never silently substitutes a different
// environment. With no usable runtime it falls back to the
// normal image selection (runner image / Dockerfile /
// default).
func ReplayImage(fp *fingerprint.Fingerprint, command []string, script bool) (string, []string) {
	var warnings []string
	if fp == nil {
		img, _, _ := container.ResolveImage(container.Options{})
		return img, []string{"no fingerprint recorded — using " + img + "; replay environment is approximate"}
	}
	rt := commandRuntime(command, script)
	if rt == "" {
		for _, cand := range runtimePriority {
			if _, ok := fp.Runtimes[cand]; ok {
				rt = cand
				warnings = append(warnings,
					fmt.Sprintf("command does not name a runtime — using recorded %s %s", cand, fp.Runtimes[cand]))
				break
			}
		}
	}
	if rt != "" {
		repo, known := runtimeImage[rt]
		if known {
			if dropped := droppedRuntimesWarning(fp, rt); dropped != "" {
				warnings = append(warnings, dropped)
			}
			if version, ok := fp.Runtimes[rt]; ok {
				if tag, truncated, ok := imageTag(rt, version); ok {
					if truncated {
						warnings = append(warnings,
							fmt.Sprintf("recorded %s %s — image tag %s does not pin the full version; replay may differ in patch-level behaviour", rt, version, tag))
					}
					return repo + ":" + tag, warnings
				}
				warnings = append(warnings,
					fmt.Sprintf("recorded %s version %q is not parseable — using %s:latest; replay environment may differ", rt, version, repo))
				return repo + ":latest", warnings
			}
			warnings = append(warnings,
				fmt.Sprintf("command uses %s but the fingerprint records no %s version — using %s:latest; replay environment may differ", rt, rt, repo))
			return repo + ":latest", warnings
		}
	}
	img, source, err := container.ResolveImage(container.Options{Fingerprint: fp})
	if err != nil {
		return container.DefaultImage, append(warnings,
			"no runtime image derivable ("+err.Error()+") — using "+container.DefaultImage)
	}
	warnings = append(warnings, "no runtime image derivable from the fingerprint — using "+img+" ("+source+")")
	return img, warnings
}

// droppedRuntimesWarning names recorded runtimes the chosen
// single-runtime image does not provide.
func droppedRuntimesWarning(fp *fingerprint.Fingerprint, chosen string) string {
	var others []string
	for name, version := range fp.Runtimes {
		if name == chosen {
			continue
		}
		others = append(others, name+" "+version)
	}
	if len(others) == 0 {
		return ""
	}
	sort.Strings(others)
	return fmt.Sprintf("fingerprint also records %s — the %s image does not provide them; replay environment may differ",
		strings.Join(others, ", "), chosen)
}

// ReplayImageForRecord picks the replay image for a recorded
// run: the image the run actually used wins over any
// runtime-derived guess. When the recorded image differs from
// the derived one, that variant difference is warned about;
// when no image was recorded, the fallback is warned about.
func ReplayImageForRecord(rec *RunRecord, fp *fingerprint.Fingerprint, command []string, script bool) (string, []string) {
	derived, warnings := ReplayImage(fp, command, script)
	if rec == nil || rec.Image == "" {
		return derived, append([]string{"no image recorded for this run — using the runtime-derived image"}, warnings...)
	}
	if rec.Image == derived {
		return rec.Image, warnings
	}
	out := []string{fmt.Sprintf("recorded image %s differs from the runtime-derived image %s — using the recorded image", rec.Image, derived)}
	if fp != nil {
		if rt := commandRuntime(command, script); rt != "" {
			if dropped := droppedRuntimesWarning(fp, rt); dropped != "" {
				out = append(out, dropped)
			}
		}
	}
	return rec.Image, out
}

// ReplayEnv returns env assignments reproducing the recorded
// timezone and locale. See ReplayEnvWithWarnings.
func ReplayEnv(fp *fingerprint.Fingerprint) []string {
	env, _ := ReplayEnvWithWarnings(fp)
	return env
}

// ReplayEnvWithWarnings returns env assignments reproducing
// the recorded timezone and locale, with warnings for values
// that cannot be reproduced. A recorded timezone of "Local"
// (unresolved at capture time) or "" is never emitted as
// TZ=Local — that would silently mean "container default".
func ReplayEnvWithWarnings(fp *fingerprint.Fingerprint) ([]string, []string) {
	if fp == nil {
		return nil, []string{"no fingerprint recorded — timezone and locale not reproduced"}
	}
	var env, warnings []string
	switch fp.Timezone {
	case "":
		warnings = append(warnings, "no timezone recorded — the container's default timezone applies; replay may differ")
	case "Local":
		warnings = append(warnings, "recorded timezone is \"Local\" (unresolved at capture) — not setting TZ; replay timezone may differ")
	default:
		env = append(env, "TZ="+fp.Timezone)
	}
	if fp.Locale != "" {
		env = append(env, "LANG="+fp.Locale)
	}
	return env, warnings
}

// ReplayServices returns --service entries for the services
// the recorded fingerprint's workflow asked for.
func ReplayServices(fp *fingerprint.Fingerprint) []string {
	if fp == nil || len(fp.Services) == 0 {
		return nil
	}
	names := make([]string, 0, len(fp.Services))
	for n := range fp.Services {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, n+"="+fp.Services[n])
	}
	return out
}

// ReplayServicesForRecord returns the services to restore for
// a recorded run: the services the run itself used win over
// the fingerprint's workflow-derived list.
func ReplayServicesForRecord(rec *RunRecord, fp *fingerprint.Fingerprint) []string {
	if rec != nil && len(rec.Services) > 0 {
		return append([]string{}, rec.Services...)
	}
	return ReplayServices(fp)
}
