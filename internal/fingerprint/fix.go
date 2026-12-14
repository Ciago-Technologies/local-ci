package fingerprint

import (
	"fmt"
	"path"
	"strings"
)

// Suggest returns a concrete fix for a difference, or "" when there
// is nothing actionable to say. Fixes are generic (no workflow
// context needed) — the workflow-aware filter decides whether the
// difference is shown at all.
func Suggest(d Difference) string {
	field := d.Field

	// Env vars.
	if name, ok := strings.CutPrefix(field, "env:"); ok {
		switch d.Detail {
		case "missing in CI":
			return fmt.Sprintf("Add %s in repo Settings > Secrets and variables > Actions, then re-run the workflow.", name)
		case "missing locally":
			return fmt.Sprintf("Set %s locally (export %s=... or add it to your .env file — never commit secrets).", name, name)
		default:
			return fmt.Sprintf("Make sure %s is set on both sides (repo Settings > Secrets and variables > Actions for CI, your shell or .env locally).", name)
		}
	}
	if name, ok := strings.CutPrefix(field, "env_value:"); ok {
		// One-sided: the value was recorded on one side only.
		// The fix is to record it on the other side, never to
		// set the var to the literal "(missing)".
		if d.A == "(missing)" || d.B == "(missing)" || strings.Contains(d.Detail, "not recorded") {
			return fmt.Sprintf("Re-capture the side that did not record %s with --include-values %s, then diff again.", name, name)
		}
		return fmt.Sprintf("Set %s to %q on both sides — in the workflow job env for CI, and in your shell or .env locally.", name, d.B)
	}

	// Runtimes.
	if name, ok := strings.CutPrefix(field, "runtime:"); ok {
		action, versionKey := runtimeAction(name)
		switch d.Detail {
		case "missing in CI":
			return fmt.Sprintf("Add %s in .github/workflows (with %s: %s).", action, versionKey, d.A)
		case "missing locally":
			return fmt.Sprintf("Install %s %s locally to match CI.", name, d.B)
		default:
			if d.Severity == "critical" {
				return fmt.Sprintf("Pin %s: %s in %s and install %s %s locally — the major version changed.", versionKey, d.B, action, name, d.B)
			}
			return fmt.Sprintf("Pin %s: %s in %s, or update your local %s to %s.", versionKey, d.B, action, name, d.B)
		}
	}

	// Tools.
	if name, ok := strings.CutPrefix(field, "tool:"); ok {
		switch d.Detail {
		case "missing in CI":
			return fmt.Sprintf("Install %s %s in CI (add it to the workflow, or use a runner image that includes it).", name, d.A)
		case "missing locally":
			return fmt.Sprintf("Install %s %s locally to match CI.", name, d.B)
		default:
			return fmt.Sprintf("Update %s to %s on both sides — a version drift in a CI tool can change behaviour.", name, d.B)
		}
	}

	// Services.
	if name, ok := strings.CutPrefix(field, "service:"); ok {
		_ = name
		img := d.B
		if img == "(missing)" {
			img = d.A
		}
		return fmt.Sprintf("Use the same image on both sides — set image: %s in the workflow services: block, or update your local setup to match.", img)
	}

	// Lockfiles: the install command depends on the lockfile.
	if p, ok := strings.CutPrefix(field, "lockfile:"); ok {
		cmd := lockfileInstallCommand(path.Base(p))
		if cmd != "" {
			return fmt.Sprintf("Re-run `%s` locally and commit the updated %s.", cmd, path.Base(p))
		}
		return "Re-run the install step locally (npm ci / go mod tidy / pip install) and commit the updated lockfile."
	}

	switch field {
	case "timezone":
		ciTZ := d.B
		if ciTZ == "" || ciTZ == "(missing)" {
			ciTZ = "UTC"
		}
		return fmt.Sprintf("Set TZ: %s in the workflow job env, or run tests locally with TZ=%s to match CI.", ciTZ, ciTZ)
	case "locale":
		return "Set LANG / LC_ALL in the workflow job env to match your local locale."
	case "os", "arch":
		return "The workflow runs on a different platform — if the code is platform-specific, test on a matching runner or in a container."
	case "git_commit":
		return "Compare fingerprints from the same commit — re-capture after pulling."
	case "os_release":
		return "The OS release differs — if the code depends on system packages, pin runs-on to a specific image (e.g. ubuntu-22.04) or match the release locally."
	case "container_image":
		return "Update the Dockerfile FROM line to match CI, or rebuild your local image from the same base."
	case "line_endings":
		return "Add a .gitattributes with '* text=auto' and normalize with `git add --renormalize .`, or set core.autocrlf the same on both sides."
	case "executable_files":
		return "Check `git diff --summary` for mode changes — run `chmod +x` on the right files and commit."
	case "symlinks":
		return "Symlinks don't survive on Windows runners — replace the symlink with the real file, or a build step that creates it."
	case "runner_image":
		return "GitHub updated its runner image. Pin runs-on to a specific image (e.g. ubuntu-22.04) in the workflow, then re-capture the baseline and check the other differences are real."
	case "case_sensitive":
		return "Rename the file so its case matches on both sides; check `git ls-files` for names differing only by case."
	case "cpu_count", "memory_mb":
		return "Usually harmless — ignore unless the job ran out of memory, then split the job or use a larger runner."
	}
	return ""
}

// runtimeAction returns the verified setup action and its
// version input for a runtime. Rust uses dtolnay/rust-toolchain
// (there is no actions/setup-rust), Java needs a distribution
// (temurin), Bun and Deno live outside actions/.
func runtimeAction(name string) (action, versionKey string) {
	switch name {
	case "node":
		return "actions/setup-node", "node-version"
	case "go":
		return "actions/setup-go", "go-version"
	case "python":
		return "actions/setup-python", "python-version"
	case "java":
		return "actions/setup-java (with distribution: temurin)", "java-version"
	case "ruby":
		return "ruby/setup-ruby", "ruby-version"
	case "dotnet":
		return "actions/setup-dotnet", "dotnet-version"
	case "bun":
		return "oven-sh/setup-bun", "bun-version"
	case "deno":
		return "denoland/setup-deno", "deno-version"
	case "rust":
		return "dtolnay/rust-toolchain", "toolchain"
	case "php":
		return "shivammathur/setup-php", "php-version"
	default:
		return "a setup step for " + name, name + "-version"
	}
}

// lockfileInstallCommand returns the install command that
// regenerates/resyncs the named lockfile, or "" when unknown.
func lockfileInstallCommand(base string) string {
	switch base {
	case "package-lock.json":
		return "npm ci"
	case "yarn.lock":
		return "yarn install --frozen-lockfile"
	case "pnpm-lock.yaml":
		return "pnpm install --frozen-lockfile"
	case "go.sum":
		return "go mod tidy"
	case "Pipfile.lock":
		return "pipenv install --deploy"
	case "poetry.lock":
		return "poetry install"
	case "Cargo.lock":
		return "cargo fetch"
	case "Gemfile.lock":
		return "bundle install"
	case "composer.lock":
		return "composer install"
	case "requirements.txt":
		return "pip install -r requirements.txt"
	}
	return ""
}

// normalizeVersion canonicalises a version string for
// comparison: a leading v (or go) is stripped and missing
// numeric components are padded with zeros, so "20.11" equals
// "20.11.0" and "v20.11.0" equals "20.11.0". Non-numeric
// suffixes are kept (lowercased) after the numeric part.
func normalizeVersion(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	if strings.HasPrefix(v, "go") && len(v) > 2 && v[2] >= '0' && v[2] <= '9' {
		v = v[2:]
	}
	// Split off a pre-release/build suffix for padding purposes.
	suffix := ""
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		suffix = strings.ToLower(v[i:])
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	nums := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		// Strip leading zeros from numeric components.
		isNum := true
		for _, c := range p {
			if c < '0' || c > '9' {
				isNum = false
				break
			}
		}
		if isNum {
			p = strings.TrimLeft(p, "0")
			if p == "" {
				p = "0"
			}
		} else {
			p = strings.ToLower(p)
		}
		nums = append(nums, p)
	}
	for len(nums) < 3 {
		nums = append(nums, "0")
	}
	return strings.Join(nums, ".") + suffix
}

// versionsEqual reports whether two version strings denote the
// same version after normalisation.
func versionsEqual(a, b string) bool {
	return normalizeVersion(a) == normalizeVersion(b)
}

// majorVersion returns the first numeric component of a version
// string ("20" for "20.11.0", "1" for "1.23.0"), or "" when it
// cannot be parsed.
func majorVersion(v string) string {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	v = strings.TrimPrefix(v, "go")
	parts := strings.SplitN(v, ".", 2)
	if len(parts) == 0 {
		return ""
	}
	major := parts[0]
	// Cut any suffix glued to the major component.
	for i, c := range major {
		if c < '0' || c > '9' {
			major = major[:i]
			break
		}
	}
	if major == "" {
		return ""
	}
	major = strings.TrimLeft(major, "0")
	if major == "" {
		major = "0"
	}
	return major
}

// runtimeSeverity ranks a version mismatch: a major version change
// is critical, a minor/patch change is a warning.
func runtimeSeverity(a, b string) string {
	ma, mb := majorVersion(a), majorVersion(b)
	if ma != "" && mb != "" && ma != mb {
		return "critical"
	}
	return "warning"
}
