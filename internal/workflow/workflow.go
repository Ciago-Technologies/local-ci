// Package workflow reads .github/workflows/*.yml and reports what a
// job actually uses: runtimes, env vars, runner OS, matrix values,
// and services.
//
// LocalCI's diff is workflow-aware: a mismatch only matters if some
// job uses that runtime or env var. Everything else is noise.
//
// Parsing is best-effort and fail-open: an unparsable workflow file
// is skipped with a warning and makes the whole usage fail-open
// (partial knowledge must never hide a real mismatch), and a
// missing workflows directory means "everything is used".
package workflow

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Usage is what the workflows in a directory collectively use.
type Usage struct {
	// Runtimes maps a runtime name ("node", "go", "python") to the
	// versions the workflows ask for, e.g. node -> {"20", "22"}.
	// Empty version set means "used, version not pinned".
	Runtimes map[string]map[string]bool `json:"runtimes"`
	// Env is the set of env var names referenced by any job or step.
	Env map[string]bool `json:"env"`
	// Tools is the set of tool names ("docker", "make", "git",
	// "gcc", "curl") referenced by scripts or actions.
	Tools map[string]bool `json:"tools,omitempty"`
	// RunsOn lists runner labels, e.g. "ubuntu-latest".
	RunsOn map[string]bool `json:"runs_on"`
	// Services lists service images, e.g. "postgres:16".
	Services []string `json:"services,omitempty"`
	// ServiceImages maps a service name to its image, e.g.
	// postgres -> "postgres:16".
	ServiceImages map[string]string `json:"service_images,omitempty"`
	// ServiceDefs maps a service name to its full definition
	// (image, literal env, healthcheck, ports) so local runs
	// can start services the way the workflow defines them.
	ServiceDefs map[string]ServiceDef `json:"service_defs,omitempty"`
	// Files lists the workflow files that were parsed.
	Files []string `json:"files,omitempty"`
	// Found is true only when at least one job with at least
	// one step was parsed and no workflow file failed to
	// parse. Anything else is fail-open: everything counts
	// as used, so no diff is hidden on partial knowledge.
	Found bool `json:"found"`
	// Warnings carries parse failures and fail-open notes for
	// the caller to surface.
	Warnings []string `json:"warnings,omitempty"`
	// ReusableUnknown is true when a job calls a reusable
	// workflow whose steps could not be read (external repo
	// or missing local file): runtime/env/tool usage is
	// unknown and treated as fail-open.
	ReusableUnknown bool `json:"reusable_unknown,omitempty"`
	// Jobs and Steps count parsed jobs (with steps) and steps.
	Jobs  int `json:"jobs,omitempty"`
	Steps int `json:"steps,omitempty"`

	texts []string // scanned texts, for service-name references
}

const (
	// maxWorkflowBytes bounds one workflow file (real workflows
	// are tens of KB; the cap stops YAML-bomb / memory abuse
	// from a hostile checkout).
	maxWorkflowBytes = 2 << 20
	// maxWorkflowFiles bounds files parsed from one directory.
	maxWorkflowFiles = 256
	// maxMatrixCombinations bounds matrix expansion (GitHub's
	// own per-job matrix limit is 256).
	maxMatrixCombinations = 256
)

func readWorkflowFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxWorkflowBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxWorkflowBytes {
		return nil, fmt.Errorf("workflow file %s exceeds %d bytes", path, maxWorkflowBytes)
	}
	return data, nil
}

// ParseDir reads all *.yml / *.yaml files under dir and merges them.
func ParseDir(dir string) (*Usage, error) {
	u := &Usage{
		Runtimes:      map[string]map[string]bool{},
		Env:           map[string]bool{},
		Tools:         map[string]bool{},
		RunsOn:        map[string]bool{},
		ServiceImages: map[string]string{},
		ServiceDefs:   map[string]ServiceDef{},
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return u, err
	}
	parseFailed := false
	parsedFiles := map[string]bool{}
	fileCount := 0
	var reusableUses []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml") {
			continue
		}
		fileCount++
		if fileCount > maxWorkflowFiles {
			parseFailed = true
			u.Warnings = append(u.Warnings, fmt.Sprintf("more than %d workflow files in %s — showing all differences", maxWorkflowFiles, dir))
			break
		}
		data, err := readWorkflowFile(filepath.Join(dir, name))
		if err != nil {
			parseFailed = true
			u.Warnings = append(u.Warnings, fmt.Sprintf("workflow file %s could not be read (%v) — showing all differences", name, err))
			continue
		}
		var wf map[string]interface{}
		if err := yaml.Unmarshal(data, &wf); err != nil {
			parseFailed = true
			u.Warnings = append(u.Warnings, fmt.Sprintf("workflow file %s could not be parsed (%v) — showing all differences", name, err))
			continue
		}
		parsedFiles[name] = true
		u.Files = append(u.Files, name)
		reusableUses = append(reusableUses, parseWorkflow(wf, u)...)
	}
	sort.Strings(u.Files)
	sort.Strings(u.Services)
	u.Services = uniqueStrings(u.Services)
	// A reusable-workflow job is only understood when the
	// called workflow is a same-repo file that was parsed.
	for _, uses := range reusableUses {
		if !reusableResolved(uses, parsedFiles) {
			u.ReusableUnknown = true
			u.Warnings = append(u.Warnings, fmt.Sprintf("reusable workflow %q could not be read — runtime/env usage treated as unknown (showing all runtime/env differences)", uses))
		}
	}
	if u.Steps == 0 {
		u.Warnings = append(u.Warnings, fmt.Sprintf("no workflow jobs with steps found in %s — showing all differences", dir))
	}
	u.Found = u.Steps > 0 && !parseFailed
	return u, nil
}

// reusableResolved reports whether a reusable-workflow `uses:`
// reference names a same-repo file that was parsed.
func reusableResolved(uses string, parsedFiles map[string]bool) bool {
	u := strings.TrimSpace(uses)
	if u == "" {
		return false
	}
	// External references look like owner/repo/path@ref.
	local := strings.HasPrefix(u, "./") || strings.HasPrefix(u, ".github/workflows/")
	if !local {
		return false
	}
	base := filepath.Base(u)
	return parsedFiles[base]
}

func uniqueStrings(in []string) []string {
	var out []string
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// parseWorkflow merges one workflow into u and returns the
// reusable-workflow references of its jobs.
func parseWorkflow(wf map[string]interface{}, u *Usage) []string {
	var reusable []string
	// Top-level env: applies to all jobs.
	addEnvMap(u, wf["env"])
	scanValue(u, wf["if"])
	jobs, ok := asMap(wf["jobs"])
	if !ok {
		return reusable
	}
	for _, jobRaw := range jobs {
		job, ok := asMap(jobRaw)
		if !ok {
			continue
		}
		if runsOn, ok := job["runs-on"]; ok {
			for _, r := range asStringList(runsOn) {
				u.RunsOn[r] = true
			}
		}
		addEnvMap(u, job["env"])
		scanValue(u, job["if"])
		scanValue(u, job["with"])
		scanValue(u, job["secrets"])
		parseMatrix(job["strategy"], u)
		parseServices(job["services"], u)
		if uses, _ := job["uses"].(string); strings.TrimSpace(uses) != "" {
			reusable = append(reusable, uses)
			continue
		}
		steps, ok := job["steps"].([]interface{})
		if !ok {
			continue
		}
		jobSteps := 0
		for _, stepRaw := range steps {
			step, ok := asMap(stepRaw)
			if !ok {
				continue
			}
			jobSteps++
			addEnvMap(u, step["env"])
			scanValue(u, step["if"])
			scanValue(u, step["with"])
			scanValue(u, step["working-directory"])
			uses, _ := step["uses"].(string)
			with, _ := asMap(step["with"])
			parseUses(uses, with, u)
			if run, _ := step["run"].(string); run != "" {
				scanRunScript(run, u)
			}
		}
		if jobSteps > 0 {
			u.Jobs++
			u.Steps += jobSteps
		}
	}
	return reusable
}

// --- env reference scanning ---

var (
	shellVarRe      = regexp.MustCompile(`\$([A-Za-z_][A-Za-z0-9_]*)`)
	shellBraceRe    = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)[^}]*\}`)
	ghSpanRe        = regexp.MustCompile(`(?s)\$\{\{.*?\}\}`)
	ghExprRe        = regexp.MustCompile(`(?:env|secrets|vars)\.([A-Za-z_][A-Za-z0-9_]*)`)
	ghExprBracketRe = regexp.MustCompile(`(?:env|secrets|vars)\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]`)
)

// scanEnvRefs records every env var name referenced in s:
// $NAME, ${NAME}, ${{ env.NAME }}, ${{ secrets.NAME }} and
// ${{ vars.NAME }} all count as used, so workflow-aware diff
// never hides a referenced var.
func scanEnvRefs(s string, u *Usage) {
	if s == "" {
		return
	}
	if u.Env == nil {
		u.Env = map[string]bool{}
	}
	u.texts = append(u.texts, s)
	// GitHub expressions: every env./secrets./vars. reference
	// inside a ${{ }} span counts (conditions carry operators
	// and multiple references, e.g. ${{ env.A == 'x' }}).
	for _, span := range ghSpanRe.FindAllString(s, -1) {
		for _, re := range []*regexp.Regexp{ghExprRe, ghExprBracketRe} {
			for _, m := range re.FindAllStringSubmatch(span, -1) {
				u.Env[m[1]] = true
			}
		}
	}
	for _, re := range []*regexp.Regexp{shellBraceRe, shellVarRe} {
		for _, m := range re.FindAllStringSubmatch(s, -1) {
			u.Env[m[1]] = true
		}
	}
}

// scanValue scans every scalar string in a YAML value
// (with: blocks, if: conditions, env values) for env refs.
func scanValue(u *Usage, v interface{}) {
	switch t := v.(type) {
	case string:
		scanEnvRefs(t, u)
	case map[string]interface{}:
		for _, item := range t {
			scanValue(u, item)
		}
	case []interface{}:
		for _, item := range t {
			scanValue(u, item)
		}
	}
}

// parseUses handles actions/setup-* steps, e.g.
// uses: actions/setup-node@v4, with: node-version: '20'.
// docker/* actions imply the docker tool.
func parseUses(uses string, with map[string]interface{}, u *Usage) {
	lower := strings.ToLower(uses)
	if strings.HasPrefix(lower, "docker/") || strings.Contains(lower, "buildx") || strings.Contains(lower, "build-push") {
		u.addTool("docker")
	}
	var runtime, versionKey string
	switch {
	case strings.Contains(lower, "setup-node"):
		runtime, versionKey = "node", "node-version"
	case strings.Contains(lower, "setup-go"):
		runtime, versionKey = "go", "go-version"
	case strings.Contains(lower, "setup-python"):
		runtime, versionKey = "python", "python-version"
	case strings.Contains(lower, "setup-java"):
		runtime, versionKey = "java", "java-version"
	case strings.Contains(lower, "setup-ruby"):
		runtime, versionKey = "ruby", "ruby-version"
	case strings.Contains(lower, "setup-dotnet"):
		runtime, versionKey = "dotnet", "dotnet-version"
	case strings.Contains(lower, "setup-bun"):
		runtime, versionKey = "bun", "bun-version"
	case strings.Contains(lower, "setup-deno"):
		runtime, versionKey = "deno", "deno-version"
	case strings.Contains(lower, "setup-php"):
		runtime, versionKey = "php", "php-version"
	case strings.Contains(lower, "rust-toolchain") || strings.Contains(lower, "setup-rust"):
		runtime, versionKey = "rust", "toolchain"
	default:
		return
	}
	u.addRuntime(runtime, "")
	if v, ok := with[versionKey]; ok {
		for _, s := range asStringList(v) {
			u.addRuntime(runtime, strings.TrimSpace(s))
		}
	}
}

func (u *Usage) addTool(name string) {
	if u.Tools == nil {
		u.Tools = map[string]bool{}
	}
	u.Tools[name] = true
}

func (u *Usage) addRuntime(name, version string) {
	if u.Runtimes == nil {
		u.Runtimes = map[string]map[string]bool{}
	}
	if u.Runtimes[name] == nil {
		u.Runtimes[name] = map[string]bool{}
	}
	if version != "" {
		u.Runtimes[name][version] = true
	}
}

// parseMatrix records strategy.matrix values, e.g.
// node-version: [20, 22] -> node {"20", "22"}.
func parseMatrix(strategyRaw interface{}, u *Usage) {
	strategy, _ := asMap(strategyRaw)
	matrix, ok := asMap(strategy["matrix"])
	if !ok {
		return
	}
	for key, raw := range matrix {
		name := strings.ToLower(key)
		name = strings.TrimSuffix(name, "-version")
		switch name {
		case "node", "go", "python", "java", "ruby", "dotnet", "bun", "deno", "rust", "php":
			for _, v := range asStringList(raw) {
				u.addRuntime(name, strings.TrimSpace(v))
			}
		}
	}
}

// ServiceDef is one workflow service definition: what a local
// run needs to start the service the way CI does.
type ServiceDef struct {
	Name string
	// Image is the service image, e.g. "postgres:16".
	Image string
	// Env holds literal env vars for the service container.
	// Values containing ${{ ... }} expressions are omitted
	// (listed in SkippedEnv) — LocalCI never guesses secrets.
	Env map[string]string
	// SkippedEnv names env vars omitted for containing
	// ${{ ... }} expressions.
	SkippedEnv []string
	// HealthCmd is the --health-cmd from the service's
	// options:, when present.
	HealthCmd string
	// Ports lists published port mappings, e.g. "5432:5432".
	Ports []string
}

func parseServices(servicesRaw interface{}, u *Usage) {
	if u.ServiceImages == nil {
		u.ServiceImages = map[string]string{}
	}
	services, _ := asMap(servicesRaw)
	for name, raw := range services {
		svc, ok := asMap(raw)
		if !ok {
			continue
		}
		img, _ := svc["image"].(string)
		if img == "" {
			continue
		}
		u.Services = append(u.Services, img)
		u.ServiceImages[name] = img
		def := ServiceDef{Name: name, Image: img, Env: map[string]string{}}
		if env, ok := asMap(svc["env"]); ok {
			for k, v := range env {
				scanValue(u, v)
				sv := scalarString(v)
				if strings.Contains(sv, "${{") {
					def.SkippedEnv = append(def.SkippedEnv, k)
					continue
				}
				def.Env[k] = sv
			}
			sort.Strings(def.SkippedEnv)
		}
		if opts, _ := svc["options"].(string); opts != "" {
			def.HealthCmd = extractHealthCmd(opts)
		}
		for _, p := range asStringList(svc["ports"]) {
			if p = strings.TrimSpace(p); p != "" {
				def.Ports = append(def.Ports, p)
			}
		}
		if u.ServiceDefs == nil {
			u.ServiceDefs = map[string]ServiceDef{}
		}
		u.ServiceDefs[name] = def
	}
}

// scalarString renders a YAML scalar (string, int, bool) as a
// string; non-scalars become "".
func scalarString(v interface{}) string {
	switch t := v.(type) {
	case string:
		return t
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case bool:
		return strconv.FormatBool(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		return ""
	}
}

// isScalar reports whether v is a YAML scalar.
func isScalar(v interface{}) bool {
	switch v.(type) {
	case string, int, int64, bool, float64:
		return true
	}
	return false
}

// extractHealthCmd pulls the --health-cmd value out of a
// service options string (quoted or bare).
func extractHealthCmd(options string) string {
	fields := splitOptions(options)
	for i, f := range fields {
		if strings.HasPrefix(f, "--health-cmd=") {
			return strings.TrimPrefix(f, "--health-cmd=")
		}
		if f == "--health-cmd" && i+1 < len(fields) {
			return fields[i+1]
		}
	}
	return ""
}

// splitOptions splits a docker options string honouring
// single/double quotes (enough for --health-cmd "...").
func splitOptions(s string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote = r
		case r == ' ' || r == '\t':
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return out
}

// hasWord reports whether script contains word as a whole word
// (bounded by non-word characters), case-insensitively.
func hasWord(script, word string) bool {
	re := regexp.MustCompile(`(?i)(^|[^A-Za-z0-9_])` + regexp.QuoteMeta(word) + `([^A-Za-z0-9_]|$)`)
	return re.MatchString(script)
}

func hasAnyWord(script string, words ...string) bool {
	for _, w := range words {
		if hasWord(script, w) {
			return true
		}
	}
	return false
}

// scanRunScript looks for runtime and tool invocations and env
// references in a `run:` script. This is heuristic: `npm test`
// implies node, `go test` implies go, `pytest` implies python,
// `make` implies the make tool (no runtime), `docker`/`buildx`
// imply the docker tool. It only ever *adds* usage, so a
// missed heuristic can only cause a false positive, never a
// hidden real mismatch.
func scanRunScript(script string, u *Usage) {
	scanEnvRefs(script, u)
	lower := strings.ToLower(script)
	if hasAnyWord(script, "npm", "npx", "node", "yarn", "pnpm") {
		u.addRuntime("node", "")
	}
	if hasAnyWord(script, "bun", "bunx") {
		u.addRuntime("bun", "")
	}
	if hasAnyWord(script, "deno") {
		u.addRuntime("deno", "")
	}
	if strings.Contains(lower, "go test") || strings.Contains(lower, "go build") ||
		strings.Contains(lower, "go run") || strings.Contains(lower, "go vet") ||
		strings.Contains(lower, "go mod") || strings.Contains(lower, "go generate") {
		u.addRuntime("go", "")
	}
	if hasAnyWord(script, "python3", "python", "pytest", "pip3", "pip", "poetry") {
		u.addRuntime("python", "")
	}
	if hasAnyWord(script, "cargo", "rustc") {
		u.addRuntime("rust", "")
	}
	if hasAnyWord(script, "ruby", "bundle", "bundler", "rake", "gem") {
		u.addRuntime("ruby", "")
	}
	if hasAnyWord(script, "dotnet") {
		u.addRuntime("dotnet", "")
	}
	if hasAnyWord(script, "mvn", "gradle", "gradlew", "javac", "java") {
		u.addRuntime("java", "")
	}
	if hasAnyWord(script, "php", "composer") {
		u.addRuntime("php", "")
	}
	// Tools (no runtime implied).
	if hasAnyWord(script, "make", "gmake") {
		u.addTool("make")
	}
	if hasAnyWord(script, "docker", "docker-compose", "buildx", "podman") {
		u.addTool("docker")
	}
	if hasAnyWord(script, "git") {
		u.addTool("git")
	}
	if hasAnyWord(script, "gcc", "g++", "cc", "clang") {
		u.addTool("gcc")
	}
	if hasAnyWord(script, "curl") {
		u.addTool("curl")
	}
}

// Step is one workflow step that can be run locally.
type Step struct {
	// Name is the step's name, or "run: <first words>" when unnamed.
	Name string
	// Run is the shell script (only for run: steps), with
	// single-valued ${{ matrix.* }} expressions substituted.
	Run string
	// Uses is the action reference (only for uses: steps).
	Uses string
	// Env holds the merged workflow → job → step literal env
	// vars (later wins). Values containing ${{ ... }}
	// expressions are omitted — LocalCI cannot resolve secrets
	// or contexts, and never guesses at them.
	Env map[string]string
	// SkippedEnv names env vars omitted because they contain
	// ${{ ... }} expressions.
	SkippedEnv []string
	// Warnings carries non-fatal problems (e.g. non-scalar
	// env values that were skipped).
	Warnings []string
	// WorkingDirectory is the step's working directory
	// (step → job defaults → workflow defaults), relative to
	// the repo root. Empty means the repo root.
	WorkingDirectory string
	// Shell is the step's shell (step → job defaults →
	// workflow defaults), e.g. "bash". Empty means default.
	Shell string
}

// JobInfo is what localci run needs from a workflow job.
type JobInfo struct {
	// RunsOn is the job's runs-on label.
	RunsOn string
	// Services lists the job's service images.
	Services []string
	// ServiceDefs lists the job's service definitions (image,
	// env, healthcheck, ports), sorted by name.
	ServiceDefs []ServiceDef
	// Step is the selected step.
	Step *Step
}

// defaultsRun returns the defaults.run map of a workflow or job.
func defaultsRun(raw interface{}) map[string]interface{} {
	m, _ := asMap(raw)
	if m == nil {
		return nil
	}
	run, _ := asMap(m["run"])
	return run
}

// applyEnvMap merges one env map into dst (later wins).
// Expression values are skipped (recorded in skipped) and
// non-scalar values are skipped with a warning; a skipped
// later value removes an earlier literal one.
func applyEnvMap(dst map[string]string, skipped map[string]bool, warnings *[]string, raw interface{}, source string) {
	m, _ := asMap(raw)
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := m[k]
		if !isScalar(v) {
			delete(dst, k)
			skipped[k] = true
			*warnings = append(*warnings, fmt.Sprintf("env %s (%s) has a non-scalar value and was skipped", k, source))
			continue
		}
		sv := scalarString(v)
		if strings.Contains(sv, "${{") {
			delete(dst, k)
			skipped[k] = true
			continue
		}
		dst[k] = sv
		delete(skipped, k)
	}
}

var ghExpressionRe = regexp.MustCompile(`(?s)\$\{\{.*?\}\}`)
var matrixExprRe = regexp.MustCompile(`\$\{\{\s*matrix\.([A-Za-z_][A-Za-z0-9_-]*)\s*\}\}`)
var matrixBracketRe = regexp.MustCompile(`\$\{\{\s*matrix\[\s*['"]([A-Za-z_][A-Za-z0-9_-]*)['"]\s*\]\s*\}\}`)

// matrixCombinations computes a job's matrix combinations:
// the cartesian product of the matrix axes, minus exclude
// entries, plus include entries (merged into a matching
// combination or appended).
func matrixCombinations(job map[string]interface{}) []map[string]string {
	combos, _ := matrixCombinationsCapped(job)
	return combos
}

// matrixCombinationsCapped is matrixCombinations with an
// expansion cap: exceeded=true (and no combos) when the
// cartesian product or include list would exceed
// maxMatrixCombinations, so a hostile workflow cannot force
// unbounded allocation.
func matrixCombinationsCapped(job map[string]interface{}) (combos []map[string]string, exceeded bool) {
	strategy, _ := asMap(job["strategy"])
	matrix, ok := asMap(strategy["matrix"])
	if !ok {
		return nil, false
	}
	var axes []string
	axisVals := map[string][]string{}
	for k, raw := range matrix {
		if k == "include" || k == "exclude" {
			continue
		}
		axes = append(axes, k)
		axisVals[k] = asStringList(raw)
	}
	sort.Strings(axes)
	combos = []map[string]string{{}}
	for _, axis := range axes {
		if len(axisVals[axis]) > 0 && len(combos) > maxMatrixCombinations/len(axisVals[axis]) {
			return nil, true
		}
		var next []map[string]string
		for _, c := range combos {
			for _, v := range axisVals[axis] {
				nc := map[string]string{}
				for k, val := range c {
					nc[k] = val
				}
				nc[axis] = v
				next = append(next, nc)
			}
		}
		combos = next
	}
	// exclude: drop combos matching every key of an entry.
	if ex, ok := matrix["exclude"].([]interface{}); ok {
		for _, raw := range ex {
			entry, ok := asMap(raw)
			if !ok {
				continue
			}
			var kept []map[string]string
			for _, c := range combos {
				match := true
				for k, v := range entry {
					if c[k] != scalarString(v) {
						match = false
						break
					}
				}
				if !match {
					kept = append(kept, c)
				}
			}
			combos = kept
		}
	}
	// include: merge into a combo matching on the original
	// axes, else append as a new combo.
	if inc, ok := matrix["include"].([]interface{}); ok {
		for _, raw := range inc {
			entry, ok := asMap(raw)
			if !ok {
				continue
			}
			merged := false
			for _, c := range combos {
				match := true
				for _, axis := range axes {
					if v, present := entry[axis]; present && c[axis] != scalarString(v) {
						match = false
						break
					}
				}
				if match {
					for k, v := range entry {
						c[k] = scalarString(v)
					}
					merged = true
					break
				}
			}
			if !merged {
				if len(combos) >= maxMatrixCombinations {
					return nil, true
				}
				nc := map[string]string{}
				for k, v := range entry {
					nc[k] = scalarString(v)
				}
				combos = append(combos, nc)
			}
		}
	}
	return combos, false
}

// resolveScriptExpressions substitutes ${{ matrix.KEY }}
// expressions that have exactly one value across the job's
// matrix combinations, and reports any other ${{ }}
// expressions as unresolved.
func resolveScriptExpressions(script string, combos []map[string]string) (string, []string) {
	uniqueVal := func(key string) (string, bool) {
		seen := map[string]bool{}
		val := ""
		for _, c := range combos {
			if v, ok := c[key]; ok {
				seen[v] = true
				val = v
			}
		}
		if len(seen) == 1 {
			return val, true
		}
		return "", false
	}
	out := matrixExprRe.ReplaceAllStringFunc(script, func(m string) string {
		key := matrixExprRe.FindStringSubmatch(m)[1]
		if v, ok := uniqueVal(key); ok {
			return v
		}
		return m
	})
	out = matrixBracketRe.ReplaceAllStringFunc(out, func(m string) string {
		key := matrixBracketRe.FindStringSubmatch(m)[1]
		if v, ok := uniqueVal(key); ok {
			return v
		}
		return m
	})
	var unresolved []string
	seen := map[string]bool{}
	for _, m := range ghExpressionRe.FindAllString(out, -1) {
		m = strings.TrimSpace(m)
		if !seen[m] {
			seen[m] = true
			unresolved = append(unresolved, m)
		}
	}
	sort.Strings(unresolved)
	return out, unresolved
}

// stepDisplayName is the name a step is selected and listed by.
func stepDisplayName(step map[string]interface{}) string {
	if name, _ := step["name"].(string); name != "" {
		return name
	}
	if run, _ := step["run"].(string); strings.TrimSpace(run) != "" {
		return "run: " + firstWords(run, 6)
	}
	if uses, _ := step["uses"].(string); uses != "" {
		return "uses: " + uses
	}
	return "run: " + firstWords("", 6)
}

// FindStep returns a job's step by name from a workflow file.
// Only run: steps can be run locally — a uses: step returns an
// error saying so, instead of silently doing nothing.
func FindStep(file, jobName, stepName string) (*JobInfo, error) {
	data, err := readWorkflowFile(file)
	if err != nil {
		return nil, err
	}
	var wf map[string]interface{}
	if err := yaml.Unmarshal(data, &wf); err != nil {
		return nil, err
	}
	jobs, ok := asMap(wf["jobs"])
	if !ok {
		return nil, fmt.Errorf("no jobs in %s", file)
	}
	jobRaw, ok := jobs[jobName]
	if !ok {
		var names []string
		for n := range jobs {
			names = append(names, n)
		}
		sort.Strings(names)
		return nil, fmt.Errorf("job %q not found in %s (available jobs: %s)", jobName, file, strings.Join(names, ", "))
	}
	job, ok := asMap(jobRaw)
	if !ok {
		return nil, fmt.Errorf("job %q is not a mapping in %s", jobName, file)
	}
	if uses, _ := job["uses"].(string); strings.TrimSpace(uses) != "" {
		return nil, fmt.Errorf("job %q is a reusable-workflow job (uses: %s) — localci run cannot run reusable-workflow jobs directly; run a step from the called workflow instead", jobName, uses)
	}
	info := &JobInfo{}
	if runsOn, ok := job["runs-on"]; ok {
		if list := asStringList(runsOn); len(list) > 0 {
			info.RunsOn = list[0]
		}
	}
	svcUsage := &Usage{ServiceImages: map[string]string{}, ServiceDefs: map[string]ServiceDef{}}
	parseServices(job["services"], svcUsage)
	info.Services = svcUsage.Services
	for _, def := range svcUsage.ServiceDefs {
		info.ServiceDefs = append(info.ServiceDefs, def)
	}
	sort.Slice(info.ServiceDefs, func(i, j int) bool {
		return info.ServiceDefs[i].Name < info.ServiceDefs[j].Name
	})
	steps, ok := job["steps"].([]interface{})
	if !ok {
		return nil, fmt.Errorf("job %q has no steps in %s", jobName, file)
	}
	// Duplicate step names make selection ambiguous: error,
	// listing the duplicates.
	seenNames := map[string]int{}
	var available []string
	for _, stepRaw := range steps {
		step, ok := asMap(stepRaw)
		if !ok {
			continue
		}
		display := stepDisplayName(step)
		available = append(available, display)
		seenNames[display]++
	}
	var dups []string
	for n, c := range seenNames {
		if c > 1 {
			dups = append(dups, n)
		}
	}
	if len(dups) > 0 {
		sort.Strings(dups)
		return nil, fmt.Errorf("duplicate step names in job %q in %s: %s — rename the steps so each name is unique", jobName, file, strings.Join(dups, ", "))
	}
	wfDefaults := defaultsRun(wf["defaults"])
	jobDefaults := defaultsRun(job["defaults"])
	combos, matrixExceeded := matrixCombinationsCapped(job)
	if matrixExceeded {
		return nil, fmt.Errorf("job %q matrix exceeds %d combinations in %s — refusing to expand it", jobName, maxMatrixCombinations, file)
	}
	for _, stepRaw := range steps {
		step, ok := asMap(stepRaw)
		if !ok {
			continue
		}
		name, _ := step["name"].(string)
		run, _ := step["run"].(string)
		uses, _ := step["uses"].(string)
		display := stepDisplayName(step)
		if display != stepName && name != stepName {
			continue
		}
		if uses != "" {
			return nil, fmt.Errorf("step %q uses %s — localci run only runs `run:` steps, not actions", display, uses)
		}
		if strings.TrimSpace(run) == "" {
			return nil, fmt.Errorf("step %q has no `run:` script in %s (empty or whitespace-only run: counts as no run)", display, file)
		}
		resolved, unresolved := resolveScriptExpressions(run, combos)
		if len(unresolved) > 0 {
			return nil, fmt.Errorf("step %q run script contains unresolved GitHub expressions: %s — localci run cannot resolve them; replace them with literal values or pass values with --env", display, strings.Join(unresolved, ", "))
		}
		s := &Step{Name: display, Run: resolved, Uses: uses, Env: map[string]string{}}
		skipped := map[string]bool{}
		applyEnvMap(s.Env, skipped, &s.Warnings, wf["env"], "workflow env")
		applyEnvMap(s.Env, skipped, &s.Warnings, job["env"], "job env")
		applyEnvMap(s.Env, skipped, &s.Warnings, step["env"], "step env")
		for k := range skipped {
			s.SkippedEnv = append(s.SkippedEnv, k)
		}
		sort.Strings(s.SkippedEnv)
		// working-directory: step → job defaults → workflow defaults.
		s.WorkingDirectory = firstNonEmpty(
			scalarString(step["working-directory"]),
			scalarString(jobDefaults["working-directory"]),
			scalarString(wfDefaults["working-directory"]),
		)
		s.WorkingDirectory = strings.TrimSpace(s.WorkingDirectory)
		// shell: step → job defaults → workflow defaults.
		s.Shell = strings.TrimSpace(firstNonEmpty(
			scalarString(step["shell"]),
			scalarString(jobDefaults["shell"]),
			scalarString(wfDefaults["shell"]),
		))
		info.Step = s
		return info, nil
	}
	return nil, fmt.Errorf("step %q not found in job %q in %s (available steps: %s)", stepName, jobName, file, strings.Join(available, ", "))
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func firstWords(s string, n int) string {
	fields := strings.Fields(s)
	if len(fields) > n {
		fields = fields[:n]
	}
	return strings.Join(fields, " ")
}

// UsedRuntime reports whether any workflow uses this runtime.
func (u *Usage) UsedRuntime(name string) bool {
	if u == nil || !u.Found || u.ReusableUnknown {
		return true // fail-open: no/unknown workflows means everything counts
	}
	_, ok := u.Runtimes[strings.ToLower(name)]
	return ok
}

// UsedEnv reports whether any workflow references this env var name.
func (u *Usage) UsedEnv(name string) bool {
	if u == nil || !u.Found || u.ReusableUnknown {
		return true
	}
	return u.Env[name]
}

// UsedTool reports whether any workflow uses this tool.
func (u *Usage) UsedTool(name string) bool {
	if u == nil || !u.Found || u.ReusableUnknown {
		return true
	}
	return u.Tools[strings.ToLower(name)]
}

// UsedService reports whether service diffs should be shown:
// the workflow declares services, or references this service
// name in a script/env/with text.
func (u *Usage) UsedService(name string) bool {
	if u == nil || !u.Found {
		return true
	}
	if len(u.ServiceImages) > 0 {
		return true
	}
	for _, t := range u.texts {
		if hasWord(t, name) {
			return true
		}
	}
	return false
}

// HasServices reports whether any workflow declares services.
func (u *Usage) HasServices() bool {
	return u != nil && len(u.ServiceImages) > 0
}

// RunsOnLabels returns the runner labels the workflows ask for.
func (u *Usage) RunsOnLabels() []string {
	if u == nil {
		return nil
	}
	var out []string
	for r := range u.RunsOn {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// HasWorkflows reports whether any workflow file was parsed at all.
func (u *Usage) HasWorkflows() bool {
	if u == nil {
		return false
	}
	return u.Found
}

func addEnvMap(u *Usage, raw interface{}) {
	if u.Env == nil {
		u.Env = map[string]bool{}
	}
	m, _ := asMap(raw)
	for k, v := range m {
		u.Env[k] = true
		// Env values can reference other vars ($VAR,
		// ${{ vars.X }}): those names are used too.
		scanValue(u, v)
	}
}

func asMap(v interface{}) (map[string]interface{}, bool) {
	m, ok := v.(map[string]interface{})
	return m, ok
}

func asStringList(v interface{}) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case int:
		return []string{strconv.Itoa(t)}
	case int64:
		return []string{strconv.FormatInt(t, 10)}
	case float64:
		return []string{strconv.FormatFloat(t, 'f', -1, 64)}
	case bool:
		return []string{strconv.FormatBool(t)}
	case []interface{}:
		var out []string
		for _, item := range t {
			out = append(out, asStringList(item)...)
		}
		return out
	default:
		return nil
	}
}
