package review

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"
)

// Rule is one deterministic check in the built-in rule pack. The
// pack is adapted from the rule classes in Alibaba's
// OpenCodeReview (null-pointer, thread-safety, XSS, SQL
// injection) plus secrets and error-handling classes.
type Rule struct {
	ID       string
	Category string
	Severity Severity
	Title    string
}

// Rules is the built-in deterministic rule pack.
var Rules = []Rule{
	{"secrets/hardcoded-secret", "hardcoded-secret", SeverityCritical, "Hardcoded secret in code"},
	{"sql-injection/string-built-query", "sql-injection", SeverityCritical, "SQL query built by string concatenation/format"},
	{"xss/unescaped-html", "xss", SeverityWarning, "Unescaped HTML insertion (XSS risk)"},
	{"nil-deref/unsafe-type-assertion", "nil-deref", SeverityWarning, "Type assertion without ok check can panic"},
	{"nil-deref/map-index-deref", "nil-deref", SeverityWarning, "Pointer from map lookup dereferenced without ok check"},
	{"error-handling/ignored-error", "ignored-error", SeverityWarning, "Error return ignored"},
	{"error-handling/empty-catch", "ignored-error", SeverityWarning, "Empty catch/except block swallows errors"},
	{"race/shared-mutable-state", "race", SeverityWarning, "Package-level mutable state mutated without synchronisation"},
	{"go/parse-error", "parse-error", SeverityWarning, "File does not parse"},
	{"removal/security-relevant-removed", "security-removal", SeverityWarning, "Security-relevant code removed"},
	{"logic/division-guard-removed", "logic", SeverityWarning, "Zero-guard removed before division/modulo"},
	{"compose/port-exposure-dev-bypass", "other", SeverityCritical, "Compose port published on all interfaces with a dev/auth-bypass flag enabled"},
	{"http/unbounded-request-body", "resource-leak", SeverityWarning, "HTTP body read into memory without a size limit"},
}

func ruleByID(id string) Rule {
	for _, r := range Rules {
		if r.ID == id {
			return r
		}
	}
	return Rule{ID: id, Category: id, Severity: SeverityWarning, Title: id}
}

func ruleFinding(r Rule, fd FileDiff, line int, evidence, title string) Finding {
	return ruleFindingSev(r, fd, line, evidence, title, r.Severity)
}

func ruleFindingSev(r Rule, fd FileDiff, line int, evidence, title string, sev Severity) Finding {
	if title == "" {
		title = r.Title
	}
	f := Finding{
		File: fd.Path, Line: line, Severity: sev, Confidence: 0.9,
		Category: r.Category, Title: title,
		// Evidence is stored redacted: a hardcoded-secret finding
		// must not republish the secret it caught (the redacted
		// form, e.g. `api_key = "***"`, keeps the context).
		Evidence: RedactSecrets(strings.TrimSpace(evidence)),
		Source:   "rule:" + r.ID, State: StateConfirmed,
	}
	f.ComputeID()
	return f
}

// errorReturningFuncs is the set of selector-call names known to
// return an error as their last return value. Used by the
// multi-return blanking check: `cfg, _ := os.ReadFile(...)` discards
// the error. Selector-only (plain ident calls are skipped) to stay
// precision-first.
var errorReturningFuncs = map[string]bool{
	"ReadFile": true, "WriteFile": true, "Open": true, "Create": true,
	"OpenFile": true, "Stat": true, "ReadDir": true, "Mkdir": true,
	"MkdirAll": true, "Remove": true, "RemoveAll": true, "Rename": true,
	"ReadAll": true, "Copy": true, "Marshal": true, "Unmarshal": true,
	"Atoi": true, "ParseInt": true, "ParseFloat": true, "ParseBool": true,
	"Query": true, "Exec": true, "Begin": true, "Do": true,
	"Post": true, "Dial": true, "Listen": true, "Accept": true,
	"Close": true, "Flush": true, "Sync": true,
	"Seek": true, "Write": true,
}

// ambiguousErrorFuncs (Get/Read/Scan) commonly return
// (value, bool) or (n, err) depending on the receiver, so they
// only count as error-returning when the selector's package or
// receiver is a known error-returning one (http.Get, rows.Scan,
// f.Read, ...). cache.Get returning (v, bool) must not flag.
var ambiguousErrorFuncs = map[string]bool{"Get": true, "Read": true, "Scan": true}

// knownErrorPackages are import paths whose Get/Read/Scan return
// errors.
var knownErrorPackages = map[string]bool{
	"os": true, "io": true, "io/ioutil": true, "database/sql": true,
	"net/http": true, "encoding/json": true, "strconv": true,
	"bufio": true, "fmt": true, "net": true, "os/exec": true,
	"path/filepath": true,
}

// knownErrorReceivers are receiver variable names that plausibly
// hold an http client, DB handle, rows, file, etc.
var knownErrorReceivers = map[string]bool{
	"http": true, "client": true, "db": true, "tx": true, "rows": true,
	"row": true, "stmt": true, "resp": true, "response": true,
	"file": true, "f": true, "conn": true, "scanner": true,
	"reader": true, "r": true, "body": true, "req": true,
}

// goBuiltins are builtin calls whose result is never an error to
// check: `_ = len(x)` must not flag as ignored-error.
var goBuiltins = map[string]bool{
	"len": true, "cap": true, "append": true, "make": true, "new": true,
	"copy": true, "delete": true, "print": true, "println": true,
	"recover": true, "complex": true, "real": true, "imag": true,
	"close": true, "min": true, "max": true, "clear": true, "panic": true,
}

var (
	// Quoted secret assignment: =, :=, JSON "key": "…", backticks.
	// The name group captures a full identifier; sensitiveSecretName
	// decides whether it names a credential (segment-aware, so
	// stripeKey matches but monkey/keyboard/tokenizer do not).
	secretAssignRe = regexp.MustCompile("(?i)[\"']?([A-Za-z_][\\w-]*)[\"']?\\s*(?::=|:|=)\\s*[\"'`]([^\"'`]{8,})[\"'`]")
	// Unquoted env/YAML-style secret assignment: KEY=value.
	secretBareRe = regexp.MustCompile(`(?i)(?:^|[\s{,;])(?:export\s+)?["']?([A-Za-z_][\w-]*)["']?\s*(?::=|:|=)\s*([A-Za-z0-9_\-./+]{12,})`)
	awsKeyRe     = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	privKeyRe    = regexp.MustCompile(`BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY`)
	sqlKeywordRe = regexp.MustCompile(`(?i)\b(SELECT|INSERT INTO|UPDATE|DELETE FROM|DROP TABLE)\b`)
	sqlCallRe    = regexp.MustCompile(`(?i)\b(Query|QueryRow|QueryContext|QueryRowContext|Exec|ExecContext|Prepare|PrepareContext|NamedExec|NamedQuery|MustExec|query|execute|executeQuery|raw)\s*\(`)
	xssRe        = regexp.MustCompile(`(\.innerHTML\s*\+?=|\.outerHTML\s*\+?=|\.insertAdjacentHTML\s*\(|document\.write\s*\(|dangerouslySetInnerHTML|template\.HTML\s*\(|mark_safe\s*\()`)
	emptyCatchRe = regexp.MustCompile(`catch\s*(\([^)]*\))?\s*\{\s*\}`)
	catchOpenRe  = regexp.MustCompile(`catch\s*(\([^)]*\))?\s*\{\s*$`)
	bareExceptRe = regexp.MustCompile(`^\s*except\s*:\s*(pass\s*)?$`)
	pyExceptPass = regexp.MustCompile(`^\s*except\b[^:]*:\s*pass\s*$`)
	formatVerbRe = regexp.MustCompile(`%[#0\- +]*\d*(?:\.\d+)?[sdvqfgtxXeEobc%]|%\(`)
	assignVarRe  = regexp.MustCompile(`^\s*(?:var\s+|let\s+|const\s+)?([A-Za-z_][\w]*)\s*(?::=|=)`)
)

// sensitiveSecretName reports whether an identifier names a
// credential. Matching is segment-aware: the name is split on
// underscores, dashes, and camelCase transitions, and a segment
// must be a credential word (key/secret/password/token/...).
// stripeKey, API_KEY, and clientSecret match; monkey, keyboard,
// tokenizer, secretary, and author do not.
func sensitiveSecretName(name string) bool {
	joined := strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(name))
	for _, combo := range []string{"apikey", "accesskey", "privatekey", "clientsecret", "accesstoken", "authtoken"} {
		if strings.Contains(joined, combo) {
			return true
		}
	}
	var segs []string
	var cur strings.Builder
	for i, r := range name {
		switch {
		case r == '_' || r == '-':
			if cur.Len() > 0 {
				segs = append(segs, cur.String())
				cur.Reset()
			}
		case r >= 'A' && r <= 'Z' && i > 0 && cur.Len() > 0:
			segs = append(segs, cur.String())
			cur.Reset()
			cur.WriteRune(r)
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		segs = append(segs, cur.String())
	}
	for _, s := range segs {
		switch strings.ToLower(s) {
		case "key", "secret", "password", "passwd", "passphrase", "token", "credential", "credentials", "auth", "apikey":
			return true
		}
	}
	return false
}

// secretValueOf extracts the candidate secret value from a line
// for placeholder suppression (scoped to the value, never to
// words elsewhere on the line).
func secretValueOf(text string) string {
	if m := secretAssignRe.FindStringSubmatch(text); m != nil && sensitiveSecretName(m[1]) {
		return m[2]
	}
	if m := secretBareRe.FindStringSubmatch(text); m != nil && sensitiveSecretName(m[1]) {
		return m[2]
	}
	if m := bearerRe.FindStringSubmatch(text); m != nil {
		return strings.TrimSpace(strings.TrimPrefix(m[0], m[1]))
	}
	for _, re := range tokenFormatRes {
		if loc := re.FindString(text); loc != "" {
			return loc
		}
	}
	return ""
}

// placeholderValue reports whether a secret *value* is an obvious
// placeholder (example/dummy/test/changeme/...), as opposed to a
// real credential that merely sits near such a word.
func placeholderValue(v string) bool {
	lv := strings.ToLower(v)
	if lv == "" {
		return false
	}
	for _, p := range []string{
		"example", "placeholder", "dummy", "changeme", "change-me",
		"your-", "your_", "xxxx", "todo", "redacted", "<", "testtest",
		"sample", "fakefake", "00000000",
	} {
		if strings.Contains(lv, p) {
			return true
		}
	}
	// All-same-character values ("aaaaaaaa") are placeholders.
	same := true
	for i := 1; i < len(lv); i++ {
		if lv[i] != lv[0] {
			same = false
			break
		}
	}
	return same && len(lv) >= 8
}

// trivialSecretExact are credential values that are evidently
// dummy/fixture values, never real credentials.
var trivialSecretExact = map[string]bool{
	"password": true, "passwd": true, "passw0rd": true, "secret": true,
	"token": true, "admin": true, "test": true, "testing": true,
	"demo": true, "default": true, "letmein": true, "welcome": true,
	"qwerty": true, "abc123": true, "123456": true, "12345678": true,
	"123456789": true, "authorization": true, "bearer": true,
	"credential": true, "credentials": true, "username": true,
	"user": true, "root": true, "guest": true, "sample": true,
	"example": true, "changeme": true, "change-me": true,
	"placeholder": true, "dummy": true, "fake": true, "redacted": true,
	"none": true, "null": true, "undefined": true, "todo": true,
}

var trivialWordDigitRe = regexp.MustCompile(`^(password|passwd|secret|token|test|testing|demo|admin|user|example|sample|dummy|fake|placeholder|changeme|letmein|welcome|qwerty)[0-9!@#$_.\-]*$`)

// trivialSecretValue reports whether a secret value is evidently
// a dummy/fixture value: a known dummy word, a dummy word with a
// numeric tail (password123), a single alphabetic word
// (dictionary-shaped, e.g. the "authorization" in "bearer
// authorization" prose), a repeated short unit (abcabcabc), or a
// keyboard/alphabet sequence. Real credentials are none of
// these: they carry digits, symbols, mixed case, or length.
func trivialSecretValue(v string) bool {
	lv := strings.ToLower(strings.TrimSpace(v))
	if lv == "" {
		return false
	}
	if trivialSecretExact[lv] || trivialWordDigitRe.MatchString(lv) {
		return true
	}
	if len(lv) <= 20 && allAlpha(lv) {
		return true
	}
	if repeatedUnit(lv) || sequentialValue(lv) {
		return true
	}
	return false
}

func allAlpha(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	return len(s) > 0
}

// repeatedUnit reports whether s is a short unit repeated
// (abcabcabc, 12121212, aaaaaaaa).
func repeatedUnit(s string) bool {
	for unit := 1; unit <= 4 && unit < len(s); unit++ {
		ok := true
		for i := unit; i < len(s); i++ {
			if s[i] != s[i%unit] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// sequentialValue reports whether s is a straight run on the
// alphabet, digits, or a QWERTY row (abcdefgh, 12345678,
// qwertyui).
func sequentialValue(s string) bool {
	if len(s) < 6 {
		return false
	}
	for _, row := range []string{"abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm"} {
		if strings.Contains(row, s) {
			return true
		}
		rev := make([]byte, len(row))
		for i := 0; i < len(row); i++ {
			rev[i] = row[len(row)-1-i]
		}
		if strings.Contains(string(rev), s) {
			return true
		}
	}
	return false
}

// secretLooksReal reports whether a matched secret is
// real-format or high-entropy, in which case fixture/docstring
// suppression never applies: a real-format key in a docstring
// or test file is still a leak.
func secretLooksReal(text, v string) bool {
	if awsKeyRe.MatchString(text) || privKeyRe.MatchString(text) {
		return true
	}
	for _, re := range tokenFormatRes {
		if re.MatchString(text) {
			return true
		}
	}
	if v == "" {
		return false
	}
	classes := 0
	var lower, upper, digit, symbol bool
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= '0' && c <= '9':
			digit = true
		default:
			symbol = true
		}
	}
	for _, b := range []bool{lower, upper, digit, symbol} {
		if b {
			classes++
		}
	}
	if len(v) >= 20 && classes >= 3 {
		return true
	}
	return len(v) >= 32 && classes >= 2
}

// commentContextLines returns the set of 1-based lines that sit
// inside a block comment or docstring (Python triple-quoted
// strings; C-style /* */ blocks for Go/JS/TS/Rust-family files).
// Secret matches on those lines are prose unless the value is
// real-format. Requires fd.Content; without content no lines
// are marked (existing behaviour).
func commentContextLines(fd FileDiff) map[int]bool {
	out := map[int]bool{}
	if fd.Content == "" {
		return out
	}
	lines := strings.Split(fd.Content, "\n")
	lower := strings.ToLower(fd.Path)
	switch {
	case strings.HasSuffix(lower, ".py"):
		inTriple := ""
		for i, ln := range lines {
			trimmed := strings.TrimSpace(ln)
			if inTriple != "" {
				out[i+1] = true
				if strings.Contains(ln, inTriple) {
					inTriple = ""
				}
				continue
			}
			for _, q := range []string{`"""`, "'''"} {
				if strings.HasPrefix(trimmed, q) {
					out[i+1] = true
					if strings.Count(ln, q) < 2 {
						inTriple = q
					}
					break
				}
			}
		}
	case strings.HasSuffix(lower, ".go") || strings.HasSuffix(lower, ".js") ||
		strings.HasSuffix(lower, ".ts") || strings.HasSuffix(lower, ".jsx") ||
		strings.HasSuffix(lower, ".tsx") || strings.HasSuffix(lower, ".rs") ||
		strings.HasSuffix(lower, ".java") || strings.HasSuffix(lower, ".c") ||
		strings.HasSuffix(lower, ".h") || strings.HasSuffix(lower, ".cpp") ||
		strings.HasSuffix(lower, ".cs") || strings.HasSuffix(lower, ".swift") ||
		strings.HasSuffix(lower, ".kt"):
		inBlock := false
		for i, ln := range lines {
			trimmed := strings.TrimSpace(ln)
			if inBlock {
				out[i+1] = true
				if strings.Contains(ln, "*/") {
					inBlock = false
				}
				continue
			}
			if strings.HasPrefix(trimmed, "/*") {
				out[i+1] = true
				if !strings.Contains(trimmed[2:], "*/") {
					inBlock = true
				}
			}
		}
	}
	return out
}

// isTestFixturePath reports test/fixture paths where a secret is
// down-weighted to warning instead of critical (test fixtures
// legitimately carry fake credentials; a real one still matters).
func isTestFixturePath(path string) bool {
	if isTestPath(path) {
		return true
	}
	p := strings.ToLower(filepathSlash(path))
	for _, seg := range []string{"/testdata/", "/fixtures/", "/fixture/", "/tests/", "/test/", "/__tests__/", "/spec/"} {
		if strings.Contains("/"+p, seg) {
			return true
		}
	}
	return strings.HasPrefix(p, "testdata/") || strings.HasPrefix(p, "fixtures/")
}

func filepathSlash(p string) string { return strings.ReplaceAll(p, "\\", "/") }

// secretOnLine reports whether a line carries a hardcoded secret
// (assignment forms, known token formats, bearer tokens, AWS
// keys, private keys), with placeholder suppression scoped to
// the value.
// memberAccessRe matches a dotted identifier path (row.idempotency_key,
// cfg.Token, page.next_page_token): in code that is a member-access
// expression — a reference to a value, never a hardcoded literal.
var memberAccessRe = regexp.MustCompile(`^[A-Za-z_][\w]*(\.[A-Za-z_][\w]*)+$`)

// secretBareMatch reports an unquoted env/YAML-style secret,
// excluding code expressions (`password = loadSecret()` or
// `token = cfg.LoadToken()` are calls, not literals). In code
// files a dotted member-access value (`idempotency_key:
// row.idempotency_key`, `"next_page_token": page.next_token`) is
// likewise a reference, not a literal, and must not fire; in
// config files dotted values can be real tokens, so they still do.
func secretBareMatch(text string, configFile bool) bool {
	loc := secretBareRe.FindStringSubmatchIndex(text)
	if loc == nil {
		return false
	}
	if !sensitiveSecretName(text[loc[2]:loc[3]]) {
		return false
	}
	value := text[loc[4]:loc[5]]
	after := text[loc[5]:]
	if strings.HasPrefix(after, "(") {
		return false
	}
	if strings.Contains(value, ".") && strings.Contains(after, "(") {
		return false
	}
	if !configFile && memberAccessRe.MatchString(value) {
		return false
	}
	return true
}

// isSecretConfigPath reports files whose bare (unquoted) values
// are literals by construction (env/YAML/TOML/INI/Dockerfile ENV),
// where the member-access exclusion must not apply.
func isSecretConfigPath(path string) bool {
	p := strings.ToLower(filepathSlash(path))
	base := p[strings.LastIndex(p, "/")+1:]
	if base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasPrefix(base, ".env") {
		return true
	}
	for _, ext := range []string{".env", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".properties"} {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}

func secretOnLine(text string) bool { return secretOnLineFor(text, false) }

func secretOnLineFor(text string, configFile bool) bool {
	assignMatch := false
	if m := secretAssignRe.FindStringSubmatch(text); m != nil && sensitiveSecretName(m[1]) {
		assignMatch = true
	}
	matched := assignMatch || secretBareMatch(text, configFile) ||
		awsKeyRe.MatchString(text) || privKeyRe.MatchString(text) ||
		bearerRe.MatchString(text)
	if !matched {
		for _, re := range tokenFormatRes {
			if re.MatchString(text) {
				matched = true
				break
			}
		}
	}
	if !matched {
		return false
	}
	if v := secretValueOf(text); v != "" && placeholderValue(v) {
		return false
	}
	return true
}

// maxRegexLineBytes caps lines scanned by regex rules; longer
// lines (minified bundles, base64 blobs) are skipped and counted.
const maxRegexLineBytes = 64 * 1024

// RunRules applies the deterministic rule pack to a change set.
// Regex rules scan added lines; Go AST rules scan whole Go files
// but only report on added lines.
func RunRules(cs ChangeSet) []Finding {
	findings, _ := RunRulesCounted(cs)
	return findings
}

// RunRulesCounted is RunRules plus the count of over-long lines
// the regex rules skipped.
func RunRulesCounted(cs ChangeSet) ([]Finding, int) {
	var out []Finding
	skipped := 0
	head := buildHeadIndex(cs)
	for _, fd := range cs.Files {
		rf, sk := regexRulesCounted(fd)
		skipped += sk
		var astFindings []Finding
		var sqlBuildLines map[int]bool
		if strings.HasSuffix(fd.Path, ".go") && fd.Content != "" {
			astFindings, sqlBuildLines = goASTRulesDetailed(fd)
		}
		// When the AST flow analysis flags a tainted variable at
		// its sink, the regex build-line finding for the same
		// variable is a duplicate — keep the sink finding only.
		for _, f := range rf {
			if f.Category == "sql-injection" && sqlBuildLines[f.Line] {
				continue
			}
			out = append(out, f)
		}
		out = append(out, astFindings...)
		out = append(out, removalRuleFindings(fd, head)...)
		out = append(out, divisionGuardRemovedFindings(fd)...)
		out = append(out, composeExposureFindings(fd)...)
		out = append(out, unboundedBodyFindings(fd)...)
	}
	// Exact-duplicate guard: no rule path may report the same
	// (file, line, category, source) twice.
	seenExact := map[string]bool{}
	deduped := out[:0]
	for _, f := range out {
		key := f.File + "|" + strconv.Itoa(f.Line) + "|" + f.Category + "|" + f.Source
		if seenExact[key] {
			continue
		}
		seenExact[key] = true
		deduped = append(deduped, f)
	}
	return deduped, skipped
}

func regexRules(fd FileDiff) []Finding {
	findings, _ := regexRulesCounted(fd)
	return findings
}

// sqlInterpolation reports whether an expression builds a string
// by interpolation/concatenation/format (as opposed to a plain
// parameterised literal whose arguments merely contain + or %).
func sqlInterpolation(expr string) bool {
	return strings.Contains(expr, "+") || strings.Contains(expr, "${") ||
		strings.Contains(expr, ".format(") || strings.Contains(expr, "Sprintf") ||
		formatVerbRe.MatchString(expr) ||
		strings.Contains(expr, "f\"") || strings.Contains(expr, "f'") ||
		strings.Contains(expr, "`") && strings.Contains(expr, "${")
}

// firstCallArg extracts the first argument of the SQL sink call
// on a line (balanced-paren scan), or "" when unparseable.
func firstCallArg(text string) string {
	loc := sqlCallRe.FindStringIndex(text)
	if loc == nil {
		return ""
	}
	open := strings.IndexByte(text[loc[0]:], '(')
	if open < 0 {
		return ""
	}
	open += loc[0]
	depth := 0
	inStr := byte(0)
	for i := open; i < len(text); i++ {
		c := text[i]
		if inStr != 0 {
			if c == '\\' {
				i++
				continue
			}
			if c == inStr {
				inStr = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			inStr = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return strings.TrimSpace(text[open+1 : i])
			}
		case ',':
			if depth == 1 {
				return strings.TrimSpace(text[open+1 : i])
			}
		}
	}
	return strings.TrimSpace(text[open+1:])
}

// isQuotedLiteral reports whether an expression is a single
// quoted string literal (parameterised query text).
func isQuotedLiteral(expr string) bool {
	expr = strings.TrimSpace(expr)
	if len(expr) < 2 {
		return false
	}
	q := expr[0]
	if q != '"' && q != '\'' && q != '`' {
		return false
	}
	// f-string / template with interpolation is not a plain literal.
	if strings.Contains(expr, "${") || strings.Contains(expr, "{") && q == '`' {
		return false
	}
	return expr[len(expr)-1] == q
}

func regexRulesCounted(fd FileDiff) ([]Finding, int) {
	var out []Finding
	skipped := 0
	isJS := strings.HasSuffix(fd.Path, ".js") || strings.HasSuffix(fd.Path, ".ts") ||
		strings.HasSuffix(fd.Path, ".jsx") || strings.HasSuffix(fd.Path, ".tsx")
	isPy := strings.HasSuffix(fd.Path, ".py")
	secretSev := SeverityCritical
	if isTestFixturePath(fd.Path) {
		secretSev = SeverityWarning
	}
	commentLines := commentContextLines(fd)
	// Secret dedupe: the same literal secret value repeated in
	// one file (test tables, config blocks) is one defect, not
	// N findings. Distinct values stay distinct findings.
	type secretOcc struct {
		idx   int
		lines []int
	}
	secretSeen := map[string]*secretOcc{}
	// Simple intra-file SQL taint: variables assigned a
	// string-built SQL expression, flagged when passed to a sink.
	tainted := map[string]bool{}
	nextNonBlank := func(idx int) string {
		// Prefer real file content (sees unchanged lines too).
		if fd.Content != "" {
			lines := strings.Split(fd.Content, "\n")
			for ln := fd.AddedLines[idx].Line + 1; ln <= len(lines); ln++ {
				if t := strings.TrimSpace(lines[ln-1]); t != "" {
					return lines[ln-1]
				}
			}
			return ""
		}
		for j := idx + 1; j < len(fd.AddedLines); j++ {
			if strings.TrimSpace(fd.AddedLines[j].Text) != "" {
				return fd.AddedLines[j].Text
			}
		}
		return ""
	}
	for i, al := range fd.AddedLines {
		text := al.Text
		if len(text) > maxRegexLineBytes {
			skipped++
			continue
		}
		trimmed := strings.TrimSpace(text)
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "*") {
			continue // comments are not code
		}
		if secretOnLineFor(text, isSecretConfigPath(fd.Path)) {
			// Precision boundary (AACR-Bench leg, 10 Dec 2026):
			// evidently-dummy values in test fixtures and
			// prose in docstrings/block comments are not
			// findings; real-format or high-entropy secrets
			// fire everywhere. A trivial value in production
			// code still fires, downgraded to warning.
			v := secretValueOf(text)
			suppress := false
			sev := secretSev
			if !secretLooksReal(text, v) {
				switch {
				case commentLines[al.Line]:
					suppress = true
				case trivialSecretValue(v) && isTestFixturePath(fd.Path):
					suppress = true
				case trivialSecretValue(v):
					sev = SeverityWarning
				}
			}
			if !suppress {
				key := v
				if key == "" {
					key = normalizeCode(text)
				}
				if occ, ok := secretSeen[key]; ok {
					occ.lines = append(occ.lines, al.Line)
				} else {
					out = append(out, ruleFindingSev(ruleByID("secrets/hardcoded-secret"), fd, al.Line, text, "", sev))
					secretSeen[key] = &secretOcc{idx: len(out) - 1, lines: []int{al.Line}}
				}
			}
		}
		// SQL injection.
		if sqlKeywordRe.MatchString(text) || sqlCallRe.MatchString(text) {
			flagged := false
			if sqlCallRe.MatchString(text) {
				first := firstCallArg(text)
				switch {
				case first != "" && isQuotedLiteral(first) && !formatVerbRe.MatchString(first) && !strings.Contains(first, "${"):
					// Parameterised literal: +/% in later
					// argument expressions are data, not SQL.
				case first != "" && sqlKeywordRe.MatchString(first) && sqlInterpolation(first):
					flagged = true
				case first != "" && tainted[strings.TrimSpace(first)]:
					flagged = true
				case sqlKeywordRe.MatchString(text) && sqlInterpolation(text):
					flagged = true
				}
				// Tainted variable anywhere in the call args.
				if !flagged {
					for v := range tainted {
						if strings.Contains(text, "("+v+")") || strings.Contains(text, "("+v+",") || strings.Contains(text, ", "+v+")") || strings.Contains(text, ", "+v+",") {
							flagged = true
							break
						}
					}
				}
			}
			if !flagged && sqlKeywordRe.MatchString(text) && strings.Contains(text, "Sprintf") {
				flagged = true
			}
			if flagged {
				out = append(out, ruleFinding(ruleByID("sql-injection/string-built-query"), fd, al.Line, text,
					"SQL built with string interpolation/concatenation — use parameterised queries"))
			}
			// Record taint for later sink lines.
			if m := assignVarRe.FindStringSubmatch(text); m != nil && sqlKeywordRe.MatchString(text) && sqlInterpolation(text) {
				tainted[m[1]] = true
			}
		}
		if xssRe.MatchString(text) {
			out = append(out, ruleFinding(ruleByID("xss/unescaped-html"), fd, al.Line, text, ""))
		}
		if isJS && emptyCatchRe.MatchString(text) {
			out = append(out, ruleFinding(ruleByID("error-handling/empty-catch"), fd, al.Line, text, ""))
		}
		if isJS && catchOpenRe.MatchString(trimmed) {
			if next := strings.TrimSpace(nextNonBlank(i)); next == "}" || next == "};" {
				out = append(out, ruleFinding(ruleByID("error-handling/empty-catch"), fd, al.Line, text, ""))
			}
		}
		if isPy && pyExceptPass.MatchString(text) {
			out = append(out, ruleFinding(ruleByID("error-handling/empty-catch"), fd, al.Line, text,
				"Except block swallows all errors"))
		}
		if isPy && bareExceptRe.MatchString(text) {
			if strings.Contains(text, "pass") || bareExceptSwallows(text, nextNonBlank(i)) {
				out = append(out, ruleFinding(ruleByID("error-handling/empty-catch"), fd, al.Line, text,
					"Bare except swallows all errors"))
			}
		}
	}
	// Retitle deduped secret findings with their occurrence
	// count and lines, so one finding still points at every
	// copy of the leaked value.
	for _, occ := range secretSeen {
		if len(occ.lines) < 2 {
			continue
		}
		parts := make([]string, len(occ.lines))
		for i, ln := range occ.lines {
			parts[i] = strconv.Itoa(ln)
		}
		out[occ.idx].Title += " (" + strconv.Itoa(len(occ.lines)) + " occurrences: lines " + strings.Join(parts, ", ") + ")"
	}
	return out, skipped
}

// bareExceptSwallows reports whether the line after a bare
// `except:` swallows the error: pass, return-None/return, or a
// dedent (the except block is empty). A handler that logs,
// re-raises or returns an error value is not flagged.
func bareExceptSwallows(exceptLine, next string) bool {
	if next == "" {
		return true // block ends at EOF: nothing handles it
	}
	nt := strings.TrimSpace(next)
	switch {
	case nt == "pass" || nt == "..." || nt == "return" || nt == "return None":
		return true
	}
	exceptIndent := len(exceptLine) - len(strings.TrimLeft(exceptLine, " \t"))
	nextIndent := len(next) - len(strings.TrimLeft(next, " \t"))
	return nextIndent <= exceptIndent
}

// --- Removal heuristic ---------------------------------------------

var (
	removalAuthRe   = regexp.MustCompile(`(?i)\b(authenticate|authorize|authorise|permission|is_?admin|has_?role|check_?access|verify_?token|require_?auth|login_required|permission_required|check_?permission|is_?authenticated|session_?check)\b`)
	removalAuthIfRe = regexp.MustCompile(`(?i)\b(if|return|throw|raise|abort|deny|forbid|assert)\b.*\b(auth|perm|admin|role|session|token|login|owner)\b`)
	removalValidRe  = regexp.MustCompile(`(?i)\b(validate\w*|is_?valid|sanitize\w*|sanitise\w*|escape\w*|html\.EscapeString|template\.HTMLEscape\w*|url\.QueryEscape|strconv\.Quote|verify_?signature|check_?input)\s*\(`)
	removalErrRe    = regexp.MustCompile(`(if\s+err\s*!=\s*nil|if\s+.*err(or)?\s*!=\s*nil|\}\s*catch\b|^\s*except\b|^\s*rescue\b|if\s+!ok\b)`)
	removalCloseRe  = regexp.MustCompile(`(^\s*defer\s+|\.Close\s*\(\s*\)|^\s*defer\s+.*\.(Unlock|RUnlock|Release|Done)\s*\()`)
)

// headIndex carries the changeset-wide evidence the removal
// rule verifies against before firing: normalized added-line
// texts and call substances (receiver.callee / callee) from
// every file's added lines. A guard that moved shows up as an
// added line somewhere in the changeset.
type headIndex struct {
	addedNorm      map[string]bool
	addedSubstance map[string]bool
}

func buildHeadIndex(cs ChangeSet) *headIndex {
	h := &headIndex{addedNorm: map[string]bool{}, addedSubstance: map[string]bool{}}
	for _, fd := range cs.Files {
		for _, al := range fd.AddedLines {
			h.addedNorm[normalizeCode(al.Text)] = true
			if s := removalSubstance(al.Text); s != "" {
				h.addedSubstance[s] = true
			}
			if c := removalCallee(al.Text); c != "" {
				h.addedSubstance[c] = true
			}
		}
	}
	return h
}

var (
	removalReceiverCallRe = regexp.MustCompile(`([A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)+)\s*\(`)
	removalCalleeRe       = regexp.MustCompile(`([A-Za-z_][\w]*)\s*\(`)
)

// removalSubstance extracts the receiver.callee call substance
// of a line (connInterface.Close, f.Close), or "" when the line
// has no receiver call.
func removalSubstance(text string) string {
	if m := removalReceiverCallRe.FindStringSubmatch(text); m != nil {
		return m[1]
	}
	return ""
}

// removalCallee extracts the first plain callee name of a line
// (authenticate, validateInput), skipping control keywords.
func removalCallee(text string) string {
	for _, m := range removalCalleeRe.FindAllStringSubmatch(text, -1) {
		switch m[1] {
		case "if", "for", "switch", "return", "while", "catch", "func":
			continue
		}
		return m[1]
	}
	return ""
}

// removalVerifiedAtHead reports whether a removed line's
// substance verifiably survives at HEAD, so the removal is a
// move/reformat rather than a deletion:
//   - the normalized line, its call substance, or (for error
//     handling) an err-check pattern appears in the same file
//     within ±20 lines of the removal point, or
//   - the line or its substance appears in the changeset's
//     added lines (moved to another file or extracted to a
//     helper).
//
// Presence far from the removal point does not suppress: one of
// two identical guards can be genuinely deleted while the other
// survives elsewhere.
func removalVerifiedAtHead(fd FileDiff, rl RemovedLine, kind string, head *headIndex) bool {
	norm := normalizeCode(rl.Text)
	substance := removalSubstance(rl.Text)
	callee := removalCallee(rl.Text)
	if head != nil {
		// Generic lines (a bare `if err != nil {`) prove
		// nothing by appearing in added lines elsewhere; only
		// lines carrying a call substance count as moved.
		generic := substance == "" && callee == ""
		if !generic && head.addedNorm[norm] {
			return true
		}
		if substance != "" && head.addedSubstance[substance] {
			return true
		}
		if callee != "" && head.addedSubstance[callee] {
			return true
		}
	}
	if fd.Content == "" {
		return false
	}
	lines := strings.Split(fd.Content, "\n")
	lo := rl.NewLineHint - 20
	if lo < 1 {
		lo = 1
	}
	hi := rl.NewLineHint + 20
	if hi > len(lines) {
		hi = len(lines)
	}
	for ln := lo; ln <= hi; ln++ {
		text := lines[ln-1]
		if normalizeCode(text) == norm {
			return true
		}
		if substance != "" && strings.Contains(text, substance) {
			return true
		}
		if kind == "error handling" && removalErrRe.MatchString(text) {
			return true
		}
		if callee != "" && kind != "error handling" && strings.Contains(text, callee+"(") {
			return true
		}
	}
	return false
}

// removalRuleFindings flags removed lines that carried
// security-relevant behaviour (auth/permission checks,
// validation, error handling, Close/defer, sanitize/escape).
// Before firing it verifies the substance is truly gone at
// HEAD (removalVerifiedAtHead), and resource-cleanup removals
// in test files never fire: test cleanup is not a security
// regression (AACR-Bench leg: gomock Finish() and test-server
// Close() removals were false positives on real PRs).
func removalRuleFindings(fd FileDiff, head *headIndex) []Finding {
	var out []Finding
	seen := map[string]bool{}
	for _, rl := range fd.RemovedLines {
		text := strings.TrimSpace(rl.Text)
		if text == "" {
			continue
		}
		kind := ""
		switch {
		case removalAuthRe.MatchString(text) || removalAuthIfRe.MatchString(text):
			kind = "auth/permission check"
		case removalValidRe.MatchString(text):
			kind = "validation/sanitisation call"
		case removalCloseRe.MatchString(rl.Text):
			kind = "resource cleanup (Close/defer)"
		case removalErrRe.MatchString(text):
			kind = "error handling"
		}
		if kind == "" {
			continue
		}
		if kind == "resource cleanup (Close/defer)" && isTestFixturePath(fd.Path) {
			continue
		}
		if removalVerifiedAtHead(fd, rl, kind, head) {
			continue
		}
		key := kind + "|" + text
		if seen[key] {
			continue
		}
		seen[key] = true
		line := rl.NewLineHint
		if total := fd.TotalLines(); total > 0 && line > total {
			line = total
		}
		if line < 1 {
			line = 1
		}
		f := ruleFinding(ruleByID("removal/security-relevant-removed"), fd, line, rl.Text,
			"Security-relevant code removed ("+kind+"): confirm the protection is no longer needed or moved")
		f.ContextOnly = !fd.AddedSet()[line]
		f.ComputeID()
		out = append(out, f)
	}
	return out
}

// divisionGuardRemovedFindings flags a Go division/modulo whose
// zero-guard on the divisor was removed by this diff and not
// replaced: the removed conditional is the evidence the guard
// existed, the surviving division is the evidence it is now
// unguarded. Precision-first: fires only when a removed line
// zero-checks the exact divisor expression and no equivalent
// guard remains in the function before the division.
func divisionGuardRemovedFindings(fd FileDiff) []Finding {
	if !strings.HasSuffix(fd.Path, ".go") || fd.Content == "" || len(fd.RemovedLines) == 0 {
		return nil
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, fd.Path, fd.Content, parser.SkipObjectResolution)
	if err != nil {
		return nil
	}
	line := func(p token.Pos) int { return fset.Position(p).Line }
	zeroCheck := func(text, divisor string) bool {
		norm := strings.NewReplacer(" ", "", "\t", "").Replace(text)
		d := strings.NewReplacer(" ", "", "\t", "").Replace(divisor)
		for _, pat := range []string{d + "==0", "0==" + d, d + "<=0", d + "<1", d + "==0.0"} {
			if strings.Contains(norm, pat) {
				return true
			}
		}
		return false
	}
	var out []Finding
	seen := map[string]bool{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		fnStart, fnEnd := line(fn.Pos()), line(fn.End())
		// Guards still present in the new function body, by
		// condition text -> earliest line. Only a guard before
		// the division suppresses the finding.
		guarded := map[string]int{}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			ifs, ok := n.(*ast.IfStmt)
			if !ok {
				return true
			}
			cond := exprText(ifs.Cond)
			hasExit := false
			ast.Inspect(ifs.Body, func(m ast.Node) bool {
				switch m.(type) {
				case *ast.ReturnStmt:
					hasExit = true
				}
				if call, ok := m.(*ast.CallExpr); ok {
					if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "panic" {
						hasExit = true
					}
				}
				return true
			})
			if hasExit {
				gl := line(ifs.Pos())
				if prev, ok := guarded[cond]; !ok || gl < prev {
					guarded[cond] = gl
				}
			}
			return true
		})
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			be, ok := n.(*ast.BinaryExpr)
			if !ok || (be.Op != token.QUO && be.Op != token.REM) {
				return true
			}
			divisor := exprText(be.Y)
			if divisor == "" {
				return true
			}
			divLine := line(be.Pos())
			key := divisor + "|" + itoa(divLine)
			if seen[key] {
				return true
			}
			// A remaining guard on this divisor before the
			// division suppresses the finding.
			for cond, gl := range guarded {
				if gl < divLine && zeroCheck(cond, divisor) {
					return true
				}
			}
			// The diff must have removed a zero-check on this
			// divisor at/before the division, inside this
			// function's span.
			removedGuard := false
			for _, rl := range fd.RemovedLines {
				hint := rl.NewLineHint
				if hint < fnStart || hint > divLine {
					continue
				}
				if zeroCheck(rl.Text, divisor) {
					removedGuard = true
					break
				}
			}
			if !removedGuard {
				return true
			}
			seen[key] = true
			op := "division"
			if be.Op == token.REM {
				op = "modulo"
			}
			f := ruleFinding(ruleByID("logic/division-guard-removed"), fd, divLine, fd.LineText(divLine),
				"Zero-guard on "+divisor+" removed before "+op+" — divide-by-zero possible")
			f.ContextOnly = !fd.AddedSet()[divLine]
			f.ComputeID()
			out = append(out, f)
			_ = fnEnd
			return true
		})
	}
	return out
}

// exprText renders a small Go expression (identifiers, selectors,
// calls, parens, literals, binary ops) as source-like text for
// divisor/guard matching. Returns "" for shapes it cannot render.
func exprText(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		base := exprText(x.X)
		if base == "" {
			return ""
		}
		return base + "." + x.Sel.Name
	case *ast.ParenExpr:
		return exprText(x.X)
	case *ast.BasicLit:
		return x.Value
	case *ast.CallExpr:
		fun := exprText(x.Fun)
		if fun == "" {
			return ""
		}
		var args []string
		for _, a := range x.Args {
			s := exprText(a)
			if s == "" {
				return ""
			}
			args = append(args, s)
		}
		return fun + "(" + strings.Join(args, ", ") + ")"
	case *ast.BinaryExpr:
		l, r := exprText(x.X), exprText(x.Y)
		if l == "" || r == "" {
			return ""
		}
		return l + " " + x.Op.String() + " " + r
	case *ast.StarExpr:
		if s := exprText(x.X); s != "" {
			return "*" + s
		}
	case *ast.IndexExpr:
		if s, i := exprText(x.X), exprText(x.Index); s != "" && i != "" {
			return s + "[" + i + "]"
		}
	}
	return ""
}

// goASTRules runs the Go-specific AST checks.
func goASTRules(fd FileDiff) []Finding {
	findings, _ := goASTRulesDetailed(fd)
	return findings
}

var sqlSinkFuncs = map[string]bool{
	"Query": true, "QueryRow": true, "QueryContext": true, "QueryRowContext": true,
	"Exec": true, "ExecContext": true, "Prepare": true, "PrepareContext": true,
	"NamedExec": true, "NamedQuery": true, "MustExec": true,
}

// knownErrorReceiverRoot reports whether a selector call's
// receiver chain roots at a known error-returning receiver
// name (f, conn, resp, ...).
func knownErrorReceiverRoot(sel *ast.SelectorExpr) bool {
	x := sel.X
	for {
		switch e := x.(type) {
		case *ast.Ident:
			return knownErrorReceivers[e.Name]
		case *ast.SelectorExpr:
			x = e.X
		case *ast.StarExpr:
			x = e.X
		case *ast.ParenExpr:
			x = e.X
		default:
			return false
		}
	}
}

// isErrorReturningSelector reports whether a selector call is
// known to return an error (see errorReturningFuncs /
// ambiguousErrorFuncs).
func isErrorReturningSelector(sel *ast.SelectorExpr, importsByAlias map[string]string) bool {
	name := sel.Sel.Name
	if errorReturningFuncs[name] {
		return true
	}
	if !ambiguousErrorFuncs[name] {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	if path, isPkg := importsByAlias[id.Name]; isPkg {
		return knownErrorPackages[path]
	}
	return knownErrorReceivers[id.Name]
}

func importsByAliasOf(file *ast.File) map[string]string {
	out := map[string]string{}
	for _, imp := range file.Imports {
		path := strings.Trim(imp.Path.Value, `"`)
		alias := ""
		if imp.Name != nil {
			alias = imp.Name.Name
		} else {
			parts := strings.Split(path, "/")
			alias = parts[len(parts)-1]
			if len(parts) > 1 && len(alias) > 1 && alias[0] == 'v' && alias[1] >= '0' && alias[1] <= '9' {
				alias = parts[len(parts)-2]
			}
		}
		if alias != "" && alias != "_" && alias != "." {
			out[alias] = path
		}
	}
	return out
}

// goASTRulesDetailed runs the Go AST checks and also returns the
// set of SQL build lines whose tainted variable flows to a sink
// (so the regex build-line duplicate can be dropped).
func goASTRulesDetailed(fd FileDiff) ([]Finding, map[int]bool) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, fd.Path, fd.Content, parser.SkipObjectResolution)
	added := fd.AddedSet()
	if err != nil {
		return []Finding{parseErrorFinding(fd, err)}, nil
	}
	line := func(p token.Pos) int { return fset.Position(p).Line }
	var out []Finding
	emitted := map[string]bool{}
	emit := func(id string, ln int, title string) {
		key := id + "|" + itoa(ln)
		if added[ln] && !emitted[key] {
			emitted[key] = true
			out = append(out, ruleFinding(ruleByID(id), fd, ln, fd.LineText(ln), title))
		}
	}
	// emitCtx is emit for findings anchored on a surviving
	// (non-added) line whose enabling change is a removal —
	// the division-guard-removed shape. ContextOnly keeps it
	// out of inline PR comments.
	emitCtx := func(id string, ln int, title string) {
		key := id + "|" + itoa(ln)
		if !emitted[key] {
			emitted[key] = true
			f := ruleFinding(ruleByID(id), fd, ln, fd.LineText(ln), title)
			f.ContextOnly = !added[ln]
			f.ComputeID()
			out = append(out, f)
		}
	}
	imports := importsByAliasOf(file)
	ptrMaps, valueMaps := collectMaps(file)
	pkgMutables := collectPkgMutables(file)
	sqlBuildLines := map[int]bool{}
	// Void-Close evidence (AACR-Bench leg): when this file
	// declares a Close() method/interface with no return value
	// and no error-returning Close, a bare x.Close() call on an
	// unknown receiver ignores nothing — the wrapper's Close
	// returns no error to ignore. Known error-returning
	// receivers (os.File f, conn, resp, ...) still fire.
	voidClose, errorClose := false, false
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv != nil && d.Name.Name == "Close" {
				if d.Type.Results == nil || len(d.Type.Results.List) == 0 {
					voidClose = true
				} else {
					errorClose = true
				}
			}
		case *ast.GenDecl:
			if d.Tok != token.TYPE {
				continue
			}
			for _, spec := range d.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				iface, ok := ts.Type.(*ast.InterfaceType)
				if !ok || iface.Methods == nil {
					continue
				}
				for _, m := range iface.Methods.List {
					for _, n := range m.Names {
						if n.Name != "Close" {
							continue
						}
						if ft, ok := m.Type.(*ast.FuncType); ok {
							if ft.Results == nil || len(ft.Results.List) == 0 {
								voidClose = true
							} else {
								errorClose = true
							}
						}
					}
				}
			}
		}
	}
	voidCloseFile := voidClose && !errorClose

	// Package-level var type assertions: var x = v.(T).
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok || len(vs.Names) != 1 || len(vs.Values) != 1 {
				continue
			}
			if _, ok := vs.Values[0].(*ast.TypeAssertExpr); ok {
				emit("nil-deref/unsafe-type-assertion", line(vs.Pos()), "")
			}
		}
	}

	// Per-function analysis (FuncDecls and func literals; nested
	// literals are their own scope).
	type funcScope struct {
		body   *ast.BlockStmt
		isInit bool
	}
	var scopes []funcScope
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
			scopes = append(scopes, funcScope{body: fn.Body, isInit: fn.Recv == nil && fn.Name.Name == "init"})
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		if lit, ok := n.(*ast.FuncLit); ok && lit.Body != nil {
			scopes = append(scopes, funcScope{body: lit.Body})
		}
		return true
	})
	for _, sc := range scopes {
		analyseFuncScope(fd, sc.body, sc.isInit, line, emit, emitCtx, imports, ptrMaps, valueMaps, pkgMutables, sqlBuildLines, voidCloseFile)
	}
	return out, sqlBuildLines
}

// parseErrorFinding builds the deterministic "file does not
// parse" finding for a changed Go file.
func parseErrorFinding(fd FileDiff, err error) Finding {
	errLine := 0
	msg := err.Error()
	// parser errors look like "path:line:col: message".
	parts := strings.SplitN(msg, ":", 4)
	if len(parts) >= 3 {
		if n, cerr := strconv.Atoi(parts[len(parts)-2]); cerr == nil {
			errLine = n
		}
	}
	added := fd.AddedSet()
	anchor := errLine
	if !added[anchor] {
		anchor = 0
		for _, al := range fd.AddedLines {
			if anchor == 0 || al.Line < anchor {
				anchor = al.Line
			}
		}
	}
	if anchor < 1 {
		anchor = 1
	}
	f := ruleFinding(ruleByID("go/parse-error"), fd, anchor, fd.LineText(anchor),
		"File does not parse: "+firstLine(msg))
	f.ContextOnly = !added[anchor]
	f.ComputeID()
	return f
}

// collectPkgMutables returns package-level map/slice variable
// names (race-rule candidates).
func collectPkgMutables(file *ast.File) map[string]bool {
	out := map[string]bool{}
	var isMutableType func(expr ast.Expr) bool
	isMutableType = func(expr ast.Expr) bool {
		switch e := expr.(type) {
		case *ast.MapType:
			return true
		case *ast.ArrayType:
			return e.Len == nil // slice
		case *ast.CompositeLit:
			return isMutableType(e.Type)
		case *ast.CallExpr: // make(map...) / make([]T, ...)
			if id, ok := e.Fun.(*ast.Ident); ok && id.Name == "make" && len(e.Args) >= 1 {
				return isMutableType(e.Args[0])
			}
		}
		return false
	}
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if isMutableType(vs.Type) || (i < len(vs.Values) && isMutableType(vs.Values[i])) {
					out[name.Name] = true
				}
			}
		}
	}
	return out
}

// analyseFuncScope runs the per-function AST checks over one
// function body, without descending into nested func literals.
func analyseFuncScope(fd FileDiff, body *ast.BlockStmt, isInit bool, line func(token.Pos) int,
	emit func(id string, ln int, title string), emitCtx func(id string, ln int, title string), imports map[string]string,
	ptrMaps, valueMaps, pkgMutables map[string]bool, sqlBuildLines map[int]bool, voidCloseFile bool) {

	// Lock usage in this function (AST-based sync detection: a
	// comment or string mentioning sync never counts).
	hasLock := false
	inspectScope(body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				switch sel.Sel.Name {
				case "Lock", "Unlock", "RLock", "RUnlock":
					hasLock = true
				}
			}
		}
		return true
	})

	// SQL taint: vars assigned a string-built SQL expression.
	tainted := map[string]sqlTaint{}
	recordTaint := func(name string, rhs ast.Expr, pos token.Pos) {
		if name == "" || name == "_" {
			return
		}
		if exprHasSQLString(rhs) && exprIsStringBuilt(rhs) {
			tainted[name] = sqlTaint{pos: pos, buildLine: line(pos)}
		}
	}

	// Unbounded-body tracking (Phase 5 M2): which .Body bases
	// and aliases are size-bounded, by position. A base is
	// bounded once MaxBytesReader/LimitReader wraps it in an
	// assignment; an alias inherits the state of its RHS.
	type aliasEvent struct {
		pos     token.Pos
		bounded bool
		isBody  bool
	}
	boundedBase := map[string]token.Pos{}
	aliasEvents := map[string][]aliasEvent{}
	var isBoundCall func(e ast.Expr) bool
	isBoundCall = func(e ast.Expr) bool {
		call, ok := e.(*ast.CallExpr)
		if !ok {
			return false
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		switch sel.Sel.Name {
		case "LimitReader", "MaxBytesReader":
			return true
		case "NopCloser":
			return len(call.Args) == 1 && isBoundCall(call.Args[0])
		}
		return false
	}
	bodyBase := func(e ast.Expr) string {
		if sel, ok := e.(*ast.SelectorExpr); ok && sel.Sel.Name == "Body" {
			return exprText(sel)
		}
		return ""
	}
	inspectScope(body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
			return true
		}
		rhs := assign.Rhs[0]
		if base := bodyBase(assign.Lhs[0]); base != "" && isBoundCall(rhs) {
			if prev, seen := boundedBase[base]; !seen || assign.Pos() < prev {
				boundedBase[base] = assign.Pos()
			}
			return true
		}
		id, ok := assign.Lhs[0].(*ast.Ident)
		if !ok || id.Name == "_" {
			return true
		}
		ev := aliasEvent{pos: assign.Pos()}
		switch {
		case isBoundCall(rhs):
			ev.isBody, ev.bounded = true, true
		case bodyBase(rhs) != "":
			ev.isBody = true
			if bp, seen := boundedBase[bodyBase(rhs)]; seen && bp < assign.Pos() {
				ev.bounded = true
			}
		default:
			if rid, ok := rhs.(*ast.Ident); ok {
				for _, prev := range aliasEvents[rid.Name] {
					if prev.pos < assign.Pos() {
						ev.isBody, ev.bounded = prev.isBody, prev.bounded
					}
				}
			}
		}
		aliasEvents[id.Name] = append(aliasEvents[id.Name], ev)
		return true
	})
	aliasState := func(name string, pos token.Pos) (isBody, bounded bool) {
		for _, ev := range aliasEvents[name] {
			if ev.pos < pos {
				isBody, bounded = ev.isBody, ev.bounded
			}
		}
		return isBody, bounded
	}
	isIOReadAll := func(call *ast.CallExpr) bool {
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "ReadAll" {
			return false
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok {
			return false
		}
		if path, known := imports[id.Name]; known {
			return path == "io" || path == "io/ioutil"
		}
		return id.Name == "io" || id.Name == "ioutil"
	}
	// Removed-bound bases: this diff deleted a
	// `x.Body = http.MaxBytesReader(...)` (or LimitReader)
	// assignment inside this function's span. A surviving
	// ReadAll on that base is now unbounded even though the
	// read line itself is unchanged context.
	removedBound := map[string]bool{}
	if len(fd.RemovedLines) > 0 {
		fnStart, fnEnd := line(body.Pos()), line(body.End())
		boundAssignRe := regexp.MustCompile(`([A-Za-z_][\w.]*\.Body)\s*=.*(MaxBytesReader|LimitReader)`)
		for _, rl := range fd.RemovedLines {
			if rl.NewLineHint < fnStart || rl.NewLineHint > fnEnd {
				continue
			}
			if m := boundAssignRe.FindStringSubmatch(rl.Text); m != nil {
				removedBound[m[1]] = true
			}
		}
	}

	inspectScope(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			// Unsafe type assertion: x := v.(T) single LHS.
			if len(node.Lhs) == 1 && len(node.Rhs) == 1 {
				if _, ok := node.Rhs[0].(*ast.TypeAssertExpr); ok {
					emit("nil-deref/unsafe-type-assertion", line(node.Pos()), "")
				}
			}
			// Ignored error: _ = call() discarding the result.
			if len(node.Lhs) == 1 && len(node.Rhs) == 1 {
				if id, ok := node.Lhs[0].(*ast.Ident); ok && id.Name == "_" {
					if call, isCall := node.Rhs[0].(*ast.CallExpr); isCall {
						switch fun := call.Fun.(type) {
						case *ast.Ident:
							if !goBuiltins[fun.Name] {
								emit("error-handling/ignored-error", line(node.Pos()),
									"Call result (including error) assigned to blank identifier")
							}
						case *ast.SelectorExpr:
							if isErrorReturningSelector(fun, imports) {
								emit("error-handling/ignored-error", line(node.Pos()),
									"Error from "+fun.Sel.Name+" ignored (blank identifier)")
							}
						}
					}
				}
			}
			// Ignored error, multi-return blanking.
			if len(node.Lhs) >= 2 && len(node.Rhs) == 1 {
				if last, ok := node.Lhs[len(node.Lhs)-1].(*ast.Ident); ok && last.Name == "_" {
					if call, ok := node.Rhs[0].(*ast.CallExpr); ok {
						if sel, ok := call.Fun.(*ast.SelectorExpr); ok && isErrorReturningSelector(sel, imports) {
							emit("error-handling/ignored-error", line(node.Pos()),
								"Error from "+sel.Sel.Name+" ignored (blank identifier)")
						}
					}
				}
			}
			// Map-index deref (scoped, guard-aware).
			if len(node.Lhs) == 1 && len(node.Rhs) == 1 {
				if idx, isIndex := node.Rhs[0].(*ast.IndexExpr); isIndex {
					if id, ok := node.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
						mapName := ""
						if mid, ok := idx.X.(*ast.Ident); ok {
							mapName = mid.Name
						}
						if !valueMaps[mapName] && unguardedDeref(body, id.Name, node.Pos(), ptrMaps[mapName]) {
							emit("nil-deref/map-index-deref", line(node.Pos()), "")
						}
					}
				}
			}
			// Race: package-level map/slice index write.
			if !isInit && !hasLock {
				for _, lhs := range node.Lhs {
					if idx, ok := lhs.(*ast.IndexExpr); ok {
						if id, ok := idx.X.(*ast.Ident); ok && pkgMutables[id.Name] {
							emit("race/shared-mutable-state", line(node.Pos()),
								"Package-level mutable "+id.Name+" mutated without synchronisation in this function")
						}
					}
					// s = append(s, ...) on a package-level slice.
					if id, ok := lhs.(*ast.Ident); ok && pkgMutables[id.Name] && len(node.Rhs) == 1 {
						if call, ok := node.Rhs[0].(*ast.CallExpr); ok {
							if fid, ok := call.Fun.(*ast.Ident); ok && fid.Name == "append" && len(call.Args) >= 1 {
								if aid, ok := call.Args[0].(*ast.Ident); ok && aid.Name == id.Name {
									emit("race/shared-mutable-state", line(node.Pos()),
										"Package-level slice "+id.Name+" appended without synchronisation in this function")
								}
							}
						}
					}
				}
			}
			// SQL taint recording.
			for i, lhs := range node.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && i < len(node.Rhs) {
					recordTaint(id.Name, node.Rhs[i], node.Pos())
				}
			}
		case *ast.DeclStmt:
			if gd, ok := node.Decl.(*ast.GenDecl); ok && gd.Tok == token.VAR {
				for _, spec := range gd.Specs {
					if vs, ok := spec.(*ast.ValueSpec); ok {
						if len(vs.Names) == 1 && len(vs.Values) == 1 {
							if _, ok := vs.Values[0].(*ast.TypeAssertExpr); ok {
								emit("nil-deref/unsafe-type-assertion", line(vs.Pos()), "")
							}
						}
						for i, name := range vs.Names {
							if i < len(vs.Values) {
								recordTaint(name.Name, vs.Values[i], vs.Pos())
							}
						}
					}
				}
			}
		case *ast.ReturnStmt:
			for _, res := range node.Results {
				if _, ok := res.(*ast.TypeAssertExpr); ok {
					emit("nil-deref/unsafe-type-assertion", line(node.Pos()), "")
				}
			}
		case *ast.IncDecStmt:
			if !isInit && !hasLock {
				if idx, ok := node.X.(*ast.IndexExpr); ok {
					if id, ok := idx.X.(*ast.Ident); ok && pkgMutables[id.Name] {
						emit("race/shared-mutable-state", line(node.Pos()),
							"Package-level mutable "+id.Name+" mutated without synchronisation in this function")
					}
				}
			}
		case *ast.CallExpr:
			// delete(m, k) on a package-level map.
			if !isInit && !hasLock {
				if fid, ok := node.Fun.(*ast.Ident); ok && fid.Name == "delete" && len(node.Args) >= 1 {
					if id, ok := node.Args[0].(*ast.Ident); ok && pkgMutables[id.Name] {
						emit("race/shared-mutable-state", line(node.Pos()),
							"Package-level map "+id.Name+" mutated (delete) without synchronisation in this function")
					}
				}
			}
			// SQL sinks.
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok && sqlSinkFuncs[sel.Sel.Name] {
				checkSQLSink(node, line, emit, tainted, sqlBuildLines)
			}
			// Unbounded request body: io.ReadAll on a .Body
			// (or body alias) with no MaxBytesReader /
			// LimitReader bound in scope before the call.
			if isIOReadAll(node) && len(node.Args) == 1 {
				arg := node.Args[0]
				fire := false
				boundRemoved := false
				switch {
				case isBoundCall(arg):
					// wrapped inline: bounded
				case bodyBase(arg) != "":
					if bp, seen := boundedBase[bodyBase(arg)]; !seen || bp > node.Pos() {
						fire = true
						boundRemoved = removedBound[bodyBase(arg)]
					}
				default:
					if id, ok := arg.(*ast.Ident); ok {
						if isBody, bounded := aliasState(id.Name, node.Pos()); isBody && !bounded {
							fire = true
						}
					}
				}
				if fire {
					title := "HTTP body read into memory without a size limit — wrap with http.MaxBytesReader(w, r.Body, limit) or io.LimitReader"
					if boundRemoved {
						title = "Body size limit removed before this read — the read is now unbounded; restore http.MaxBytesReader or io.LimitReader"
						emitCtx("http/unbounded-request-body", line(node.Pos()), title)
					} else {
						emit("http/unbounded-request-body", line(node.Pos()), title)
					}
				}
			}
		case *ast.ExprStmt:
			if call, ok := node.X.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
					switch sel.Sel.Name {
					case "Close", "Remove", "RemoveAll", "Rename", "MkdirAll", "WriteFile":
						if sel.Sel.Name == "Close" && voidCloseFile && !knownErrorReceiverRoot(sel) {
							// This file's Close() returns no
							// error: nothing was ignored.
							break
						}
						emit("error-handling/ignored-error", line(node.Pos()),
							"Error from "+sel.Sel.Name+" ignored")
					}
				}
			}
		}
		return true
	})
}

// checkSQLSink flags a sink call whose query argument is a
// tainted variable or a directly string-built SQL expression. A
// plain string-literal first argument is parameterised — later
// argument expressions are data, not SQL.
type sqlTaint struct {
	pos       token.Pos
	buildLine int
}

func checkSQLSink(call *ast.CallExpr, line func(token.Pos) int, emit func(id string, ln int, title string),
	tainted map[string]sqlTaint, sqlBuildLines map[int]bool) {
	if len(call.Args) == 0 {
		return
	}
	first := call.Args[0]
	if lit, ok := first.(*ast.BasicLit); ok && lit.Kind == token.STRING {
		return // parameterised literal
	}
	flag := func(buildLine int) {
		emit("sql-injection/string-built-query", line(call.Pos()),
			"SQL built with string interpolation/concatenation — use parameterised queries")
		if buildLine > 0 {
			sqlBuildLines[buildLine] = true
		}
		sqlBuildLines[line(call.Pos())] = true
	}
	if id, ok := first.(*ast.Ident); ok {
		if t, ok := tainted[id.Name]; ok && t.pos < call.Pos() {
			flag(t.buildLine)
			return
		}
	}
	if exprHasSQLString(first) && exprIsStringBuilt(first) {
		flag(line(call.Pos()))
		return
	}
	// Tainted variable in any argument position.
	for _, arg := range call.Args {
		if id, ok := arg.(*ast.Ident); ok {
			if t, ok := tainted[id.Name]; ok && t.pos < call.Pos() {
				flag(t.buildLine)
				return
			}
		}
	}
}

func exprHasSQLString(expr ast.Expr) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if sqlKeywordRe.MatchString(lit.Value) {
				found = true
			}
		}
		return true
	})
	return found
}

func exprIsStringBuilt(expr ast.Expr) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.BinaryExpr:
			if node.Op == token.ADD {
				found = true
			}
		case *ast.CallExpr:
			switch fun := node.Fun.(type) {
			case *ast.Ident:
				if fun.Name == "Sprintf" {
					found = true
				}
			case *ast.SelectorExpr:
				if fun.Sel.Name == "Sprintf" {
					found = true
				}
			}
		}
		return true
	})
	return found
}

// inspectScope walks a function body without descending into
// nested func literals (they are separate scopes).
func inspectScope(body *ast.BlockStmt, fn func(ast.Node) bool) {
	ast.Inspect(body, func(n ast.Node) bool {
		if n != body {
			if _, isLit := n.(*ast.FuncLit); isLit {
				return false
			}
		}
		return fn(n)
	})
}

// unguardedDeref reports whether name (assigned from a map index
// at assignPos) is dereferenced in this function without a nil
// guard. Star derefs always count; selector (field/method)
// derefs count only for pointer-valued maps (ptrMap).
func unguardedDeref(body *ast.BlockStmt, name string, assignPos token.Pos, ptrMap bool) bool {
	type use struct {
		pos  token.Pos
		star bool
	}
	var uses []use
	// Next reassignment of name bounds the uses we attribute.
	nextAssign := token.Pos(0)
	inspectScope(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.StarExpr:
			if id, ok := node.X.(*ast.Ident); ok && id.Name == name && node.Pos() > assignPos {
				uses = append(uses, use{pos: node.Pos(), star: true})
			}
		case *ast.SelectorExpr:
			if id, ok := node.X.(*ast.Ident); ok && id.Name == name && node.Pos() > assignPos {
				uses = append(uses, use{pos: node.Pos()})
			}
		case *ast.AssignStmt:
			if node.Pos() > assignPos {
				for _, lhs := range node.Lhs {
					if id, ok := lhs.(*ast.Ident); ok && id.Name == name {
						if nextAssign == 0 || node.Pos() < nextAssign {
							nextAssign = node.Pos()
						}
					}
				}
			}
		}
		return true
	})
	for _, u := range uses {
		if nextAssign != 0 && u.pos > nextAssign {
			continue
		}
		if !u.star && !ptrMap {
			continue
		}
		if !useGuarded(body, name, u.pos) {
			return true
		}
	}
	return false
}

// useGuarded reports whether a deref use of name at pos is
// protected by a nil guard in this function: inside an
// `if name != nil` body, after an `if name == nil { return… }`
// early exit, or in the right operand of `name != nil && …`.
func useGuarded(body *ast.BlockStmt, name string, pos token.Pos) bool {
	guarded := false
	inspectScope(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.IfStmt:
			if condHasNilCmp(node.Cond, name, token.NEQ) && pos >= node.Body.Pos() && pos <= node.Body.End() {
				guarded = true
			}
			if condHasNilCmp(node.Cond, name, token.EQL) && node.End() < pos && blockExits(node.Body) {
				guarded = true
			}
			// Use inside the condition itself after `name != nil &&`.
			if pos >= node.Cond.Pos() && pos <= node.Cond.End() && condHasNilCmp(node.Cond, name, token.NEQ) {
				guarded = true
			}
		case *ast.BinaryExpr:
			if node.Op == token.LAND && pos >= node.Y.Pos() && pos <= node.Y.End() && condHasNilCmp(node.X, name, token.NEQ) {
				guarded = true
			}
		}
		return true
	})
	return guarded
}

func condHasNilCmp(cond ast.Expr, name string, op token.Token) bool {
	found := false
	ast.Inspect(cond, func(n ast.Node) bool {
		if be, ok := n.(*ast.BinaryExpr); ok && be.Op == op {
			if (isIdent(be.X, name) && isIdent(be.Y, "nil")) || (isIdent(be.Y, name) && isIdent(be.X, "nil")) {
				found = true
			}
		}
		return true
	})
	return found
}

func isIdent(expr ast.Expr, name string) bool {
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == name
}

func blockExits(body *ast.BlockStmt) bool {
	exits := false
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ReturnStmt, *ast.BranchStmt:
			exits = true
		case *ast.CallExpr:
			if id, ok := node.Fun.(*ast.Ident); ok && id.Name == "panic" {
				exits = true
			}
		}
		return true
	})
	return exits
}

// collectMaps classifies map variables declared in the file by
// whether their element type is a pointer. Sources: function
// parameters/results, var declarations (typed, composite literal,
// or make), and short variable declarations.
func collectMaps(file *ast.File) (ptrMaps, valueMaps map[string]bool) {
	ptrMaps = map[string]bool{}
	valueMaps = map[string]bool{}
	classify := func(name string, mt *ast.MapType) {
		if name == "" || name == "_" || mt == nil {
			return
		}
		if _, isPtr := mt.Value.(*ast.StarExpr); isPtr {
			ptrMaps[name] = true
		} else {
			valueMaps[name] = true
		}
	}
	mapTypeOf := func(expr ast.Expr) *ast.MapType {
		switch e := expr.(type) {
		case *ast.MapType:
			return e
		case *ast.CompositeLit:
			if mt, ok := e.Type.(*ast.MapType); ok {
				return mt
			}
		case *ast.CallExpr: // make(map[K]V, ...)
			if id, ok := e.Fun.(*ast.Ident); ok && id.Name == "make" && len(e.Args) >= 1 {
				if mt, ok := e.Args[0].(*ast.MapType); ok {
					return mt
				}
			}
		}
		return nil
	}
	classifyFieldList := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, field := range fl.List {
			mt := mapTypeOf(field.Type)
			if mt == nil {
				continue
			}
			for _, name := range field.Names {
				classify(name.Name, mt)
			}
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncType:
			classifyFieldList(node.Params)
			classifyFieldList(node.Results)
		case *ast.GenDecl:
			if node.Tok != token.VAR {
				return true
			}
			for _, spec := range node.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				if mt := mapTypeOf(vs.Type); mt != nil {
					for _, name := range vs.Names {
						classify(name.Name, mt)
					}
					continue
				}
				for i, name := range vs.Names {
					if i < len(vs.Values) {
						classify(name.Name, mapTypeOf(vs.Values[i]))
					}
				}
			}
		case *ast.AssignStmt:
			if node.Tok != token.DEFINE {
				return true
			}
			for i, lhs := range node.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok || i >= len(node.Rhs) {
					continue
				}
				classify(id.Name, mapTypeOf(node.Rhs[i]))
			}
		}
		return true
	})
	return ptrMaps, valueMaps
}

// goEnclosingSymbol returns the Receiver.Name (or Name) of the
// innermost Go function containing line, or "".
func goEnclosingSymbol(content string, line int) string {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "", content, parser.SkipObjectResolution)
	if err != nil {
		return ""
	}
	best := ""
	bestSpan := 0
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		start := fset.Position(fn.Pos()).Line
		end := fset.Position(fn.End()).Line
		if line >= start && line <= end {
			name := fn.Name.Name
			if recv := receiverBase(fn.Recv); recv != "" {
				name = recv + "." + name
			}
			if best == "" || end-start < bestSpan {
				best, bestSpan = name, end-start
			}
		}
	}
	return best
}
