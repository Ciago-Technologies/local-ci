package review

import (
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Phase 5 Milestone 2 rules (localci-phase5-plan.md): the two
// pattern-detectable findings from the Osier Stage 2 human
// review — compose exposure (blocker) and unbounded request
// body (unbounded-memory major). Both are precision-first: when
// the shape is ambiguous (interpolated values, unknown bounds),
// the rule stays silent.

// --- Compose exposure ----------------------------------------------

// isComposePath reports docker-compose files by basename
// (compose.yml, docker-compose.yaml, compose.prod.yml, ...).
var composeNameRe = regexp.MustCompile(`^(docker-)?compose([._-].*)?\.(yml|yaml)$`)

func isComposePath(path string) bool {
	base := strings.ToLower(filepathSlash(path))
	base = base[strings.LastIndex(base, "/")+1:]
	return composeNameRe.MatchString(base)
}

// bypassFlagName reports whether an env var name denotes a
// dev/auth-bypass switch: an auth/identity word combined with a
// bypass word, segment-aware (DEV_IDENTITY, AUTH_BYPASS,
// DISABLE_AUTH, SKIP_SSO, MOCK_AUTH match; DEV_MODE, DEBUG,
// APP_ENV do not).
func bypassFlagName(name string) bool {
	joined := strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(name))
	for _, combo := range []string{"devidentity", "authbypass", "bypassauth", "noauth", "disableauth", "skipauth", "mockauth", "fakeauth", "devauth", "devlogin"} {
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
	authWord, bypassWord := false, false
	for _, s := range segs {
		switch strings.ToLower(s) {
		case "auth", "authentication", "authorization", "authorisation", "identity", "login", "sso", "oauth", "session":
			authWord = true
		case "bypass", "skip", "disable", "disabled", "dev", "mock", "fake", "no", "off", "none", "insecure":
			bypassWord = true
		}
	}
	return authWord && bypassWord
}

// flagValueEnabled reports whether an env value enables the
// flag. A bare name (no value) is wired deliberately and counts
// as enabled; an interpolated value is unknown and does not.
func flagValueEnabled(value string, hasValue bool) bool {
	if !hasValue {
		return true
	}
	v := strings.ToLower(strings.TrimSpace(strings.Trim(value, `"'`)))
	if strings.Contains(v, "${") {
		return false
	}
	switch v {
	case "", "false", "0", "no", "off", "disabled", "disable", "none", "null", "~":
		return false
	}
	return true
}

type composePort struct {
	line    int
	display string // as written, for the title
}

type composeFlag struct {
	name string
	line int
}

type composeService struct {
	name       string
	ports      []composePort // all-interfaces published ports
	flags      []composeFlag // enabled bypass flags on this service
	hostNet    int           // line of network_mode: host, 0 if absent
	hostNetVal string
}

// composeExposureFindings flags a compose service publishing a
// port on all interfaces (or using host networking) while a
// dev/auth-bypass env flag is enabled in the same file. The
// diff must touch the exposure: the port line or an enabled
// flag line must be added. Anchored at the port line.
func composeExposureFindings(fd FileDiff) []Finding {
	if !isComposePath(fd.Path) || fd.Content == "" {
		return nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(fd.Content), &doc); err != nil {
		return nil
	}
	if len(doc.Content) == 0 {
		return nil
	}
	root := doc.Content[0]
	services := yamlMapValue(root, "services")
	if services == nil || services.Kind != yaml.MappingNode {
		return nil
	}
	var svcs []composeService
	var fileFlags []composeFlag
	for i := 0; i+1 < len(services.Content); i += 2 {
		nameNode, svcNode := services.Content[i], services.Content[i+1]
		if svcNode.Kind != yaml.MappingNode {
			continue
		}
		svc := composeService{name: nameNode.Value}
		if ports := yamlMapValue(svcNode, "ports"); ports != nil && ports.Kind == yaml.SequenceNode {
			for _, item := range ports.Content {
				if p, exposed := composePortExposure(item); exposed {
					svc.ports = append(svc.ports, p)
				}
			}
		}
		if nm := yamlMapValue(svcNode, "network_mode"); nm != nil && strings.EqualFold(strings.TrimSpace(nm.Value), "host") {
			svc.hostNet = nm.Line
			svc.hostNetVal = nm.Value
		}
		svc.flags = composeEnvFlags(yamlMapValue(svcNode, "environment"))
		fileFlags = append(fileFlags, svc.flags...)
		svcs = append(svcs, svc)
	}
	if len(fileFlags) == 0 {
		return nil
	}
	added := fd.AddedSet()
	flagAdded := false
	for _, f := range fileFlags {
		if added[f.line] {
			flagAdded = true
			break
		}
	}
	var out []Finding
	for _, svc := range svcs {
		var anchor composePort
		anchorText := ""
		if len(svc.ports) > 0 {
			anchor = svc.ports[0]
			anchorText = "publishes port " + anchor.display + " on all interfaces"
		} else if svc.hostNet > 0 {
			anchor = composePort{line: svc.hostNet, display: "network_mode: host"}
			anchorText = "uses host networking (network_mode: host)"
		} else {
			continue
		}
		if !added[anchor.line] && !flagAdded {
			continue // exposure untouched by this diff
		}
		flag := fileFlags[0]
		if len(svc.flags) > 0 {
			flag = svc.flags[0]
		}
		title := "Service \"" + svc.name + "\" " + anchorText +
			" while dev/auth-bypass flag " + flag.name + " is enabled — bind the port to 127.0.0.1 or remove the bypass"
		f := ruleFinding(ruleByID("compose/port-exposure-dev-bypass"), fd, anchor.line, fd.LineText(anchor.line), title)
		f.Symbol = svc.name
		f.ContextOnly = !added[anchor.line]
		f.ComputeID()
		out = append(out, f)
	}
	return out
}

func yamlMapValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

// composePortExposure classifies one ports entry: exposed when
// it publishes on all interfaces (no host IP, a wildcard, or a
// non-loopback address). Loopback binds, unpublished entries,
// and interpolated values are not exposed.
func composePortExposure(item *yaml.Node) (composePort, bool) {
	switch item.Kind {
	case yaml.ScalarNode:
		return shortPortExposure(item.Value, item.Line)
	case yaml.MappingNode:
		published := yamlMapValue(item, "published")
		if published == nil || strings.Contains(published.Value, "${") {
			return composePort{}, false
		}
		hostIP := ""
		if h := yamlMapValue(item, "host_ip"); h != nil {
			hostIP = strings.TrimSpace(h.Value)
		}
		if strings.Contains(hostIP, "${") || isLoopbackHost(hostIP) {
			return composePort{}, false
		}
		return composePort{line: item.Line, display: "published " + published.Value}, true
	}
	return composePort{}, false
}

func shortPortExposure(spec string, line int) (composePort, bool) {
	s := strings.TrimSpace(spec)
	if s == "" || strings.Contains(s, "${") {
		return composePort{}, false
	}
	if i := strings.LastIndex(s, "/"); i >= 0 {
		s = s[:i] // strip /tcp, /udp
	}
	host := ""
	rest := s
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		if end < 0 {
			return composePort{}, false
		}
		host = s[1:end]
		rest = strings.TrimPrefix(s[end+1:], ":")
		if !strings.Contains(rest, ":") {
			return composePort{}, false // [ip]:container only is not valid publish syntax
		}
	} else {
		parts := strings.Split(s, ":")
		switch {
		case len(parts) == 1:
			// Container port only: Docker publishes it on a
			// random host port on all interfaces.
			return composePort{line: line, display: s}, true
		case len(parts) == 2:
			// host:container on all interfaces.
			return composePort{line: line, display: s}, true
		default:
			host = parts[0]
		}
	}
	if isLoopbackHost(host) {
		return composePort{}, false
	}
	return composePort{line: line, display: s}, true
}

// composeEnvFlags extracts enabled dev/auth-bypass flags from a
// service environment node (mapping or KEY=VALUE sequence).
func composeEnvFlags(env *yaml.Node) []composeFlag {
	if env == nil {
		return nil
	}
	var out []composeFlag
	add := func(name, value string, hasValue bool, line int) {
		if bypassFlagName(name) && flagValueEnabled(value, hasValue) {
			out = append(out, composeFlag{name: name, line: line})
		}
	}
	switch env.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(env.Content); i += 2 {
			k, v := env.Content[i], env.Content[i+1]
			if v.Kind == yaml.ScalarNode {
				add(k.Value, v.Value, true, k.Line)
			}
		}
	case yaml.SequenceNode:
		for _, item := range env.Content {
			if item.Kind != yaml.ScalarNode {
				continue
			}
			if name, value, ok := strings.Cut(item.Value, "="); ok {
				add(strings.TrimSpace(name), value, true, item.Line)
			} else {
				add(strings.TrimSpace(item.Value), "", false, item.Line)
			}
		}
	}
	return out
}

// --- Unbounded request body (Rust / Python / JS) -------------------

var (
	rustToBytesRe  = regexp.MustCompile(`to_bytes\s*\(`)
	rustCollectRe  = regexp.MustCompile(`\.collect\s*\(\s*\)`)
	rustReadEndRe  = regexp.MustCompile(`\.read_to_end\s*\(`)
	pyGetDataRe    = regexp.MustCompile(`\brequest\.get_data\s*\(`)
	pyBodyRe       = regexp.MustCompile(`\brequest\.body\s*\(\s*\)`)
	pyReadRe       = regexp.MustCompile(`\brequest\.read\s*\(\s*\)`)
	pyContentRdRe  = regexp.MustCompile(`\.content\.read\s*\(\s*\)`)
	jsRawBodyRe    = regexp.MustCompile(`\bgetRawBody\s*\(`)
	jsDataEventRe  = regexp.MustCompile(`\.on\(\s*['"]data['"]`)
	jsAccumRe      = regexp.MustCompile(`\+=\s*[A-Za-z_$][\w$]*[Cc]hunk|\.push\(\s*[A-Za-z_$][\w$]*[Cc]hunk|\+=\s*chunk\b`)
	jsGuardRe      = regexp.MustCompile(`(length|byteLength)\s*[><]=?|\.destroy\s*\(|\.abort\s*\(|MAX_[A-Z_]+|max(Size|Bytes|Length)`)
	rustLimitMarks = []string{"Limited::new", "DefaultBodyLimit", "RequestBodyLimit", "max_body_size", "MAX_BODY_SIZE", ".take("}
	pyLimitMarks   = []string{"MAX_CONTENT_LENGTH", "max_content_length", "MAX_BODY", "max_body_size", "ContentSizeLimit"}
)

// contentWindow returns the file text around a 1-based line
// (±radius lines) for bound/marker checks, or "" without
// content.
func contentWindow(fd FileDiff, line, radius int) string {
	if fd.Content == "" {
		return ""
	}
	lines := strings.Split(fd.Content, "\n")
	lo := line - 1 - radius
	if lo < 0 {
		lo = 0
	}
	hi := line + radius
	if hi > len(lines) {
		hi = len(lines)
	}
	if lo > hi {
		return ""
	}
	return strings.Join(lines[lo:hi], "\n")
}

// callArgsFrom extracts the balanced argument text of the call
// whose '(' is at or after from in text (multi-line aware via
// the window text). ok=false when unparseable; an empty args
// string with ok=true is a genuine zero-argument call.
func callArgsFrom(text string, from int) (string, bool) {
	open := strings.IndexByte(text[from:], '(')
	if open < 0 {
		return "", false
	}
	open += from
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
				return text[open+1 : i], true
			}
		}
	}
	return "", false
}

// topLevelArgs splits call argument text on top-level commas.
func topLevelArgs(args string) []string {
	var out []string
	depth := 0
	inStr := byte(0)
	start := 0
	for i := 0; i < len(args); i++ {
		c := args[i]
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
		case ',':
			if depth == 0 {
				out = append(out, strings.TrimSpace(args[start:i]))
				start = i + 1
			}
		}
	}
	if tail := strings.TrimSpace(args[start:]); tail != "" {
		out = append(out, tail)
	}
	return out
}

// unboundedBodyFindings covers the regex-level languages; the
// Go case is AST-based (analyseFuncScope).
func unboundedBodyFindings(fd FileDiff) []Finding {
	path := fd.Path
	isRust := strings.HasSuffix(path, ".rs")
	isPy := strings.HasSuffix(path, ".py")
	isJS := strings.HasSuffix(path, ".js") || strings.HasSuffix(path, ".ts") ||
		strings.HasSuffix(path, ".jsx") || strings.HasSuffix(path, ".tsx") ||
		strings.HasSuffix(path, ".mjs") || strings.HasSuffix(path, ".cjs")
	if !isRust && !isPy && !isJS {
		return nil
	}
	rule := ruleByID("http/unbounded-request-body")
	var out []Finding
	emit := func(line int, text, title string) {
		out = append(out, ruleFinding(rule, fd, line, text, title))
	}
	pyBounded := false
	if isPy {
		for _, m := range pyLimitMarks {
			if strings.Contains(fd.Content, m) {
				pyBounded = true
				break
			}
		}
	}
	for _, al := range fd.AddedLines {
		text := al.Text
		if len(text) > maxRegexLineBytes {
			continue
		}
		trimmed := strings.TrimSpace(text)
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "*") {
			continue
		}
		window := contentWindow(fd, al.Line, 20)
		switch {
		case isRust:
			rustLimited := false
			for _, m := range rustLimitMarks {
				if strings.Contains(window, m) {
					rustLimited = true
					break
				}
			}
			if rustLimited {
				continue
			}
			if loc := rustToBytesRe.FindStringIndex(text); loc != nil {
				args, ok := callArgsFrom(text, loc[0])
				if !ok && window != "" {
					if wloc := rustToBytesRe.FindStringIndex(window); wloc != nil {
						args, ok = callArgsFrom(window, wloc[0])
					}
				}
				parts := topLevelArgs(args)
				bodyish := strings.Contains(strings.ToLower(text), "body") || strings.Contains(strings.ToLower(args), "body")
				switch {
				case ok && bodyish && len(parts) == 1:
					emit(al.Line, text, "Request body collected without a size limit (to_bytes) — pass a limit or wrap with Limited")
				case ok && bodyish && len(parts) >= 2 && isUnboundedLimit(parts[1]):
					emit(al.Line, text, "Request body collected with an effectively unbounded limit ("+parts[1]+") — set a real maximum")
				}
			}
			if rustCollectRe.MatchString(text) && strings.Contains(strings.ToLower(text), "body") &&
				(strings.Contains(text, ".await") || strings.Contains(contentWindow(fd, al.Line, 1), ".await")) {
				emit(al.Line, text, "Request body collected without a size limit (collect) — wrap with Limited or a body-limit layer")
			}
			if rustReadEndRe.MatchString(text) && strings.Contains(strings.ToLower(text), "body") {
				emit(al.Line, text, "Request body read to end without a size limit — bound it with take(limit)")
			}
		case isPy:
			if pyBounded {
				continue
			}
			switch {
			case pyGetDataRe.MatchString(text):
				emit(al.Line, text, "Request body read without a size limit (get_data) — set MAX_CONTENT_LENGTH")
			case pyBodyRe.MatchString(text):
				emit(al.Line, text, "Request body read without a size limit (request.body()) — add a body-size limit")
			case pyReadRe.MatchString(text), pyContentRdRe.MatchString(text):
				emit(al.Line, text, "Request body read without a size limit (read()) — read with a size cap")
			}
		case isJS:
			if loc := jsRawBodyRe.FindStringIndex(text); loc != nil {
				args, ok := callArgsFrom(text, loc[0])
				if !ok && window != "" {
					if wloc := jsRawBodyRe.FindStringIndex(window); wloc != nil {
						args, ok = callArgsFrom(window, wloc[0])
					}
				}
				if ok && !strings.Contains(args, "limit") {
					emit(al.Line, text, "Request body read without a size limit (getRawBody) — pass a limit option")
				}
			}
			if strings.Contains(text, "Infinity") && strings.Contains(text, "limit") &&
				regexp.MustCompile(`(bodyParser|express)\s*\.\s*(json|urlencoded|raw|text)`).MatchString(window) {
				emit(al.Line, text, "Body parser limit set to Infinity — set a real maximum body size")
			}
			if jsDataEventRe.MatchString(text) {
				handler := contentWindow(fd, al.Line, 15)
				if handler == "" {
					handler = text
				}
				if jsAccumRe.MatchString(handler) && !jsGuardRe.MatchString(handler) {
					emit(al.Line, text, "Request body accumulated from data events without a size check — cap the buffered length")
				}
			}
		}
	}
	return out
}

func isUnboundedLimit(arg string) bool {
	switch strings.TrimSpace(arg) {
	case "usize::MAX", "u64::MAX", "i64::MAX", "u32::MAX", "usize::max_value()", "std::usize::MAX":
		return true
	}
	return false
}
