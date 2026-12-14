package review

import (
	"regexp"
	"strings"
)

// Rust extraction (Phase 5 spike): regex/line-level symbol
// extraction in the same style as the JS/TS/Python extractors.
// Extracts fn (pub/async/unsafe/extern, generics-lite), struct,
// enum, trait, union, type aliases, consts/statics, and impl
// methods attributed to their impl type. Canonical signatures are
// "(param types) -> return" with parameter names, self, and
// lifetimes dropped, mirroring the Go normalisation.
//
// Deliberate limits: macro-generated items are invisible,
// where-clause and generic bounds are ignored by the canonical
// signature, and cfg-gated items are extracted unconditionally
// (duplicate cfg-variant definitions of one symbol make the
// signature-change rule skip that symbol rather than guess).
// Literal/comment stripping is stateful across lines, so
// multi-line raw strings, nested block comments and char
// literals do not disturb brace counting. Name resolution
// stays name-based with a module/crate guard, like the other
// languages.

var (
	rustFnRe     = regexp.MustCompile(`^\s*(pub(?:\s*\(([^)]*)\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+"[^"]*"\s+)?fn\s+([A-Za-z_]\w*)`)
	rustTypeRe   = regexp.MustCompile(`^\s*(pub(?:\s*\(([^)]*)\))?\s+)?(struct|enum|trait|union)\s+([A-Za-z_]\w*)`)
	rustAliasRe  = regexp.MustCompile(`^\s*(pub(?:\s*\(([^)]*)\))?\s+)?type\s+([A-Za-z_]\w*)`)
	rustConstRe  = regexp.MustCompile(`^\s*(pub(?:\s*\(([^)]*)\))?\s+)?(const|static)\s+(?:mut\s+)?([A-Za-z_]\w*)\s*:`)
	rustImplRe   = regexp.MustCompile(`^\s*(?:pub(?:\s*\([^)]*\))?\s+)?impl\b`)
	rustUseRe    = regexp.MustCompile(`^\s*(?:pub(?:\s*\([^)]*\))?\s+)?use\s+(.+?);`)
	rustPathCall = regexp.MustCompile(`([A-Za-z_]\w*(?:::[A-Za-z_]\w*)+)\s*\(`)
	rustMethCall = regexp.MustCompile(`([A-Za-z_]\w*)\.([A-Za-z_]\w*)\s*\(`)
	rustDotCall  = regexp.MustCompile(`\.([A-Za-z_]\w*)\s*\(`)
	rustCallRe   = regexp.MustCompile(`([A-Za-z_]\w*)\s*\(`)
	rustPathRef  = regexp.MustCompile(`([A-Za-z_]\w*)::([A-Z][A-Za-z0-9_]*)\b`)
	rustStructLt = regexp.MustCompile(`([A-Z][A-Za-z0-9_]*)\s*\{`)
	rustLifetime = regexp.MustCompile(`'[a-z_][a-z0-9_]*`)
)

var rustKeywords = map[string]bool{
	"if": true, "for": true, "while": true, "match": true, "return": true,
	"fn": true, "let": true, "sizeof": true, "loop": true, "move": true,
	"in": true, "as": true, "where": true, "impl": true, "trait": true,
	"struct": true, "enum": true, "mod": true, "pub": true, "use": true,
	"Some": true, "None": true, "Ok": true, "Err": true,
}

// rustCrateName derives the crate (package) name from a path:
// crates/<name>/... wins, then the directory above src/, then
// the file stem. Hyphens become underscores (Rust path form).
func rustCrateName(path string) string {
	p := strings.ReplaceAll(path, "\\", "/")
	if i := strings.Index(p, "crates/"); i >= 0 {
		rest := p[i+len("crates/"):]
		if j := strings.Index(rest, "/"); j > 0 {
			return strings.ReplaceAll(rest[:j], "-", "_")
		}
	}
	if i := strings.Index(p, "/src/"); i >= 0 {
		seg := p[:i]
		if j := strings.LastIndex(seg, "/"); j >= 0 {
			return strings.ReplaceAll(seg[j+1:], "-", "_")
		}
		return strings.ReplaceAll(seg, "-", "_")
	}
	stem := p
	if j := strings.LastIndex(stem, "/"); j >= 0 {
		stem = stem[j+1:]
	}
	return strings.TrimSuffix(stem, ".rs")
}

// rustModuleStem returns the module name a file defines: the file
// stem, except lib/main/mod which name their crate/directory.
func rustModuleStem(path string) string {
	p := strings.ReplaceAll(path, "\\", "/")
	base := p
	if j := strings.LastIndex(base, "/"); j >= 0 {
		base = base[j+1:]
	}
	stem := strings.TrimSuffix(base, ".rs")
	switch stem {
	case "lib", "main":
		return rustCrateName(path)
	case "mod":
		dir := strings.TrimSuffix(p, "/mod.rs")
		if j := strings.LastIndex(dir, "/"); j >= 0 {
			return dir[j+1:]
		}
		return dir
	}
	return stem
}

// rustExported interprets a visibility capture: plain pub and
// pub(crate) are exported for cross-file purposes; pub(super),
// pub(self) and pub(in ...) are not.
func rustExported(pubPresent bool, vis string) bool {
	if !pubPresent {
		return false
	}
	v := strings.TrimSpace(vis)
	return v == "" || v == "crate"
}

// stripRustLines blanks string/char literal contents and
// comments so brace counting and ref scanning do not see them.
// It is stateful across lines: multi-line raw strings
// (r#"..."#, r##"..."##, br#...), nested block comments and
// multi-line strings are tracked, and char literals are told
// apart from lifetimes ('{' vs 'a). Newlines are preserved, so
// the output has the same line count as the input.
func stripRustLines(lines []string) []string {
	src := strings.Join(lines, "\n")
	out := []byte(src)
	blank := func(i int) {
		if out[i] != '\n' {
			out[i] = ' '
		}
	}
	const (
		stNormal = iota
		stLineComment
		stBlockComment
		stString
		stRawString
		stChar
	)
	state := stNormal
	blockDepth := 0
	rawHashes := 0
	for i := 0; i < len(src); i++ {
		c := src[i]
		switch state {
		case stLineComment:
			if c == '\n' {
				state = stNormal
			} else {
				blank(i)
			}
		case stBlockComment:
			blank(i)
			if c == '/' && i+1 < len(src) && src[i+1] == '*' {
				blockDepth++
				blank(i + 1)
				i++
			} else if c == '*' && i+1 < len(src) && src[i+1] == '/' {
				blockDepth--
				blank(i + 1)
				i++
				if blockDepth == 0 {
					state = stNormal
				}
			}
		case stString:
			if c == '\\' {
				blank(i)
				if i+1 < len(src) {
					blank(i + 1)
					i++
				}
			} else if c == '"' {
				state = stNormal
			} else {
				blank(i)
			}
		case stRawString:
			blank(i)
			if c == '"' {
				n := 0
				for i+1+n < len(src) && src[i+1+n] == '#' {
					n++
				}
				if n >= rawHashes {
					for k := 0; k < rawHashes; k++ {
						blank(i + 1 + k)
					}
					i += rawHashes
					state = stNormal
				}
			}
		case stChar:
			blank(i)
			if c == '\\' {
				if i+1 < len(src) {
					blank(i + 1)
					i++
				}
			} else if c == '\'' {
				state = stNormal
			}
		default: // stNormal
			switch {
			case c == '/' && i+1 < len(src) && src[i+1] == '/':
				blank(i)
				blank(i + 1)
				i++
				state = stLineComment
			case c == '/' && i+1 < len(src) && src[i+1] == '*':
				blank(i)
				blank(i + 1)
				i++
				blockDepth = 1
				state = stBlockComment
			case c == '"':
				state = stString
			case c == '\'':
				// Char literal vs lifetime: '\x..', 'x' are
				// chars; 'a, 'static, '_ are lifetimes.
				if i+1 < len(src) && src[i+1] == '\\' {
					state = stChar
				} else if i+2 < len(src) && src[i+2] == '\'' && src[i+1] != '\'' && src[i+1] != '\n' {
					state = stChar
				}
				// else: lifetime — leave as code.
			case c == 'r' || (c == 'b' && i+1 < len(src) && src[i+1] == 'r'):
				// Possible raw string opener: r#*" or br#*"
				j := i
				if c == 'b' {
					j++
				}
				j++ // past 'r'
				hashes := 0
				for j < len(src) && src[j] == '#' {
					hashes++
					j++
				}
				if j < len(src) && src[j] == '"' && (hashes > 0 || c == 'r') {
					rawHashes = hashes
					state = stRawString
					blank(j)
					i = j
				}
			}
		}
	}
	return strings.Split(string(out), "\n")
}

// rustBraceEnd finds the end line of a brace body starting at
// startLine (1-based) on stripped lines.
func rustBraceEnd(lines []string, startLine int) int {
	depth := 0
	started := false
	for ln := startLine; ln <= len(lines) && ln < startLine+5000; ln++ {
		for _, ch := range lines[ln-1] {
			switch ch {
			case '{':
				depth++
				started = true
			case '}':
				depth--
				if started && depth == 0 {
					return ln
				}
			}
		}
	}
	return startLine
}

// rustFnBodyEnd finds the end line of a fn body. The body opener
// is the first '{' at paren depth 0 after the parameter list
// closes — destructuring patterns in parameters (Ident { name })
// must not open or close the body. Returns (startLine, false)
// for body-less declarations (trait signatures ending in ';').
func rustFnBodyEnd(lines []string, startLine int) (int, bool) {
	parenDepth := 0
	bracketDepth := 0
	seenParams := false
	paramsClosed := false
	braceDepth := 0
	inBody := false
	for ln := startLine; ln <= len(lines) && ln < startLine+5000; ln++ {
		for _, ch := range lines[ln-1] {
			switch ch {
			case '(':
				parenDepth++
				seenParams = true
			case ')':
				parenDepth--
				if seenParams && parenDepth == 0 {
					paramsClosed = true
				}
			case '[':
				bracketDepth++
			case ']':
				bracketDepth--
			case '{':
				if inBody {
					braceDepth++
				} else if paramsClosed && parenDepth == 0 && bracketDepth == 0 {
					inBody = true
					braceDepth = 1
				}
			case '}':
				if inBody {
					braceDepth--
					if braceDepth == 0 {
						return ln, true
					}
				}
			case ';':
				// A ';' inside an array type ([T; N]) is not
				// a body-less declaration terminator.
				if !inBody && paramsClosed && parenDepth == 0 && bracketDepth == 0 {
					return startLine, false
				}
			}
		}
	}
	return startLine, inBody
}

// rustTypeBase reduces a type expression to its base name:
// "crate::store::Store<T>" -> "Store", "&Foo" -> "Foo".
func rustTypeBase(t string) string {
	t = strings.TrimSpace(t)
	t = strings.TrimPrefix(t, "&")
	t = strings.TrimSpace(strings.TrimPrefix(t, "mut "))
	if i := strings.Index(t, "<"); i >= 0 {
		t = t[:i]
	}
	if i := strings.LastIndex(t, "::"); i >= 0 {
		t = t[i+2:]
	}
	return strings.TrimSpace(t)
}

// rustImplReceiver parses an impl header line (possibly joined
// with following lines) and returns the impl type's base name
// plus, for `impl Trait for Type`, the trait's base name.
func rustImplReceiver(header string) (string, string) {
	h := strings.TrimSpace(header)
	h = strings.TrimPrefix(h, "impl")
	h = strings.TrimSpace(h)
	if strings.HasPrefix(h, "<") {
		if end := matchingAngle(h, 0); end >= 0 {
			h = strings.TrimSpace(h[end+1:])
		}
	}
	if i := strings.Index(h, "{"); i >= 0 {
		h = h[:i]
	}
	if i := strings.Index(h, " where "); i >= 0 {
		h = h[:i]
	}
	if i := strings.Index(h, " for "); i >= 0 {
		return rustTypeBase(h[i+len(" for "):]), rustTypeBase(h[:i])
	}
	return rustTypeBase(h), ""
}

// matchingAngle returns the index of the '>' matching the '<' at
// open, or -1.
func matchingAngle(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '<':
			depth++
		case '>':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// splitRustTopLevel splits s on commas at nesting depth 0 across
// <>()[]{}.
func splitRustTopLevel(s string) []string {
	var out []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '<', '(', '[', '{':
			depth++
		case '>', ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	if tail := strings.TrimSpace(s[start:]); tail != "" {
		out = append(out, tail)
	}
	return out
}

// rustCanonType normalises a type expression for signature
// comparison: whitespace collapsed, lifetimes dropped.
func rustCanonType(t string) string {
	t = rustLifetime.ReplaceAllString(t, "")
	t = strings.Join(strings.Fields(t), " ")
	t = strings.ReplaceAll(t, " :: ", "::")
	t = strings.ReplaceAll(t, "< ", "<")
	t = strings.ReplaceAll(t, " >", ">")
	t = strings.ReplaceAll(t, " ,", ",")
	t = strings.ReplaceAll(t, "& ", "&")
	t = strings.ReplaceAll(t, "( ", "(")
	t = strings.ReplaceAll(t, " )", ")")
	t = strings.ReplaceAll(t, "<>", "") // lifetime-only generics
	t = strings.ReplaceAll(t, "< >", "")
	return strings.TrimSpace(t)
}

// rustParamType extracts the canonical type from one parameter,
// or "" for self parameters.
func rustParamType(param string) string {
	p := strings.TrimSpace(param)
	if p == "" {
		return ""
	}
	// self forms: self, &self, &mut self, mut self, &'a self,
	// self: Type, Pin<&mut Self> receivers keep their type.
	lower := rustLifetime.ReplaceAllString(p, "")
	lower = strings.Join(strings.Fields(lower), " ")
	for _, pre := range []string{"self", "&self", "&mut self", "mut self", "& self", "&mut self"} {
		if lower == pre || strings.HasPrefix(lower, pre+":") || strings.HasPrefix(lower, pre+" ") {
			return ""
		}
	}
	// Find the top-level ':' separating pattern from type
	// (a single colon, not part of '::').
	depth := 0
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '<', '(', '[', '{':
			depth++
		case '>', ')', ']', '}':
			depth--
		case ':':
			if depth == 0 {
				if i+1 < len(p) && p[i+1] == ':' {
					i++
					continue
				}
				return rustCanonType(p[i+1:])
			}
		}
	}
	return rustCanonType(p)
}

// rustSignature builds the canonical signature from a joined fn
// header (text from "fn" through the body opener or ';').
func rustSignature(header string) string {
	open := strings.Index(header, "(")
	if open < 0 {
		return "()"
	}
	end := matchingParen(header, open)
	if end < 0 {
		return "()"
	}
	var types []string
	for _, param := range splitRustTopLevel(header[open+1 : end]) {
		if t := rustParamType(param); t != "" {
			types = append(types, t)
		}
	}
	sig := "(" + strings.Join(types, ", ") + ")"
	rest := header[end+1:]
	if i := strings.Index(rest, "->"); i >= 0 {
		ret := rest[i+2:]
		depth := 0
		cut := len(ret)
		for j := 0; j < len(ret); j++ {
			switch ret[j] {
			case '<', '(', '[', '{':
				if ret[j] == '{' && depth == 0 {
					cut = j
					j = len(ret)
					continue
				}
				depth++
			case '>', ')', ']', '}':
				depth--
			case ';':
				if depth == 0 {
					cut = j
					j = len(ret)
				}
			}
			if j < len(ret) && strings.HasPrefix(ret[j:], " where ") && depth == 0 {
				cut = j
				break
			}
		}
		if r := rustCanonType(ret[:cut]); r != "" && r != "()" {
			sig += " -> " + r
		}
	}
	return sig
}

// joinRustHeader joins lines from startLine until the parameter
// list closes and a body opener / ';' / where clause is seen
// (capped), returning the joined text.
func joinRustHeader(lines []string, startLine int) string {
	var b strings.Builder
	for ln := startLine; ln <= len(lines) && ln < startLine+10; ln++ {
		if ln > startLine {
			b.WriteString(" ")
		}
		b.WriteString(strings.TrimSpace(lines[ln-1]))
		s := b.String()
		open := strings.Index(s, "(")
		if open < 0 {
			continue
		}
		end := matchingParen(s, open)
		if end < 0 {
			continue
		}
		rest := s[end+1:]
		if strings.ContainsAny(rest, "{;") || strings.Contains(rest, " where ") {
			return s
		}
	}
	return b.String()
}

// expandRustUse expands one use path into full import paths.
func expandRustUse(path string) []string {
	p := strings.TrimSpace(path)
	open := strings.Index(p, "{")
	if open < 0 {
		return []string{cleanRustUse(p)}
	}
	end := matchingParen(p, open)
	if end < 0 {
		return []string{cleanRustUse(p)}
	}
	prefix := strings.TrimSuffix(strings.TrimSpace(p[:open]), "::")
	var out []string
	for _, item := range splitRustTopLevel(p[open+1 : end]) {
		item = cleanRustUse(item)
		if item == "self" {
			out = append(out, prefix)
			continue
		}
		if prefix == "" {
			out = append(out, item)
		} else {
			out = append(out, prefix+"::"+item)
		}
	}
	return out
}

func cleanRustUse(p string) string {
	p = strings.TrimSpace(p)
	if i := strings.Index(p, " as "); i >= 0 {
		p = strings.TrimSpace(p[:i])
	}
	p = strings.TrimSuffix(p, "::*")
	return p
}

type rustCtx struct {
	receiver string // impl/trait type base name; "" for plain mod
	trait    string // trait name for trait bodies and trait impls
	exported bool   // trait visibility inherited by its methods
	depth    int    // brace depth at entry
}

func extractRust(path, content string) (symbols []Symbol, refs []Ref, imports []string, pkg string, inlineTests bool) {
	lines := stripRustLines(strings.Split(content, "\n"))
	pkg = rustCrateName(path)
	inlineTests = strings.Contains(content, "#[cfg(test)]")

	// Trait methods inherit the trait's visibility (they carry
	// no pub of their own). Pre-scan this file's trait
	// declarations so trait-impl methods can inherit it; a
	// trait not declared here is foreign and public by
	// construction.
	traitExported := map[string]bool{}
	traitDefined := map[string]bool{}
	for _, ln := range lines {
		if m := rustTypeRe.FindStringSubmatch(ln); m != nil && m[3] == "trait" {
			traitDefined[m[4]] = true
			traitExported[m[4]] = rustExported(m[1] != "", m[2])
		}
	}

	var stack []rustCtx
	depth := 0
	seen := map[string]bool{}
	add := func(s Symbol) {
		key := s.Key() + ":" + itoa(s.Line)
		if seen[key] {
			return
		}
		seen[key] = true
		symbols = append(symbols, s)
	}

	for i, ln := range lines {
		lineNo := i + 1
		// Pop contexts whose body has closed.
		for len(stack) > 0 && depth < stack[len(stack)-1].depth {
			stack = stack[:len(stack)-1]
		}
		receiver := ""
		traitName := ""
		ctxExported := false
		if len(stack) > 0 {
			receiver = stack[len(stack)-1].receiver
			traitName = stack[len(stack)-1].trait
			ctxExported = stack[len(stack)-1].exported
		}

		if m := rustUseRe.FindStringSubmatch(ln); m != nil {
			imports = append(imports, expandRustUse(m[1])...)
		}

		switch {
		case rustImplRe.MatchString(ln):
			header := ln
			for !strings.Contains(header, "{") && lineNo < len(lines) {
				header += " " + strings.TrimSpace(lines[lineNo])
				if len(header) > 400 {
					break
				}
			}
			recv, tr := rustImplReceiver(header)
			// Only a trait declared in this file lends its
			// visibility to impl methods. For a foreign trait
			// (Clone, Display, ...) the trait declaration —
			// wherever it lives — carries the API delta; the
			// impl signature is dictated by it.
			exp := tr != "" && traitDefined[tr] && traitExported[tr]
			stack = append(stack, rustCtx{receiver: recv, trait: tr, exported: exp, depth: depth + 1})
		default:
			if m := rustTypeRe.FindStringSubmatch(ln); m != nil {
				end := lineNo
				if strings.Contains(ln, "{") {
					end = rustBraceEnd(lines, lineNo)
				}
				add(Symbol{Name: m[4], Kind: SymType, Line: lineNo, EndLine: end,
					Exported: rustExported(m[1] != "", m[2])})
				if m[3] == "trait" && strings.Contains(ln, "{") {
					stack = append(stack, rustCtx{receiver: m[4], trait: m[4], exported: rustExported(m[1] != "", m[2]), depth: depth + 1})
				}
			} else if m := rustFnRe.FindStringSubmatch(ln); m != nil {
				header := joinRustHeader(lines, lineNo)
				end, _ := rustFnBodyEnd(lines, lineNo)
				kind := SymFunc
				recv := ""
				if receiver != "" {
					kind = SymMethod
					recv = receiver
				}
				add(Symbol{Name: m[3], Kind: kind, Line: lineNo, EndLine: end,
					Signature: rustSignature(header), Receiver: recv, Trait: traitName,
					Exported: rustExported(m[1] != "", m[2]) || (traitName != "" && ctxExported)})
			} else if m := rustAliasRe.FindStringSubmatch(ln); m != nil {
				add(Symbol{Name: m[3], Kind: SymType, Line: lineNo, EndLine: lineNo,
					Exported: rustExported(m[1] != "", m[2])})
			} else if m := rustConstRe.FindStringSubmatch(ln); m != nil {
				add(Symbol{Name: m[4], Kind: SymVar, Line: lineNo, EndLine: lineNo,
					Exported: rustExported(m[1] != "", m[2])})
			}
		}

		for _, ch := range ln {
			switch ch {
			case '{':
				depth++
			case '}':
				depth--
			}
		}
		if depth < 0 {
			depth = 0
		}
	}

	// References.
	refSeen := map[string]bool{}
	addRef := func(r Ref) {
		key := r.Name + "|" + r.Qualifier + "|" + itoa(r.Line)
		if r.IsCall {
			key += "|c"
		}
		if refSeen[key] {
			return
		}
		refSeen[key] = true
		refs = append(refs, r)
	}
	for i, ln := range lines {
		lineNo := i + 1
		claimed := map[int]bool{}
		for _, sp := range rustPathCall.FindAllStringSubmatchIndex(ln, -1) {
			full := ln[sp[2]:sp[3]]
			segs := strings.Split(full, "::")
			addRef(Ref{Name: segs[len(segs)-1], Qualifier: segs[len(segs)-2], Line: lineNo, IsCall: true})
			claimed[sp[2]] = true
		}
		for _, sp := range rustMethCall.FindAllStringSubmatchIndex(ln, -1) {
			addRef(Ref{Name: ln[sp[4]:sp[5]], Qualifier: ln[sp[2]:sp[3]], Line: lineNo, IsCall: true, Method: true})
			claimed[sp[4]] = true
		}
		for _, sp := range rustDotCall.FindAllStringSubmatchIndex(ln, -1) {
			if claimed[sp[2]] {
				continue
			}
			addRef(Ref{Name: ln[sp[2]:sp[3]], Line: lineNo, IsCall: true, Method: true})
			claimed[sp[2]] = true
		}
		for _, sp := range rustCallRe.FindAllStringSubmatchIndex(ln, -1) {
			name := ln[sp[2]:sp[3]]
			if rustKeywords[name] || claimed[sp[2]] {
				continue
			}
			if sp[2] > 0 && (ln[sp[2]-1] == '.' || ln[sp[2]-1] == ':') {
				continue
			}
			if sp[3] < len(ln) && ln[sp[3]] == '!' {
				continue // macro invocation
			}
			addRef(Ref{Name: name, Line: lineNo, IsCall: true})
		}
		for _, sp := range rustPathRef.FindAllStringSubmatchIndex(ln, -1) {
			if claimed[sp[4]] {
				continue
			}
			addRef(Ref{Name: ln[sp[4]:sp[5]], Qualifier: ln[sp[2]:sp[3]], Line: lineNo})
		}
		for _, sp := range rustStructLt.FindAllStringSubmatchIndex(ln, -1) {
			name := ln[sp[2]:sp[3]]
			if rustKeywords[name] {
				continue
			}
			addRef(Ref{Name: name, Line: lineNo})
		}
	}
	return symbols, refs, imports, pkg, inlineTests
}
