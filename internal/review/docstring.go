package review

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"unicode"
)

// Docstring generation (Phase 4): `@localci docstring` proposes
// doc comments for changed exported symbols that lack them, as
// evidence-checked one-click suggestions. Detection is
// deterministic (index symbols + content scan); the wording comes
// from the model when a Docstringer is available and from a
// name-derived template otherwise. A suggestion is only ever a
// proposal: it replaces the symbol's first line with
// "<doc comment>\n<original line>", so applying it can never
// change code, only add a comment above it.

// DocstringRequest is one doc-comment generation ask.
type DocstringRequest struct {
	Symbol    Symbol
	Language  string // "go" | "python" | "javascript" | "typescript"
	Signature string
	Body      string // symbol source (bounded)
}

// Docstringer is implemented by providers that can write doc
// comments.
type Docstringer interface {
	Docstring(ctx context.Context, req DocstringRequest) (string, error)
}

const docstringSystemPrompt = `You write a doc comment for one exported symbol. Be accurate and brief: describe what it does, its parameters and return value when the signature shows them, and any error behaviour visible in the body. Do not invent behaviour the code does not show.

Respond with ONLY a JSON object: {"doc":"the doc comment text, without comment markers, 1-3 sentences"}`

// Docstring asks the model for doc-comment text (no markers).
func (p *HTTPProvider) Docstring(ctx context.Context, req DocstringRequest) (string, error) {
	user := fmt.Sprintf("Language: %s\nSymbol: %s (%s)\nSignature: %s\n\nSource:\n%s",
		req.Language, req.Symbol.Name, req.Symbol.Kind, req.Signature, req.Body)
	content, err := p.chatJSON(ctx, docstringSystemPrompt+untrustedDataRule, p.maybeRedact(wrapUntrusted(user)), func(s string) error {
		var probe struct {
			Doc string `json:"doc"`
		}
		return json.Unmarshal([]byte(s), &probe)
	})
	if err != nil {
		return "", err
	}
	var out struct {
		Doc string `json:"doc"`
	}
	if err := json.Unmarshal([]byte(extractJSON(content)), &out); err != nil {
		return "", fmt.Errorf("parsing docstring JSON: %w", err)
	}
	return strings.TrimSpace(out.Doc), nil
}

// maxDocstringFindings bounds one docstring run.
const maxDocstringFindings = 10

// DocstringFindings returns suggestion findings for changed
// exported symbols without doc comments. doc may be nil
// (template wording). Findings are StateConfirmed: the
// *detection* is deterministic; the wording is a proposal the
// author accepts or edits.
func DocstringFindings(ctx context.Context, cs ChangeSet, ix *Index, doc Docstringer) []Finding {
	if ix == nil {
		return nil
	}
	var out []Finding
	for _, fd := range cs.Files {
		if len(out) >= maxDocstringFindings {
			break
		}
		lang := languageOf(fd.Path)
		if lang == "" {
			continue
		}
		content := fd.Content
		if content == "" {
			if c, ok := ix.Content(fd.Path); ok {
				content = c
			}
		}
		if content == "" {
			continue
		}
		lines := strings.Split(content, "\n")
		for _, s := range ix.ChangedSymbols(fd) {
			if len(out) >= maxDocstringFindings {
				break
			}
			if !s.Exported || s.Line < 1 || s.Line > len(lines) {
				continue
			}
			if hasDocComment(lines, s.Line, lang) {
				continue
			}
			firstLine := lines[s.Line-1]
			indent := firstLine[:len(firstLine)-len(strings.TrimLeft(firstLine, " \t"))]
			text, source, conf := "", "rule:docs/docstring", 0.9
			if doc != nil {
				body := symbolBody(lines, s)
				if t, err := doc.Docstring(ctx, DocstringRequest{
					Symbol: s, Language: lang, Signature: s.Signature, Body: body,
				}); err == nil && validDocText(t) {
					text, source, conf = t, "model", 0.7
				}
			}
			if text == "" {
				text = templateDoc(s, lang)
			}
			comment := renderDocComment(text, lang, s.Name, indent)
			f := Finding{
				File:       fd.Path,
				Line:       s.Line,
				Severity:   SeverityInfo,
				Confidence: conf,
				Category:   "docs/docstring",
				Title:      fmt.Sprintf("Missing doc comment on exported %s %s", s.Kind, s.Name),
				Evidence:   strings.TrimSpace(firstLine),
				Suggestion: comment + "\n" + firstLine,
				Source:     source,
				State:      StateConfirmed,
				Symbol:     s.Name,
			}
			// Evidence guard: the suggestion anchors on the
			// symbol's current first line.
			if fd.LineText(s.Line) == firstLine {
				f.SuggestionReady = true
			}
			f.ComputeID()
			out = append(out, f)
		}
	}
	return out
}

// languageOf maps a path to a docstring-supported language.
func languageOf(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".go":
		return "go"
	case ".py":
		return "python"
	case ".js", ".jsx", ".mjs", ".cjs":
		return "javascript"
	case ".ts", ".tsx":
		return "typescript"
	}
	return ""
}

// hasDocComment reports whether the symbol at 1-based line
// already carries a doc comment.
func hasDocComment(lines []string, line int, lang string) bool {
	if lang == "python" {
		// Docstring is the first statement inside the body.
		for i := line; i < len(lines) && i < line+3; i++ {
			t := strings.TrimSpace(lines[i])
			if t == "" {
				continue
			}
			return strings.HasPrefix(t, `"""`) || strings.HasPrefix(t, "'''")
		}
		return false
	}
	// Go / JS / TS: doc comment sits directly above (allowing a
	// block-comment closer or line comment on the previous line).
	if line < 2 {
		return false
	}
	prev := strings.TrimSpace(lines[line-2])
	if strings.HasPrefix(prev, "//") || strings.HasSuffix(prev, "*/") {
		return true
	}
	// Decorators/attributes between doc and symbol (rare in Go).
	return false
}

// symbolBody returns the symbol's source lines (bounded).
func symbolBody(lines []string, s Symbol) string {
	start := s.Line - 1
	end := s.EndLine
	if end <= start || end > len(lines) {
		end = start + 20
		if end > len(lines) {
			end = len(lines)
		}
	}
	if end-start > 60 {
		end = start + 60
	}
	body := strings.Join(lines[start:end], "\n")
	if len(body) > 4000 {
		body = body[:4000]
	}
	return body
}

// validDocText sanity-checks model doc text: bounded, no code
// fences, no comment markers smuggled in (markers are added by
// renderDocComment; a model emitting its own could break out of
// the comment and inject code via the suggestion).
func validDocText(t string) bool {
	t = strings.TrimSpace(t)
	if t == "" || len(t) > 600 {
		return false
	}
	if strings.Contains(t, "```") || strings.Contains(t, "*/") || strings.Contains(t, `"""`) {
		return false
	}
	for _, ln := range strings.Split(t, "\n") {
		lt := strings.TrimSpace(ln)
		if strings.HasPrefix(lt, "//") || strings.HasPrefix(lt, "/*") {
			return false
		}
	}
	return true
}

// renderDocComment formats doc text as a language comment at the
// symbol's indentation. Go doc comments must start with the
// symbol name; the renderer enforces that.
func renderDocComment(text, lang, name, indent string) string {
	text = strings.Join(strings.Fields(text), " ")
	switch lang {
	case "go":
		if !strings.HasPrefix(text, name+" ") && text != name {
			text = name + " " + lowerFirst(text)
		}
		return indent + "// " + text
	case "python":
		return indent + `"""` + text + `"""`
	default: // javascript / typescript
		return indent + "/** " + text + " */"
	}
}

func lowerFirst(s string) string {
	r := []rune(s)
	if len(r) == 0 {
		return s
	}
	r[0] = unicode.ToLower(r[0])
	return string(r)
}

// templateDoc derives a starting-point doc sentence from the
// symbol name (camelCase / snake_case split). It is deliberately
// plain: a proposal the author edits, never presented as
// authoritative.
func templateDoc(s Symbol, lang string) string {
	words := splitNameWords(s.Name)
	if len(words) == 0 {
		return s.Name + " is defined here."
	}
	rest := strings.Join(words, " ")
	switch {
	case len(words) >= 2:
		return s.Name + " " + rest + "."
	case s.Package != "":
		return s.Name + " is a " + s.Kind + " in package " + s.Package + "."
	default:
		return s.Name + " is a " + s.Kind + "."
	}
}

// splitNameWords splits CamelCase and snake_case identifiers
// into lowercase words.
func splitNameWords(name string) []string {
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	runes := []rune(name)
	for i, r := range runes {
		switch {
		case r == '_' || r == '-':
			flush()
		case unicode.IsUpper(r):
			// Boundary before an uppercase that starts a new
			// word (previous is lower/digit, or next is lower
			// and current run is an acronym tail like "HTTPServer").
			if len(cur) > 0 {
				prev := runes[i-1]
				nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
				if unicode.IsLower(prev) || unicode.IsDigit(prev) || nextLower {
					flush()
				}
			}
			cur = append(cur, r)
		default:
			cur = append(cur, r)
		}
	}
	flush()
	return words
}
