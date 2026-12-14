package review

import (
	"context"
	"strings"
	"testing"
)

type fakeDocstringer struct{ text string }

func (f fakeDocstringer) Docstring(ctx context.Context, req DocstringRequest) (string, error) {
	return f.text, nil
}

func docstringFixture(t *testing.T) (ChangeSet, *Index) {
	t.Helper()
	files := map[string]string{
		"api.go": `package api

// Documented already has a doc comment.
func Documented() {}

func GreetUser(name string) string {
	return "hi " + name
}

func helper() {}
`,
		"util.py": `def compute_total(prices):
    return sum(prices)


def documented(x):
    """Already documented."""
    return x
`,
	}
	ix := BuildIndexFromContents(files, DefaultConfig())
	cs := ChangeSet{Files: []FileDiff{
		{Path: "api.go", Content: files["api.go"], AddedLines: []AddedLine{{Line: 6, Text: "func GreetUser(name string) string {"}, {Line: 7, Text: "\treturn \"hi \" + name"}}},
		{Path: "util.py", Content: files["util.py"], AddedLines: []AddedLine{{Line: 1, Text: "def compute_total(prices):"}}},
	}}
	return cs, ix
}

func TestDocstringFindingsTemplate(t *testing.T) {
	cs, ix := docstringFixture(t)
	got := DocstringFindings(context.Background(), cs, ix, nil)
	if len(got) != 2 {
		t.Fatalf("want 2 docstring findings, got %d: %+v", len(got), got)
	}
	bySymbol := map[string]Finding{}
	for _, f := range got {
		bySymbol[f.Symbol] = f
		if !f.SuggestionReady {
			t.Errorf("%s: suggestion should be evidence-ready", f.Symbol)
		}
		if f.State != StateConfirmed || f.Severity != SeverityInfo {
			t.Errorf("%s: unexpected state/severity %s/%s", f.Symbol, f.State, f.Severity)
		}
	}
	greet, ok := bySymbol["GreetUser"]
	if !ok {
		t.Fatalf("GreetUser missing: %v", bySymbol)
	}
	if !strings.HasPrefix(greet.Suggestion, "// GreetUser greet user.\nfunc GreetUser") {
		t.Errorf("unexpected Go suggestion: %q", greet.Suggestion)
	}
	py, ok := bySymbol["compute_total"]
	if !ok {
		t.Fatalf("compute_total missing: %v", bySymbol)
	}
	if !strings.Contains(py.Suggestion, `"""compute_total compute total."""`) {
		t.Errorf("unexpected Python suggestion: %q", py.Suggestion)
	}
}

func TestDocstringFindingsModel(t *testing.T) {
	cs, ix := docstringFixture(t)
	got := DocstringFindings(context.Background(), cs, ix, fakeDocstringer{text: "Returns a greeting for the named user."})
	for _, f := range got {
		if f.Symbol == "GreetUser" {
			if !strings.HasPrefix(f.Suggestion, "// GreetUser returns a greeting") {
				t.Errorf("model doc not name-prefixed: %q", f.Suggestion)
			}
			if f.Source != "model" {
				t.Errorf("source = %q, want model", f.Source)
			}
			return
		}
	}
	t.Fatal("GreetUser finding missing")
}

func TestDocstringModelBreakoutRejected(t *testing.T) {
	cs, ix := docstringFixture(t)
	// A model trying to break out of the comment (*/ + code)
	// must fall back to the template.
	got := DocstringFindings(context.Background(), cs, ix, fakeDocstringer{text: "*/\nfunc Evil() {}"})
	for _, f := range got {
		if strings.Contains(f.Suggestion, "Evil") {
			t.Fatalf("breakout text leaked into suggestion: %q", f.Suggestion)
		}
	}
}

func TestHasDocComment(t *testing.T) {
	goLines := []string{"package a", "", "// Foo does things.", "func Foo() {}", "", "func Bar() {}"}
	if !hasDocComment(goLines, 4, "go") {
		t.Error("Foo should count as documented")
	}
	if hasDocComment(goLines, 6, "go") {
		t.Error("Bar should count as undocumented")
	}
	pyLines := []string{"def f():", `    """Doc."""`, "    pass", "", "def g():", "    pass"}
	if !hasDocComment(pyLines, 1, "python") {
		t.Error("f should count as documented")
	}
	if hasDocComment(pyLines, 5, "python") {
		t.Error("g should count as undocumented")
	}
}

func TestSplitNameWords(t *testing.T) {
	cases := map[string][]string{
		"GreetUser":     {"greet", "user"},
		"HTTPServer":    {"http", "server"},
		"computeTotal":  {"compute", "total"},
		"compute_total": {"compute", "total"},
		"ID":            {"id"},
	}
	for in, want := range cases {
		got := splitNameWords(in)
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("splitNameWords(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestParseIssueRefs(t *testing.T) {
	refs := ParseIssueRefs(
		"Fixes #45 and relates to group/proj#12",
		"see https://gitlab.com/group/proj/-/issues/99 for context; also #45 again",
		"no refs here",
	)
	if len(refs) != 3 {
		t.Fatalf("want 3 refs, got %v", refs)
	}
	if refs[0].IID != 45 || refs[0].Project != "" {
		t.Errorf("ref0 = %+v", refs[0])
	}
	if refs[1].Project != "group/proj" || refs[1].IID != 12 {
		t.Errorf("ref1 = %+v", refs[1])
	}
	if refs[2].IID != 99 || refs[2].Project != "group/proj" {
		t.Errorf("ref2 = %+v", refs[2])
	}
}

func TestLinkedIssuesContextRedacts(t *testing.T) {
	ctx := LinkedIssuesContext([]LinkedIssue{{
		IID: 5, Title: "Bug", State: "opened",
		Body: "token is glpat-1234567890abcdefghij please fix",
	}})
	// Body was redacted at fetch time; context rendering must
	// at least frame it as quoted requirements.
	if !strings.Contains(ctx, "quoted requirements") {
		t.Errorf("context missing framing: %q", ctx)
	}
	redacted := boundText(RedactSecrets("token is glpat-1234567890abcdefghij please fix"), maxIssueBody)
	if strings.Contains(redacted, "glpat-1234567890abcdefghij") {
		t.Errorf("secret not redacted: %q", redacted)
	}
}
