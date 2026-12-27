package review

import (
	"regexp"
	"strings"
)

// Markdown injection guards. Model output and repo-controlled
// strings (titles, categories, summaries, file paths, check
// details) are rendered into PR/MR comments. Without
// sanitisation a finding title could embed an HTML comment
// (forging LocalCI's own state/finding markers), an @mention
// (spamming users/teams), or newlines that break out of a table
// cell / heading into arbitrary markdown.

var (
	htmlCommentRe = regexp.MustCompile(`(?s)<!--.*?-->`)
	// Unterminated comment opener: strip from <!-- to end.
	htmlCommentOpenRe = regexp.MustCompile(`(?s)<!--.*`)
	mentionRe         = regexp.MustCompile(`@([A-Za-z0-9][A-Za-z0-9-]*(?:/[A-Za-z0-9][A-Za-z0-9-]*)?)`)
)

// stripHTMLComments removes HTML comments (terminated or not).
func stripHTMLComments(s string) string {
	s = htmlCommentRe.ReplaceAllString(s, "")
	return htmlCommentOpenRe.ReplaceAllString(s, "")
}

// neutraliseMentions breaks @user / @org/team mentions with a
// zero-width space so rendering never notifies anyone.
func neutraliseMentions(s string) string {
	return mentionRe.ReplaceAllString(s, "@\u200b$1")
}

// sanitizeMarkdownInline makes a model/repo string safe for a
// single-line markdown context (heading, table cell, list item):
// HTML comments stripped, mentions neutralised, newlines and
// control characters collapsed to spaces, table pipes escaped.
func sanitizeMarkdownInline(s string) string {
	s = stripHTMLComments(s)
	s = neutraliseMentions(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f:
			// drop control characters
		case r == '|':
			b.WriteString("\\|")
		default:
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

// sanitizeMarkdownBlock makes a string safe for a multi-line
// markdown context: HTML comments stripped and mentions
// neutralised, line structure preserved.
func sanitizeMarkdownBlock(s string) string {
	return neutraliseMentions(stripHTMLComments(s))
}

// dynamicFence returns a code fence longer than any backtick
// run in content, so evidence containing ``` cannot break out
// of its fence into live markdown (markers, mentions, links).
func dynamicFence(content string) string {
	longest, run := 0, 0
	for _, r := range content {
		if r == '`' {
			run++
			if run > longest {
				longest = run
			}
		} else {
			run = 0
		}
	}
	n := longest + 1
	if n < 3 {
		n = 3
	}
	return strings.Repeat("`", n)
}

// sanitizeMarkerID keeps only marker-safe characters for IDs
// embedded in HTML-comment markers.
func sanitizeMarkerID(id string) string {
	var b strings.Builder
	for _, r := range id {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == ':' {
			b.WriteRune(r)
		}
	}
	return b.String()
}
