package review

import (
	"regexp"
	"strings"
)

// Deterministic refutation check (v0.14.4).
//
// Kit evidence (v0.14.3 quick re-run, 5 Dec 2026): the 4B
// verifier rejected 5/5 true model findings, every rejection
// citing counter-evidence that does not exist in the code:
//
//   - SQLi: "uses parameterized queries via fmt.Sprintf"
//     (the query is built with %s interpolation; no placeholder)
//   - nil-deref: "handled by the caller passing nil"
//     (no nil check, no ok-check anywhere near the lookup)
//   - ignored error: "the error is not ignored; the underscore
//     discards the error value" (the blank assignment IS the
//     ignoring)
//   - nil-map call: "returns immediately ... without
//     dereferencing it" (firstName returns u.Name — a deref)
//
// A rejection whose stated reason claims a guard/check exists
// can be checked deterministically against the file. When the
// claimed counter-evidence is absent, the rejection is not
// substantiated and must not silently drop the finding: the
// pipeline overrides it to needs-validation (visible,
// non-gating) — or, when the confirm framing independently
// confirms, to confirmed (see combineFramedVerdicts).
//
// Scope is deliberately tight: this is a floor under
// fabricated refutations, not a general reason-parser. Only
// the claim shapes below are recognised; a rejection whose
// reason makes none of these claims stands untouched, and a
// claim whose artefact IS present stands too (the QueryRow
// cleanup rejection in the same run — "automatically closes"
// — is substantiated by the .Scan( call and correctly
// rejected a bogus cleanup finding).

// refutationClaim is one recognised counter-evidence claim in
// a rejection reason.
type refutationClaim struct {
	// name identifies the claim in notes and tests.
	name string
	// phrases are lowercase substrings that assert the claim.
	phrases []string
	// substantiated reports whether the claimed artefact is
	// present in the code.
	substantiated func(f Finding, fileContent, window string) bool
}

var (
	// A SQL placeholder inside a string literal: ? or $n.
	// fmt.Sprintf %s interpolation must NOT count.
	sqlPlaceholderRe = regexp.MustCompile("[\"'`][^\"'`]*(\\?|\\$[0-9]+)[^\"'`]*[\"'`]")
	prepareRe        = regexp.MustCompile(`\.Prepare\s*\(`)
	nilCompareRe     = regexp.MustCompile(`\b\w+\s*(==|!=)\s*nil\b|\bnil\s*(==|!=)\s*\w+\b`)
	okCheckRe        = regexp.MustCompile(`,\s*ok\s*:?=`)
	errCheckRe       = regexp.MustCompile(`\bif\s+err\s*!=\s*nil\b`)
	lenCheckRe       = regexp.MustCompile(`\blen\s*\(`)
	zeroCompareRe    = regexp.MustCompile(`\b\w+\s*(==|!=)\s*0\b|\b0\s*(==|!=)\s*\w+\b`)
	validationCallRe = regexp.MustCompile(`(?i)\b(valid\w*|sanit\w*|escap\w*|verif\w*)\s*\(`)
	blankAssignRe    = regexp.MustCompile(`,\s*_\s*:?=`)
	mapIndexAssignRe = regexp.MustCompile(`\b(\w+)\s*:?=\s*\w+\s*\[[^\]]+\]`)
	queryRowScanRe   = regexp.MustCompile(`QueryRow\s*\([^)]*\)\s*\.Scan\s*\(`)
)

// guardArtefactPresent reports whether any concrete guard
// artefact (nil comparison, ok-check, error check, length
// check) exists in the window around the finding.
func guardArtefactPresent(window string) bool {
	return nilCompareRe.MatchString(window) ||
		okCheckRe.MatchString(window) ||
		errCheckRe.MatchString(window) ||
		lenCheckRe.MatchString(window)
}

// unguardedMapDeref reports whether the file dereferences a
// map-index result without an intervening nil check on that
// variable (the firstName shape: u := users[id]; return u.Name).
func unguardedMapDeref(fileContent string) bool {
	for _, m := range mapIndexAssignRe.FindAllStringSubmatchIndex(fileContent, -1) {
		v := fileContent[m[2]:m[3]]
		rest := fileContent[m[1]:]
		deref := regexp.MustCompile(`\b` + regexp.QuoteMeta(v) + `\s*\.\w+`).FindStringIndex(rest)
		if deref == nil {
			continue
		}
		guard := regexp.MustCompile(`\b` + regexp.QuoteMeta(v) + `\s*(==|!=)\s*nil\b`).FindStringIndex(rest)
		if guard == nil || guard[0] > deref[0] {
			return true
		}
	}
	return false
}

// nilGuardForMapDeref reports whether the window guards a
// map-index result: a nil comparison on the assigned variable,
// or an ok-check on the lookup itself. A nil comparison on an
// unrelated variable (the `if err != nil` in the neighbouring
// function) does not guard the dereference and must not
// substantiate a "handled" claim. When the window contains no
// map-index assignment, any nil comparison counts (pointer
// findings without a map lookup in view).
func nilGuardForMapDeref(window string) bool {
	vars := mapIndexAssignRe.FindAllStringSubmatch(window, -1)
	if len(vars) == 0 {
		return nilCompareRe.MatchString(window) || okCheckRe.MatchString(window)
	}
	for _, m := range vars {
		v := regexp.QuoteMeta(m[1])
		if regexp.MustCompile(`\b` + v + `\s*(==|!=)\s*nil\b`).MatchString(window) {
			return true
		}
		if regexp.MustCompile(`\b` + v + `\s*,\s*ok\s*:?=`).MatchString(window) {
			return true
		}
	}
	return false
}

var refutationClaims = []refutationClaim{
	{
		name:    "parameterized query",
		phrases: []string{"parameterized", "parameterised", "prepared statement", "placeholder", "bound parameter"},
		substantiated: func(f Finding, fileContent, window string) bool {
			return sqlPlaceholderRe.MatchString(fileContent) || prepareRe.MatchString(fileContent)
		},
	},
	{
		name:    "automatic cleanup",
		phrases: []string{"automatically closes", "automatically close", "no manual cleanup", "no cleanup needed", "closes the connection", "closes the rows"},
		substantiated: func(f Finding, fileContent, window string) bool {
			// QueryRow(...).Scan(...) closes the rows itself;
			// a bare Query (no Scan) would need rows.Close().
			return queryRowScanRe.MatchString(fileContent)
		},
	},
	{
		name:    "no dereference",
		phrases: []string{"without dereferencing", "does not dereference", "no dereference", "never dereferences", "returns immediately"},
		substantiated: func(f Finding, fileContent, window string) bool {
			return !unguardedMapDeref(fileContent)
		},
	},
	{
		name:    "error not ignored",
		phrases: []string{"not ignored", "error is handled", "error handled", "is checked"},
		substantiated: func(f Finding, fileContent, window string) bool {
			// A blank-identifier assignment at the finding
			// line contradicts "not ignored" outright.
			if blankAssignRe.MatchString(window) {
				return false
			}
			return errCheckRe.MatchString(window)
		},
	},
	{
		name:    "nil check",
		phrases: []string{"nil check", "nil guard", "checked for nil", "checks for nil", "guards against nil", "guarded against nil"},
		substantiated: func(f Finding, fileContent, window string) bool {
			return nilGuardForMapDeref(window)
		},
	},
	{
		name:    "validation",
		phrases: []string{"validated", "sanitized", "sanitised", "escaped", "validation"},
		substantiated: func(f Finding, fileContent, window string) bool {
			return validationCallRe.MatchString(window) || sqlPlaceholderRe.MatchString(fileContent)
		},
	},
	{
		// Generic "already handled / guarded / checked" claims
		// are substantiated only by a guard artefact that
		// addresses the finding's own mechanism: an unrelated
		// `if err != nil` seven lines away does not guard a
		// map dereference (the kit's "handled by the caller"
		// rejection leaned on exactly that confusion).
		name:    "already handled",
		phrases: []string{"already handled", "is handled", "handled by", "guarded", "has a guard", "guard exists", "check exists", "is checked", "bounds check", "length check"},
		substantiated: func(f Finding, fileContent, window string) bool {
			cat := strings.ToLower(f.Category + " " + f.Title)
			switch {
			case strings.Contains(cat, "nil") || strings.Contains(cat, "deref") || strings.Contains(cat, "map"):
				return nilGuardForMapDeref(window)
			case strings.Contains(cat, "error"):
				return errCheckRe.MatchString(window) && !blankAssignRe.MatchString(window)
			case strings.Contains(cat, "division") || strings.Contains(cat, "divide") || strings.Contains(cat, "zero"):
				return lenCheckRe.MatchString(window) || zeroCompareRe.MatchString(window)
			default:
				return guardArtefactPresent(window)
			}
		},
	},
}

// refutationSubstantiated checks a rejection reason's claimed
// counter-evidence against the code. It returns
// (true, "") when the rejection stands — either the reason
// makes no recognised claim, or every recognised claim's
// artefact is present. It returns (false, claimName) when a
// recognised claim's artefact is absent: the refutation is
// fabricated and the rejection must be overridden.
//
// Negated claims ("no nil check exists") assert absence, not
// presence, and are skipped — they agree with the finding,
// not against it.
func refutationSubstantiated(f Finding, reason, fileContent string) (bool, string) {
	lower := strings.ToLower(reason)
	window := contextAround(fileContent, f.Line, 25)
	for _, claim := range refutationClaims {
		for _, phrase := range claim.phrases {
			idx := strings.Index(lower, phrase)
			if idx < 0 {
				continue
			}
			if claimNegated(lower, idx) {
				continue
			}
			if !claim.substantiated(f, fileContent, window) {
				return false, claim.name
			}
		}
	}
	return true, ""
}

// claimNegated reports whether the phrase occurrence at idx
// is negated by a nearby "no ", "not ", "without " or
// "missing " in the preceding words.
func claimNegated(lower string, idx int) bool {
	start := idx - 24
	if start < 0 {
		start = 0
	}
	before := lower[start:idx]
	for _, neg := range []string{"no ", "not ", "without ", "missing ", "lacks ", "lack of "} {
		if strings.Contains(before, neg) {
			return true
		}
	}
	return false
}
