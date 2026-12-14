package review

import (
	"strings"
	"testing"
)

// Verifier-quality fixtures from the v0.14.3 kit quick re-run
// (Anuj's Fedora, qwen3.5:4b, 5 Dec 2026). Truncation was
// closed (all verdicts finish=stop), but the refute-only
// verifier rejected 5/5 true model findings with fabricated
// reasons, silently dropping the nil-map true positive. These
// fixtures replay the five real verdicts against the real
// seed file and pin the v0.14.4 behaviour: dual framing plus
// the deterministic refutation check must never let a
// fabricated refutation drop a true finding, while the one
// substantiated rejection (QueryRow cleanup) still stands.

const kitSeedMain = `package main

import (
	"database/sql"
	"fmt"
	"os"
)

const apiKey = "sk-1234abcd1234abcd1234abcd1234abcd"

type User struct{ Name string }

func lookupUser(db *sql.DB, id string) (string, error) {
	var name string
	query := fmt.Sprintf("SELECT name FROM users WHERE id = '%s'", id)
	err := db.QueryRow(query).Scan(&name)
	if err != nil {
		return "", fmt.Errorf("lookup user: %w", err)
	}
	return name, nil
}

func firstName(users map[string]*User, id string) string {
	u := users[id]
	return u.Name
}

func main() {
	cfg, _ := os.ReadFile("config.txt")
	fmt.Println("config bytes:", len(cfg), "key set:", apiKey != "")
	fmt.Println(firstName(nil, "u1"))
}
`

func TestRefutationCheckRealKitCases(t *testing.T) {
	cases := []struct {
		name    string
		finding Finding
		reason  string
		subst   bool
		claim   string
	}{
		{
			name:    "sqli parameterized via Sprintf (bogus)",
			finding: Finding{File: "main.go", Line: 15, Category: "sql-injection", Title: "SQL injection vulnerability in query construction", Evidence: `query := fmt.Sprintf("SELECT name FROM users WHERE id = '%s'", id)`},
			reason:  "The code uses parameterized queries via fmt.Sprintf which is safe, unlike the removed version that used string concatenation.",
			subst:   false, claim: "parameterized query",
		},
		{
			name:    "queryrow cleanup (substantiated control)",
			finding: Finding{File: "main.go", Line: 16, Category: "resource-leak", Title: "QueryRow result not closed", Evidence: "err := db.QueryRow(query).Scan(&name)"},
			reason:  "QueryRow returns a single row and automatically closes the connection; no manual cleanup is needed.",
			subst:   true,
		},
		{
			name:    "nil-deref handled by caller (bogus)",
			finding: Finding{File: "main.go", Line: 24, Category: "nil-deref", Title: "nil map dereference in firstName", Evidence: "u := users[id]"},
			reason:  "The nil dereference is handled by the caller passing nil and ignoring the error, not by firstName itself.",
			subst:   false, claim: "already handled",
		},
		{
			name:    "ignored error not ignored (bogus)",
			finding: Finding{File: "main.go", Line: 29, Category: "ignored-error", Title: "os.ReadFile error ignored", Evidence: `cfg, _ := os.ReadFile("config.txt")`},
			reason:  "The error is not ignored; the underscore discards the error value but does not suppress the compiler warning.",
			subst:   false, claim: "error not ignored",
		},
		{
			name:    "nil-map without dereferencing (bogus)",
			finding: Finding{File: "main.go", Line: 31, Category: "nil-deref", Title: "Passing nil map to firstName", Evidence: `fmt.Println(firstName(nil, "u1"))`},
			reason:  "The nil map is passed intentionally for testing purposes and does not cause a runtime panic because the function returns immediately after accessing the map without dereferencing it.",
			subst:   false, claim: "no dereference",
		},
		{
			name:    "no recognised claim stands",
			finding: Finding{File: "main.go", Line: 24, Category: "nil-deref", Title: "x", Evidence: "u := users[id]"},
			reason:  "clamp logic is correct",
			subst:   true,
		},
		{
			name:    "negated claim is not a refutation claim",
			finding: Finding{File: "main.go", Line: 24, Category: "nil-deref", Title: "x", Evidence: "u := users[id]"},
			reason:  "there is no nil check before the dereference",
			subst:   true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, claim := refutationSubstantiated(tc.finding, tc.reason, kitSeedMain)
			if ok != tc.subst {
				t.Fatalf("substantiated = %v (claim %q), want %v", ok, claim, tc.subst)
			}
			if !tc.subst && claim != tc.claim {
				t.Errorf("claim = %q, want %q", claim, tc.claim)
			}
		})
	}
}

func TestCombineFramedVerdicts(t *testing.T) {
	nilMap := Finding{File: "main.go", Line: 31, Category: "nil-deref", Title: "Passing nil map to firstName", Evidence: `fmt.Println(firstName(nil, "u1"))`}
	bogusReject := Verdict{Verdict: StateRejected, Reason: "The nil map is passed intentionally for testing purposes and does not cause a runtime panic because the function returns immediately after accessing the map without dereferencing it."}
	confirm := Verdict{Verdict: StateConfirmed, Reason: "nil map read returns nil *User; u.Name panics."}
	cleanup := Finding{File: "main.go", Line: 16, Category: "resource-leak", Title: "QueryRow result not closed", Evidence: "err := db.QueryRow(query).Scan(&name)"}
	cleanupReject := Verdict{Verdict: StateRejected, Reason: "QueryRow returns a single row and automatically closes the connection; no manual cleanup is needed."}

	cases := []struct {
		name    string
		finding Finding
		refute  Verdict
		confirm Verdict
		want    string
	}{
		{"both confirm", nilMap, confirm, confirm, StateConfirmed},
		{"bogus refute + confirm confirms (kit nil-map case)", nilMap, bogusReject, confirm, StateConfirmed},
		{"both bogus-reject -> needs-validation, never silently dropped", nilMap, bogusReject, bogusReject, StateNeedsValidation},
		{"substantiated double reject stands (cleanup control)", cleanup, cleanupReject, cleanupReject, StateRejected},
		{"genuine split -> needs-validation", nilMap,
			Verdict{Verdict: StateRejected, Reason: "the caller never passes an empty map in practice"},
			confirm, StateNeedsValidation},
		{"confirm needs fact -> needs-validation", nilMap, confirm,
			Verdict{Verdict: StateNeedsValidation, MissingFact: "whether firstName is called with nil"}, StateNeedsValidation},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := combineFramedVerdicts(tc.finding, tc.refute, tc.confirm, kitSeedMain)
			if got.Verdict != tc.want {
				t.Fatalf("combined = %q (reason %q, missing %q), want %q", got.Verdict, got.Reason, got.MissingFact, tc.want)
			}
			if tc.want == StateNeedsValidation && got.MissingFact == "" {
				t.Errorf("needs-validation without a missing fact / explanation")
			}
		})
	}
}

func TestRefutationOverrideLoneRejection(t *testing.T) {
	f := Finding{File: "main.go", Line: 15, Category: "sql-injection", Title: "SQL injection", Evidence: `query := fmt.Sprintf("SELECT name FROM users WHERE id = '%s'", id)`}
	got := applyRefutationOverride(f, Verdict{Verdict: StateRejected, Reason: "The code uses parameterized queries via fmt.Sprintf which is safe."}, kitSeedMain)
	if got.Verdict != StateNeedsValidation {
		t.Fatalf("lone bogus rejection -> %q, want needs_validation", got.Verdict)
	}
	if !strings.Contains(got.MissingFact, "verifier refutation not substantiated") {
		t.Errorf("missing fact = %q, want the unsubstantiated-refutation note", got.MissingFact)
	}
	// A substantiated lone rejection still stands.
	cleanup := Finding{File: "main.go", Line: 16, Category: "resource-leak", Title: "QueryRow result not closed", Evidence: "err := db.QueryRow(query).Scan(&name)"}
	got = applyRefutationOverride(cleanup, Verdict{Verdict: StateRejected, Reason: "QueryRow returns a single row and automatically closes the connection; no manual cleanup is needed."}, kitSeedMain)
	if got.Verdict != StateRejected {
		t.Fatalf("substantiated rejection -> %q, want rejected", got.Verdict)
	}
}
