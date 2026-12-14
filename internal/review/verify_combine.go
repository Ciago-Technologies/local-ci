package review

import "fmt"

// Dual-framing verdict combination (v0.14.4).
//
// The verifier runs twice per finding: refute-framed (try to
// disprove) and confirm-framed (try to substantiate). Each
// rejection first passes the deterministic refutation check
// (refute_check.go): a rejection whose claimed
// counter-evidence is absent from the code is demoted to
// needs-validation with refutationUnsubstantiated set, so it
// can neither drop the finding alone nor veto a confirmation.
//
// Combination rules:
//   - both confirmed                       → confirmed
//   - both rejected (substantiated)        → rejected
//   - confirmed + unsubstantiated rejection → confirmed
//     (the only refutation was fabricated and deterministically
//     disproven; the confirm framing substantiated the claim
//     from evidence that already passed evidence validation.
//     Model-only findings remain capped at warning by the
//     judge, so this cannot manufacture a critical.)
//   - anything else (genuine split, any genuine
//     needs_validation, unsubstantiated rejection without a
//     confirmation)                       → needs-validation
//
// Rejection is therefore the hardest verdict to reach: it
// needs both framings to reject AND both stated reasons to
// survive the deterministic check. That asymmetry is
// deliberate — kit evidence (v0.14.3 quick re-run) showed a
// small verifier fabricating refutations for true findings,
// while a false confirmation is bounded by evidence
// validation upstream and the small-model severity cap
// downstream.

// framedVerdict is one framing's verdict after the refutation
// check.
type framedVerdict struct {
	verdict Verdict
	// refutationUnsubstantiated marks a rejection demoted by
	// the deterministic check; claim names the fabricated
	// counter-evidence.
	refutationUnsubstantiated bool
	claim                     string
}

// applyRefutationCheck demotes an unsubstantiated rejection
// to needs-validation, recording why.
func applyRefutationCheck(f Finding, v Verdict, fileContent string) framedVerdict {
	fv := framedVerdict{verdict: v}
	if v.Verdict != StateRejected {
		return fv
	}
	if ok, claim := refutationSubstantiated(f, v.Reason, fileContent); !ok {
		fv.refutationUnsubstantiated = true
		fv.claim = claim
		fv.verdict = Verdict{
			Verdict:     StateNeedsValidation,
			MissingFact: fmt.Sprintf("verifier refutation not substantiated: claimed %s not found in code", claim),
			Reason:      v.Reason,
		}
	}
	return fv
}

// combineFramedVerdicts merges the refute- and confirm-framed
// verdicts for one finding into the final verdict.
func combineFramedVerdicts(f Finding, refute, confirm Verdict, fileContent string) Verdict {
	r := applyRefutationCheck(f, refute, fileContent)
	c := applyRefutationCheck(f, confirm, fileContent)

	switch {
	case r.verdict.Verdict == StateConfirmed && c.verdict.Verdict == StateConfirmed:
		return Verdict{Verdict: StateConfirmed, Reason: c.verdict.Reason}
	case r.verdict.Verdict == StateRejected && c.verdict.Verdict == StateRejected:
		return Verdict{Verdict: StateRejected, Reason: r.verdict.Reason}
	case r.verdict.Verdict == StateConfirmed && c.refutationUnsubstantiated,
		c.verdict.Verdict == StateConfirmed && r.refutationUnsubstantiated:
		confirmed := r
		unsub := c
		if c.verdict.Verdict == StateConfirmed {
			confirmed, unsub = c, r
		}
		return Verdict{
			Verdict: StateConfirmed,
			Reason: fmt.Sprintf("%s (opposing refutation not substantiated: claimed %s not found in code)",
				confirmed.verdict.Reason, unsub.claim),
		}
	default:
		missing := ""
		for _, fv := range []framedVerdict{r, c} {
			if fv.verdict.MissingFact != "" {
				missing = fv.verdict.MissingFact
				break
			}
		}
		if missing == "" {
			missing = "verifier framings disagree (refute: " + r.verdict.Verdict + ", confirm: " + c.verdict.Verdict + ")"
		}
		return Verdict{Verdict: StateNeedsValidation, MissingFact: missing}
	}
}

// applyRefutationOverride applies the deterministic
// refutation check to a lone (legacy single-framing)
// rejection: an unsubstantiated rejection becomes
// needs-validation instead of silently dropping the finding.
func applyRefutationOverride(f Finding, v Verdict, fileContent string) Verdict {
	return applyRefutationCheck(f, v, fileContent).verdict
}
