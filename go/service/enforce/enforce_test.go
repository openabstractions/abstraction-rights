package enforce

import (
	"errors"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

func TestSubjectFromPeerRequiresEvidence(t *testing.T) {
	if _, e := SubjectFromPeer(nil); e == nil {
		t.Fatal("no evidence accepted")
	}
}

func TestPermittedOrNotGranted(t *testing.T) {
	for _, outcome := range append(wire.DecisionOutcomeValues(), 0, 99) {
		want := outcome == wire.DecisionOutcomePermitted || outcome == wire.DecisionOutcomeNotGranted
		if PermittedOrNotGranted(outcome) != want {
			t.Errorf("%s: expected eligibility %t", outcome, want)
		}
	}
}

func TestEvaluatedDecisionOutcomeAndPublishedErrorField(t *testing.T) {
	for _, outcome := range wire.DecisionOutcomeValues() {
		evaluated := outcome == wire.DecisionOutcomePermitted || outcome == wire.DecisionOutcomeDenied || outcome == wire.DecisionOutcomeNotGranted || outcome == wire.DecisionOutcomeUnknownAction
		if Evaluated(outcome) != evaluated {
			t.Fatal("evaluated set differs from Decision contract", outcome)
		}
		// A variable string still initializes the published v0.5.0 field.
		word := outcome.String()
		refusal := &DecisionError{Outcome: word, PolicyRevision: "revision"}
		if refusal.DecisionOutcome() != outcome || !errors.Is(refusal, ErrNotPermitted) {
			t.Fatal("typed accessor changed refusal behavior", refusal)
		}
	}
	for _, word := range []string{"", "future", "Denied"} {
		refusal := &DecisionError{Outcome: word}
		if Evaluated(refusal.DecisionOutcome()) {
			t.Fatal("unknown word became evaluated", word)
		}
	}
	var absent *DecisionError
	if Evaluated(absent.DecisionOutcome()) || Evaluated(wire.DecisionOutcome(99)) {
		t.Fatal("absent or unknown decision became evaluated")
	}
}
