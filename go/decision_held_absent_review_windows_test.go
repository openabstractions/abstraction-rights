package rights

import (
	"os"
	"path/filepath"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
)

// Under StateRequired an absent file is an outage on every decision and is
// never held; the file's creation decides the next call.
func TestReviewRequiredStateNeverHoldsAbsence(t *testing.T) {
	path := filepath.Join(personfolders.TempDir(t), "decisions.json")
	p, err := LoadDecisionPolicy(path, []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	p.StateRequired = true
	s := subject(t)
	for range 2 {
		if d := p.Decide(s, decisionAction, "content"); d.Outcome == wire.DecisionOutcomePermitted || d.Outcome == wire.DecisionOutcomeNotGranted {
			t.Fatalf("absent required state decided %v", d.Outcome)
		}
		if _, held := p.held.take(); held {
			t.Fatal("an absent required state was held")
		}
	}
	other, err := LoadDecisionPolicy(path, []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Close)
	if err := other.Set(s, decisionAction, "content", true); err != nil {
		t.Fatal(err)
	}
	if d := p.Decide(s, decisionAction, "content"); d.Outcome != wire.DecisionOutcomePermitted {
		t.Fatalf("decision after the file appeared: %v", d.Outcome)
	}
}

// A held absence ends when the file is created by a plain in-place write
// (no rename), as another program would.
func TestReviewHeldAbsenceEndsAtAPlainCreate(t *testing.T) {
	dir := personfolders.TempDir(t)
	path := filepath.Join(dir, "decisions.json")
	p, err := LoadDecisionPolicy(path, []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	s := subject(t)
	if d := p.Decide(s, decisionAction, "content"); d.Outcome != wire.DecisionOutcomeNotGranted {
		t.Fatalf("warm decision: %v", d.Outcome)
	}
	if _, held := p.held.take(); !held {
		t.Fatal("absence not held")
	}
	// Build granted bytes elsewhere, then create the held file in place.
	scratch := filepath.Join(personfolders.TempDir(t), "decisions.json")
	other, err := LoadDecisionPolicy(scratch, []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Close)
	if err := other.Set(s, decisionAction, "content", true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(scratch)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if d := p.Decide(s, decisionAction, "content"); d.Outcome != wire.DecisionOutcomePermitted {
		t.Fatalf("decision after a plain create: %v", d.Outcome)
	}
}
