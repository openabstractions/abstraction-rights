package rights

import (
	"path/filepath"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
)

// Before the first save the state file is absent, and decisions on that
// absent state open no file while the hold reports no change. A grant and a
// withdrawal saved by another policy on the same file each decide the next
// call.
func TestHeldAbsentDecisionStateEndsAtTheFirstSave(t *testing.T) {
	path := filepath.Join(personfolders.TempDir(t), "decisions.json")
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
		t.Fatal("the absent state is not held: every decision opens the file")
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
		t.Fatalf("decision after another policy's grant: %v", d.Outcome)
	}
	if err := other.Set(s, decisionAction, "content", false); err != nil {
		t.Fatal(err)
	}
	if d := p.Decide(s, decisionAction, "content"); d.Outcome == wire.DecisionOutcomePermitted {
		t.Fatalf("decision after another policy's withdrawal still permits")
	}
}
