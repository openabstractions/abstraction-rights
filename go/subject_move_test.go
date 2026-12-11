package rights

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// The move revokes the old copy's answering right, so no image at its
// path inherits it. A permanent Block replaces the installed copy's
// permit; a temporary Block leaves a permanent permit in place; an expired
// Block moves nowhere.
func TestMoveSubjectRulesRevokesAnsweringAndMovesLiveBlocks(t *testing.T) {
	const read, write, list, open = "example.service/read", "example.service/write", "example.service/list", "example.service/open"
	p, err := LoadDecisionPolicy(filepath.Join(t.TempDir(), "decisions.json"), []string{read, write, list, open, MetaAnswerAction})
	if err != nil {
		t.Fatal(err)
	}
	actor := p.native
	if err := p.ConfigureDefaults(actor.Account, nil, nil); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	from := wire.Subject{Account: actor.Account, Program: filepath.Join(dir, "old.exe")}
	to := wire.Subject{Account: actor.Account, Program: filepath.Join(dir, "installed", "new.exe")}
	for _, r := range []struct {
		s              wire.Subject
		action, target string
		permit         bool
	}{
		{from, read, "*", true},
		{from, write, "*", false},
		{from, list, "*", false},
		{from, open, "*", false},
		{from, MetaAnswerAction, MetaScopeApps, true},
		{to, write, "*", true},
		{to, list, "*", true},
		{to, open, "*", true},
	} {
		if err := p.Set(r.s, r.action, r.target, r.permit); err != nil {
			t.Fatal(err)
		}
	}
	now := p.now().UTC()
	expires := map[string]string{list: now.Add(time.Hour).Format(StampFormat), open: now.Add(-time.Hour).Format(StampFormat)}
	if err := p.change(func(data []byte) ([]byte, error) {
		f, err := p.decodeDecision(data)
		if err != nil {
			return nil, err
		}
		for i, r := range f.Rules {
			if r.Subject.Program == from.Program && !r.Permit {
				f.Rules[i].Expires = expires[r.Action]
			}
		}
		return json.Marshal(f)
	}); err != nil {
		t.Fatal(err)
	}
	moved, err := p.MoveSubjectRules(t.Context(), from, to, RuleEdit{By: actor, Why: "moved"}, func() error { return nil })
	if err != nil || moved.Moved != 2 || moved.Revoked != 1 || moved.Dropped != 3 {
		t.Fatalf("move: %+v %v", moved, err)
	}
	for action, want := range map[string]wire.DecisionOutcome{
		read: wire.DecisionOutcomePermitted, write: wire.DecisionOutcomeDenied,
		list: wire.DecisionOutcomePermitted, open: wire.DecisionOutcomePermitted,
	} {
		if got := p.Decide(to, action, "*").Outcome; got != want {
			t.Fatalf("%s decides %s, want %s", action, got, want)
		}
	}
	if r := p.ReadRule(to, list, "*"); r.Record == nil || r.Record.Expires != "" || !r.Record.Rule.Permit {
		t.Fatalf("the permanent permit was lost: %+v", r)
	}
	if r := p.ReadRule(from, MetaAnswerAction, MetaScopeApps); r.Outcome != wire.RuleReadOutcomeUnknown {
		t.Fatalf("the old copy kept its answering right: %+v", r)
	}
	if r := p.ReadRule(to, MetaAnswerAction, MetaScopeApps); r.Outcome != wire.RuleReadOutcomeUnknown {
		t.Fatalf("the answering right moved: %+v", r)
	}
}
