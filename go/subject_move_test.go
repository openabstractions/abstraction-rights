package rights

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// The answering right moves with the other rules; the old path keeps none.
// A permanent Block replaces the installed copy's
// permit; a temporary Block leaves a permanent permit in place; an expired
// Block moves nowhere.
func TestMoveSubjectRulesMovesAnsweringAndLiveBlocks(t *testing.T) {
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
	if err != nil || moved.Moved != 3 || moved.Revoked != 0 || moved.Dropped != 3 {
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
	if r := p.ReadRule(to, MetaAnswerAction, MetaScopeApps); r.Outcome != wire.RuleReadOutcomeFound || !r.Record.Rule.Permit {
		t.Fatalf("the answering right did not move: %+v", r)
	}
}

// moveAnswererFixture is a policy whose old copy holds the answering right
// and answered one app's question.
func moveAnswererFixture(t *testing.T) (p *DecisionPolicy, from, to, app wire.Subject) {
	t.Helper()
	const read = "example.service/read"
	p, err := LoadDecisionPolicy(filepath.Join(t.TempDir(), "decisions.json"), []string{read, MetaAnswerAction})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ConfigureDefaults(p.native.Account, nil, nil); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	from = wire.Subject{Account: p.native.Account, Program: filepath.Join(dir, "old.exe")}
	to = wire.Subject{Account: p.native.Account, Program: filepath.Join(dir, "installed", "new.exe")}
	app = wire.Subject{Account: p.native.Account, Program: filepath.Join(dir, "app.exe")}
	if err := p.Set(from, MetaAnswerAction, MetaScopeApps, true); err != nil {
		t.Fatal(err)
	}
	if edit, err := p.ChangeRuleUnder(from, app, read, "*", true, "answered for the person", func() error { return nil }); err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("answer: %+v %v", edit, err)
	}
	return p, from, to, app
}

// The answering right moves with its holder's rules, the rules it set name
// the new holder, and the person's revoke with its grants removes them.
func TestMoveCarriesAnsweringRightAndItsGrants(t *testing.T) {
	p, from, to, app := moveAnswererFixture(t)
	moved, err := p.MoveSubjectRules(t.Context(), from, to, RuleEdit{By: p.native, Why: "moved"}, func() error { return nil })
	if err != nil || moved.Revoked != 0 || moved.Setters != 1 {
		t.Fatalf("move: %+v %v", moved, err)
	}
	if r := p.ReadRule(to, MetaAnswerAction, MetaScopeApps); r.Outcome != wire.RuleReadOutcomeFound {
		t.Fatalf("answering right: %+v", r)
	}
	r := p.ReadRule(app, "example.service/read", "*")
	if r.Record == nil || !r.Record.Rule.Permit || r.Record.SetBy.Program != identity.NormalizeSubjectProgram(to.Program) {
		t.Fatalf("answered rule: %+v", r.Record)
	}
	snap, err := p.OperatorSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if edit, err := p.StopAnswerer(snap.Revision, to, true, func() error { return nil }); err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("stop: %+v %v", edit, err)
	}
	if r := p.ReadRule(app, "example.service/read", "*"); r.Outcome != wire.RuleReadOutcomeUnknown {
		t.Fatalf("the revoke with grants kept the answer: %+v", r)
	}
}

// A destination that may not hold an answering right loses it; nothing is
// copied and the old path keeps none.
func TestMoveDropsAnsweringRightForRefusedHolder(t *testing.T) {
	p, from, to, app := moveAnswererFixture(t)
	p.MetaHolder = func(s wire.Subject) error {
		if s.Program == identity.NormalizeSubjectProgram(to.Program) {
			return ErrMetaHolder
		}
		return nil
	}
	moved, err := p.MoveSubjectRules(t.Context(), from, to, RuleEdit{By: p.native, Why: "moved"}, func() error { return nil })
	if err != nil || moved.Revoked != 1 || moved.Setters != 0 {
		t.Fatalf("move: %+v %v", moved, err)
	}
	for _, s := range []wire.Subject{from, to} {
		if r := p.ReadRule(s, MetaAnswerAction, MetaScopeApps); r.Outcome != wire.RuleReadOutcomeUnknown {
			t.Fatalf("%s holds an answering right: %+v", s.Program, r)
		}
	}
	if r := p.ReadRule(app, "example.service/read", "*"); r.Record == nil || r.Record.SetBy.Program == identity.NormalizeSubjectProgram(to.Program) {
		t.Fatalf("answered rule: %+v", r.Record)
	}
}

// A typed rule the moving answerer set names the new holder after the move.
func TestMoveRewritesTypedRulesTheAnswererSet(t *testing.T) {
	p, app := testSelectorPolicy(t)
	if err := p.RegisterAction(MetaAnswerAction); err != nil {
		t.Fatal(err)
	}
	if err := p.ConfigureDefaults(p.native.Account, nil, nil); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	from := wire.Subject{Account: p.native.Account, Program: filepath.Join(dir, "old.exe")}
	to := wire.Subject{Account: p.native.Account, Program: filepath.Join(dir, "installed", "new.exe")}
	if err := p.Set(from, MetaAnswerAction, MetaScopeApps, true); err != nil {
		t.Fatal(err)
	}
	typed, err := p.SetSelectorRuleContext(t.Context(), selectorRevision(t, p), wire.SelectorRule{Subject: app, Selection: testSelection(selectorUse, "typed"), Permit: true},
		RuleEdit{By: from, Why: "answered for the person"}, func() error { return nil })
	if err != nil || typed.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(typed, err)
	}
	moved, err := p.MoveSubjectRules(t.Context(), from, to, RuleEdit{By: p.native, Why: "moved"}, func() error { return nil })
	if err != nil || moved.Setters != 1 {
		t.Fatalf("move: %+v %v", moved, err)
	}
	for _, r := range mustDecode(t, p).SelectorRules {
		if r.Subject == app && r.SetBy.Program != identity.NormalizeSubjectProgram(to.Program) {
			t.Fatalf("typed rule setter %s", r.SetBy.Program)
		}
	}
}

// A carry inside the move writes the earlier answer on the new resource with
// its expiry and question, and the move takes it to the destination in the
// same edit. An expired answer carries nothing.
func TestMoveCarriesEarlierAnswersInTheSameEdit(t *testing.T) {
	const action = "example.service/read"
	p, from, to, _ := moveAnswererFixture(t)
	permit := true
	edit, err := p.ChangeRule(selectorRevision(t, p), from, action, "old-permit", RuleEdit{Permit: &permit, By: p.native, TTL: time.Hour, QuestionID: "q-1"}, func() error { return nil })
	if err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(edit, err)
	}
	now := time.Now()
	p.Clock = func() time.Time { return now }
	block := false
	if edit, err := p.ChangeRule(selectorRevision(t, p), from, action, "old-block", RuleEdit{Permit: &block, By: p.native, TTL: time.Second}, func() error { return nil }); err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(edit, err)
	}
	now = now.Add(2 * time.Second)
	carries := []RuleCarry{
		{Subject: from, Action: action, To: "new", Blocks: []string{"old-block"}, Permits: []string{"old-permit"}},
		{Subject: from, Action: action, To: "new-expired", Blocks: []string{"old-block"}},
	}
	moved, err := p.MoveSubjectRulesCarrying(t.Context(), from, to, carries, RuleEdit{By: p.native, Why: "upgrade"}, func() error { return nil })
	if err != nil || moved.Carried != 1 {
		t.Fatalf("move: %+v %v", moved, err)
	}
	r := p.ReadRule(to, action, "new")
	if r.Record == nil || !r.Record.Rule.Permit || r.Record.Expires == "" {
		t.Fatalf("carried: %+v", r.Record)
	}
	for _, rule := range mustDecode(t, p).Rules {
		if rule.Resource == "new" && rule.QuestionID != "q-1" {
			t.Fatalf("question %q", rule.QuestionID)
		}
		if rule.Resource == "new-expired" {
			t.Fatal("an expired Block was carried")
		}
	}
}

// Revoking an answer reaches every permit of its family: a copy written
// under another form of the same resource goes with it.
func TestAnswerRevokeReachesTheFamily(t *testing.T) {
	const read = "example.service/read"
	for _, stop := range []bool{false, true} {
		p, from, _, app := moveAnswererFixture(t)
		p.ResourceFamily = func(action, resource string) string {
			if action == read && len(resource) > 4 && resource[:4] == "fam/" {
				return "fam/"
			}
			return ""
		}
		if edit, err := p.ChangeRuleUnderAnswer(from, app, read, "fam/new", true, "answered", "q-1", func() error { return nil }); err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
			t.Fatalf("answer: %+v %v", edit, err)
		}
		if err := p.Set(app, read, "fam/old", true); err != nil {
			t.Fatal(err)
		}
		snap, err := p.OperatorSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		var edit wire.PolicyEdit
		if stop {
			edit, err = p.StopAnswerer(snap.Revision, from, true, func() error { return nil })
		} else {
			edit, err = p.RevokeAnswerPermits(snap.Revision, from, app, []string{read}, "fam/new", "q-1", func() error { return nil })
		}
		if err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
			t.Fatalf("revoke: %+v %v", edit, err)
		}
		for _, resource := range []string{"fam/new", "fam/old"} {
			if r := p.ReadRule(app, read, resource); r.Outcome != wire.RuleReadOutcomeUnknown {
				t.Fatalf("stop %v: %s kept %+v", stop, resource, r)
			}
		}
	}
}
