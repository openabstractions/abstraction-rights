package rights

import (
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
	"path/filepath"
	"testing"
	"time"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// RIGHTS-R23: every committed change reaches every OnChange function before
// the edit returns, a grant and a revoke alike, so each owner that keeps
// something alive under a rule can end what a revoked rule kept (the
// resource service's leases, RES-L7; inference's running operations,
// INF-A6). A refused edit commits nothing and calls nothing; a removed
// function is called no more while the others still are.
func TestEveryCommittedChangeCallsOnChange(t *testing.T) {
	dir := personfolders.TempDir(t)
	policy, err := LoadDecisionPolicy(filepath.Join(dir, "decisions.json"), []string{AwakeAction})
	if err != nil {
		t.Fatal(err)
	}
	calls, others := 0, 0
	remove := policy.OnChange(func() { calls++ })
	policy.OnChange(func() { others++ })
	policy.OnChange(nil)
	app := wire.Subject{Account: "S-1-5-21-7-1001", Program: filepath.Join(dir, "app.exe")}
	if err := policy.Set(app, AwakeAction, AwakeResource, true); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || others != 1 {
		t.Fatalf("a grant called OnChange %d and %d times", calls, others)
	}
	if err := policy.Revoke(app, AwakeAction, AwakeResource); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || others != 2 {
		t.Fatalf("a revoke called OnChange %d and %d times in all", calls, others)
	}
	if err := policy.Set(app, "abstraction.unknown/thing", AwakeResource, true); err == nil {
		t.Fatal("an uncatalogued action was written")
	}
	if calls != 2 || others != 2 {
		t.Fatalf("a refused edit called OnChange: %d and %d calls", calls, others)
	}
	remove()
	if err := policy.Set(app, AwakeAction, AwakeResource, false); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("a removed OnChange was called: %d calls", calls)
	}
	if others != 3 {
		t.Fatalf("removing one OnChange stopped another: %d calls", others)
	}
}

// RIGHTS-R23: a rule that expires commits nothing, and the decision policy
// reports the expiry to every OnChangeChecked function at that moment, on
// its own timer, so an owner needs no clock of its own. The rule decides as
// expired when the report arrives.
func TestARuleExpiryCallsEveryOnChangeAtItsExpiry(t *testing.T) {
	policy, err := LoadDecisionPolicy(filepath.Join(personfolders.TempDir(t), "decisions.json"), []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	s := subject(t)
	calls, others := make(chan wire.Decision, 4), make(chan struct{}, 4)
	policy.OnChangeChecked(func() error {
		calls <- policy.Decide(s, decisionAction, "x")
		return nil
	})
	policy.OnChange(func() { others <- struct{}{} })
	snapshot, err := policy.OperatorSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	permit := true
	if edit, err := policy.ChangeRule(snapshot.Revision, s, decisionAction, "x", RuleEdit{Permit: &permit, By: wire.Subject{Account: "operator", Program: s.Program}, TTL: 2 * time.Second, Exact: true}, func() error { return nil }); err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(edit, err)
	}
	// The grant's own report; under load it may already read the rule
	// expired.
	<-calls
	<-others
	select {
	case d := <-calls:
		if d.Outcome == wire.DecisionOutcomePermitted {
			t.Fatal("the expiry was reported while the rule still permitted")
		}
	case <-t.Context().Done():
		t.Fatal("the rule's expiry was never reported")
	}
	select {
	case <-others:
	case <-t.Context().Done():
		t.Fatal("the expiry reached one OnChange function and not the other")
	}
}

// RIGHTS-R23: a late expiry pass, as a timer that ran late across sleep
// (ExpireDue on resume), reports every rule whose expiry has passed in one
// pass, and a second pass with nothing newly due reports nothing.
func TestALateExpiryPassReportsEveryOverdueRuleAtOnce(t *testing.T) {
	p, _, now := clocked(t, decisionAction)
	s := subject(t)
	calls := 0
	p.OnChangeChecked(func() error { calls++; return nil })
	permit := true
	for _, rule := range []struct {
		resource string
		ttl      time.Duration
	}{{"one", time.Hour}, {"two", 2 * time.Hour}} {
		snapshot, err := p.OperatorSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		if edit, err := p.ChangeRule(snapshot.Revision, s, decisionAction, rule.resource, RuleEdit{Permit: &permit, By: wire.Subject{Account: "operator", Program: s.Program}, TTL: rule.ttl, Exact: true}, func() error { return nil }); err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
			t.Fatal(edit, err)
		}
	}
	if calls != 2 {
		t.Fatalf("two grants reported %d changes", calls)
	}
	p.ExpireDue()
	if calls != 2 {
		t.Fatal("a pass with nothing due reported a change")
	}
	*now = now.Add(3 * time.Hour)
	p.ExpireDue()
	if calls != 3 {
		t.Fatalf("two overdue rules were reported in %d passes", calls-2)
	}
	p.ExpireDue()
	if calls != 3 {
		t.Fatal("an expiry already reported was reported again")
	}
}
