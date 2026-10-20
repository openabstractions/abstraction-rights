package rights

import (
	"context"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// TestBoxSubjectFallsBackToItsApp: a rule on box:<app> applies to every box
// of the app; a rule on box:<app>/<workspace> overrides it for that box
// alone, a deny and a permit alike, on the legacy and the typed paths
// (RIGHTS-B1, ruling A1).
func TestBoxSubjectFallsBackToItsApp(t *testing.T) {
	p, native := testSelectorPolicy(t)
	account := native.Account
	app := wire.Subject{Account: account, Program: "box:opencode"}
	one := wire.Subject{Account: account, Program: "box:opencode/0123456789abcdef"}
	two := wire.Subject{Account: account, Program: "box:opencode/fedcba9876543210"}
	stranger := wire.Subject{Account: account, Program: "box:claude/0123456789abcdef"}
	legacy := func(s wire.Subject, resource string) wire.DecisionOutcome {
		return p.Decide(s, selectorUse, resource).Outcome
	}
	typed := func(s wire.Subject, name string) wire.DecisionOutcome {
		v := p.CheckBatchContext(context.Background(), s, wire.CheckBatchRequest{Resources: []wire.ConcreteResource{useResource(name)}})
		if v.Outcome != wire.BatchCheckOutcomeChecked || len(v.Outcomes) != 1 {
			t.Fatalf("typed check for %s: %+v", s.Program, v)
		}
		return v.Outcomes[0]
	}
	if got := legacy(one, "name:alpha"); got != wire.DecisionOutcomeNotGranted {
		t.Fatalf("a box with no rule: %v", got)
	}
	if err := p.Set(app, selectorUse, "name:alpha", true); err != nil {
		t.Fatal(err)
	}
	setRemovalSelector(t, p, app, testSelection(selectorUse, "alpha"), true)
	for _, s := range []wire.Subject{one, two} {
		if got := legacy(s, "name:alpha"); got != wire.DecisionOutcomePermitted {
			t.Fatalf("app-level permit for %s: %v", s.Program, got)
		}
		if got := typed(s, "alpha"); got != wire.DecisionOutcomePermitted {
			t.Fatalf("typed app-level permit for %s: %v", s.Program, got)
		}
	}
	if got := legacy(stranger, "name:alpha"); got != wire.DecisionOutcomeNotGranted {
		t.Fatalf("another app's box took the rule: %v", got)
	}
	// A box's own deny overrides its app's permit for that box only.
	if err := p.Set(one, selectorUse, "name:alpha", false); err != nil {
		t.Fatal(err)
	}
	setRemovalSelector(t, p, one, testSelection(selectorUse, "alpha"), false)
	if got := legacy(one, "name:alpha"); got != wire.DecisionOutcomeDenied {
		t.Fatalf("box deny over app permit: %v", got)
	}
	if got := typed(one, "alpha"); got != wire.DecisionOutcomeDenied {
		t.Fatalf("typed box deny over app permit: %v", got)
	}
	if got := legacy(two, "name:alpha"); got != wire.DecisionOutcomePermitted {
		t.Fatalf("the other box lost the app permit: %v", got)
	}
	// A box's own permit overrides its app's deny.
	if err := p.Set(app, selectorUse, "name:beta", false); err != nil {
		t.Fatal(err)
	}
	if err := p.Set(two, selectorUse, "name:beta", true); err != nil {
		t.Fatal(err)
	}
	if got := legacy(two, "name:beta"); got != wire.DecisionOutcomePermitted {
		t.Fatalf("box permit over app deny: %v", got)
	}
	if got := legacy(one, "name:beta"); got != wire.DecisionOutcomeDenied {
		t.Fatalf("app deny for a box with no rule: %v", got)
	}
}

// TestBoxSubjectIsATargetAlone: a box never sets rules, never holds a
// meta-rule, and its spelling is checked (RIGHTS-B1).
func TestBoxSubjectIsATargetAlone(t *testing.T) {
	p, native := testSelectorPolicy(t)
	box := wire.Subject{Account: native.Account, Program: "box:opencode/0123456789abcdef"}
	permit := true
	if v, err := p.ChangeRule(selectorRevision(t, p), native, selectorUse, "name:alpha", RuleEdit{Permit: &permit, By: box}, func() error { return nil }); err == nil && v.Outcome == wire.PolicyEditOutcomeApplied {
		t.Fatal("a box set a rule")
	}
	if err := p.Set(box, MetaAnswerAction, MetaScopeApps, true); err == nil {
		t.Fatal("a box holds a meta-rule")
	}
	if got := p.Decide(box, MetaAnswerAction, MetaScopeApps).Outcome; got == wire.DecisionOutcomePermitted {
		t.Fatal("a box was permitted a meta action")
	}
	for _, bad := range []string{"box:OpenCode/0123456789abcdef", "box:opencode/0123", "box:opencode/0123456789abcdef/x", "box:"} {
		if got := p.Decide(wire.Subject{Account: native.Account, Program: bad}, selectorUse, "name:alpha").Outcome; got != wire.DecisionOutcomeInvalid {
			t.Fatalf("%q decided %v", bad, got)
		}
	}
}
