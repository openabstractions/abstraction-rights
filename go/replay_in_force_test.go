package rights

import (
	"bytes"
	"context"
	"strings"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

func noAuthority() error { return nil }

// A first-use Allow replayed after it was applied stays a conflict and
// writes nothing.
func TestFirstUseReplayStaysConflict(t *testing.T) {
	f := newMetaFixture(t)
	yes := true
	rule := wire.PolicyRule{Subject: f.appA, Action: decisionAction, Resource: "content:a", Permit: true}
	edit := RuleEdit{By: f.panel, Permit: &yes, Exact: true}
	if got, err := f.p.ApplyFirstUseAllow(t.Context(), f.revision(t), []wire.PolicyRule{rule}, edit, operatorQ1, []string{operatorQ1}, noAuthority); err != nil || got.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(got, err)
	}
	before := hostDecisionBytes(t, f.p)
	got, err := f.p.ApplyFirstUseAllow(t.Context(), f.revision(t), []wire.PolicyRule{rule}, edit, operatorQ1, []string{operatorQ1}, noAuthority)
	if err != nil || got.Outcome != wire.PolicyEditOutcomeConflict || !bytes.Equal(before, hostDecisionBytes(t, f.p)) {
		t.Fatalf("a first-use replay: %+v %v", got, err)
	}
}

// A pairing Allow replayed while it is in force stays a conflict and writes
// nothing.
func TestPairingReplayStaysConflict(t *testing.T) {
	f := newMetaFixture(t)
	rules := pairingRules(t, f.p, f.panel.Account)
	yes := true
	edit := RuleEdit{Permit: &yes, By: f.panel}
	if got, err := f.p.ApplyRemotePairingAllowContext(context.Background(), f.revision(t), rules, edit, operatorQ1, []string{operatorQ1}, noAuthority); err != nil || got.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(got, err)
	}
	before := hostDecisionBytes(t, f.p)
	got, err := f.p.ApplyRemotePairingAllowContext(context.Background(), f.revision(t), rules, edit, operatorQ1, []string{operatorQ1}, noAuthority)
	if err != nil || got.Outcome != wire.PolicyEditOutcomeConflict || !bytes.Equal(before, hostDecisionBytes(t, f.p)) {
		t.Fatalf("a pairing replay: %+v %v", got, err)
	}
}

// A permission Allow replayed while its permits are in force reads applied
// and writes nothing. After a Never, or another setter's narrower Never
// while the Allow's permit row stays, it is a conflict, the Never stays and
// nothing is written.
func TestRevokedPermissionReplayIsConflict(t *testing.T) {
	t.Run("legacy", func(t *testing.T) {
		f, effect := legacyFanoutFixture(t)
		apply := func() (wire.SelectorEdit, error) {
			return f.p.ApplyLegacyPermissionEffect(t.Context(), f.revision(t), effect, RuleEdit{By: f.panel, Exact: true}, operatorQ1, []string{operatorQ1}, noAuthority)
		}
		if got, err := apply(); err != nil || got.Outcome != wire.PolicyEditOutcomeApplied {
			t.Fatal(got, err)
		}
		before := hostDecisionBytes(t, f.p)
		if got, err := apply(); err != nil || got.Outcome != wire.PolicyEditOutcomeApplied || !bytes.Equal(before, hostDecisionBytes(t, f.p)) {
			t.Fatalf("a replay in force: %+v %v", got, err)
		}
		no := false
		if _, err := f.p.ChangeRule(f.revision(t), f.appA, "example/one", "app:viewer", RuleEdit{By: f.panel, Permit: &no}, noAuthority); err != nil {
			t.Fatal(err)
		}
		before = hostDecisionBytes(t, f.p)
		if got, err := apply(); err != nil || got.Outcome != wire.PolicyEditOutcomeConflict || !bytes.Equal(before, hostDecisionBytes(t, f.p)) {
			t.Fatalf("a replay after a Never: %+v %v", got, err)
		}
		if got := f.p.Decide(f.appA, "example/one", "app:viewer"); got.Outcome == wire.DecisionOutcomePermitted {
			t.Fatal("the replay replaced the Never")
		}
	})
	t.Run("selector", func(t *testing.T) {
		p, s := testSelectorPolicy(t)
		effect, err := p.Definitions.PreparePermissionEffect(s, []wire.PermissionSelection{testSelection(selectorUse, "")}, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		id := strings.Repeat("b", 32)
		apply := func() (wire.SelectorEdit, error) {
			return p.ApplyPermissionEffect(context.Background(), selectorRevision(t, p), effect, RuleEdit{By: s}, id, []string{id}, noAuthority)
		}
		if got, err := apply(); err != nil || got.Outcome != wire.PolicyEditOutcomeApplied {
			t.Fatal(got, err)
		}
		before := selectorRevision(t, p)
		if got, err := apply(); err != nil || got.Outcome != wire.PolicyEditOutcomeApplied || selectorRevision(t, p) != before {
			t.Fatalf("a replay in force: %+v %v", got, err)
		}
		// Another setter's narrower Never; the Allow's permit row stays.
		setTestSelector(t, p, s, testSelection(selectorUse, "alpha"), false)
		before = selectorRevision(t, p)
		if got, err := apply(); err != nil || got.Outcome != wire.PolicyEditOutcomeConflict || selectorRevision(t, p) != before {
			t.Fatalf("a replay under a narrower Never: %+v %v", got, err)
		}
	})
}
