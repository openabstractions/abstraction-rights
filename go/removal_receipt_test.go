package rights

import (
	"context"
	"errors"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
	"path/filepath"
	"slices"
	"testing"
	"time"

	cas "github.com/openabstractions/abstraction-cas/go"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

func removalTestPolicy(t *testing.T) *DecisionPolicy {
	t.Helper()
	p, err := LoadDecisionPolicy(filepath.Join(personfolders.TempDir(t), "decisions.json"), []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func requireRemovalTestLock(t *testing.T, path string, held bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), DecisionReadBudget)
	defer cancel()
	unlock, err := cas.LockContext(ctx, path, false)
	if err == nil {
		unlock()
	}
	if held && !errors.Is(err, context.DeadlineExceeded) || !held && err != nil {
		t.Fatalf("rights CAS locked = %t: %v", held, err)
	}
}

func TestBeforeRemovalPrecedesSaveAndCheckedObservers(t *testing.T) {
	p := removalTestPolicy(t)
	s := subject(t)
	if err := p.Set(s, decisionAction, "old", true); err != nil {
		t.Fatal(err)
	}
	var calls []string
	p.Audit = &auditSeam{log: &FileAuditLog{Path: AuditPathFor(p.path)}, after: func() {
		calls = append(calls, "audit")
	}}
	p.BeforeRemoval = func(_ context.Context, rules []wire.PolicyRule) {
		calls = append(calls, "receipt")
		requireRemovalTestLock(t, p.path, true)
		if len(rules) != 1 || rules[0] != (wire.PolicyRule{Subject: s, Action: decisionAction, Resource: "old", Permit: true}) {
			t.Fatalf("removed permits: %+v", rules)
		}
		if head := storedHead(t, p.path); head == nil || head.Seq != 1 {
			t.Fatalf("rights saved before receipt: %+v", head)
		}
	}
	settlement := errors.New("checked settlement failed")
	stopFirst := p.OnChangeChecked(func() error {
		calls = append(calls, "first observer")
		requireRemovalTestLock(t, p.path, false)
		if read := p.ReadRule(s, decisionAction, "old"); read.Outcome != wire.RuleReadOutcomeUnknown {
			t.Fatalf("observer saw pre-removal rights: %v", read.Outcome)
		}
		return settlement
	})
	defer stopFirst()
	stopLast := p.OnChangeChecked(func() error {
		calls = append(calls, "last observer")
		return nil
	})
	defer stopLast()
	if err := p.Revoke(s, decisionAction, "old"); !errors.Is(err, settlement) {
		t.Fatalf("removal result: %v", err)
	}
	if want := []string{"audit", "receipt", "first observer", "last observer"}; !slices.Equal(calls, want) {
		t.Fatalf("calls: %v, want %v", calls, want)
	}
}

func TestBeforeRemovalSkipsAuditRefusal(t *testing.T) {
	p := removalTestPolicy(t)
	s := subject(t)
	if err := p.Set(s, decisionAction, "old", true); err != nil {
		t.Fatal(err)
	}
	p.BeforeRemoval = func(context.Context, []wire.PolicyRule) {
		t.Fatal("a refused audit notified the receipt owner")
	}
	refused := errors.New("audit refused")
	p.Audit = &auditSeam{fail: refused}
	if err := p.Revoke(s, decisionAction, "old"); !errors.Is(err, refused) {
		t.Fatalf("removal result: %v", err)
	}
	if read := p.ReadRule(s, decisionAction, "old"); read.Outcome != wire.RuleReadOutcomeFound || !read.Record.Rule.Permit {
		t.Fatalf("rights after refused removal: %+v", read)
	}
}

func TestBeforeRemovalReportsExpiredPermitAndSkipsReplacements(t *testing.T) {
	p := removalTestPolicy(t)
	s := subject(t)
	now := time.Date(2026, 11, 30, 8, 0, 0, 0, time.UTC)
	p.Clock = func() time.Time { return now }
	permit := true
	read := p.ReadRule(s, decisionAction, "timed")
	edit, err := p.ChangeRule(read.Revision, s, decisionAction, "timed", RuleEdit{Permit: &permit, By: s, TTL: time.Second, Exact: true}, func() error { return nil })
	if err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(edit, err)
	}
	if err := p.Set(s, decisionAction, "replace", true); err != nil {
		t.Fatal(err)
	}
	if err := p.Set(s, decisionAction, "deny", false); err != nil {
		t.Fatal(err)
	}
	var removed []wire.PolicyRule
	p.BeforeRemoval = func(_ context.Context, got []wire.PolicyRule) { removed = append(removed, got...) }
	now = now.Add(time.Minute)
	if err := p.Set(s, decisionAction, "replace", false); err != nil {
		t.Fatal(err)
	}
	if err := p.Revoke(s, decisionAction, "deny"); err != nil {
		t.Fatal(err)
	}
	if want := []wire.PolicyRule{{Subject: s, Action: decisionAction, Resource: "timed", Permit: true}}; !slices.Equal(removed, want) {
		t.Fatalf("removed permits: %v, want %v", removed, want)
	}
}

func TestBeforeRemovalUsesExistingPublisherBindings(t *testing.T) {
	p := removalTestPolicy(t)
	s := subject(t)
	publisher := wire.Subject{Account: s.Account, Program: "publisher:Example Software Ltd;Example Software Ltd;US;;/Example Chat;Chat.exe"}
	other := wire.Subject{Account: s.Account, Program: filepath.Join(filepath.Dir(p.path), "Other.exe")}
	if err := p.Set(s, decisionAction, "bound", true); err != nil {
		t.Fatal(err)
	}
	var removed []wire.PolicyRule
	p.BeforeRemoval = func(_ context.Context, got []wire.PolicyRule) { removed = append(removed, got...) }
	if held, err := p.adoptPathRules(context.Background(), s, publisher); err != nil || held {
		t.Fatalf("publisher move held = %t, error = %v", held, err)
	}
	if len(removed) != 0 {
		t.Fatalf("publisher adoption reported a retirement: %+v", removed)
	}
	if held, err := p.adoptPathRules(context.Background(), other, publisher); err != nil || held {
		t.Fatalf("publisher move held = %t, error = %v", held, err)
	}
	if err := p.Set(other, decisionAction, "bound", false); err != nil {
		t.Fatal(err)
	}
	if err := p.Revoke(publisher, decisionAction, "bound"); err != nil {
		t.Fatal(err)
	}
	for _, target := range []wire.Subject{s, publisher} {
		want := wire.PolicyRule{Subject: target, Action: decisionAction, Resource: "bound", Permit: true}
		if len(removed) != 2 || !slices.Contains(removed, want) {
			t.Fatalf("publisher removal: %v, missing %v", removed, want)
		}
	}
}

func TestEnsureRulesExceptChecksUnderRightsCASAndReportsExistingRules(t *testing.T) {
	p := removalTestPolicy(t)
	s := subject(t)
	if err := p.Set(s, decisionAction, "existing deny", false); err != nil {
		t.Fatal(err)
	}
	if err := p.Set(s, decisionAction, "bound", true); err != nil {
		t.Fatal(err)
	}
	publisher := wire.Subject{Account: s.Account, Program: "publisher:Example Software Ltd;Example Software Ltd;US;;/Example Chat;Chat.exe"}
	if held, err := p.adoptPathRules(context.Background(), s, publisher); err != nil || held {
		t.Fatalf("publisher move held = %t, error = %v", held, err)
	}
	if err := p.Set(s, decisionAction, "removed", true); err != nil {
		t.Fatal(err)
	}
	var receipts []wire.PolicyRule
	p.BeforeRemoval = func(_ context.Context, rules []wire.PolicyRule) { receipts = append(receipts, rules...) }
	if err := p.Revoke(s, decisionAction, "removed"); err != nil {
		t.Fatal(err)
	}
	var targets []wire.PolicyRule
	for _, res := range []string{"removed", "existing deny", "bound", "new"} {
		targets = append(targets, wire.PolicyRule{Subject: s, Action: decisionAction, Resource: res, Permit: true})
	}
	var checked []wire.PolicyRule
	done, err := p.EnsureRulesExcept(context.Background(), targets, RuleEdit{By: s}, func() error { return nil }, func(target wire.PolicyRule) bool {
		if len(checked) == 0 {
			requireRemovalTestLock(t, p.path, true)
		}
		checked = append(checked, target)
		return slices.Contains(receipts, target) || target.Resource == "existing deny" || target.Resource == "bound"
	})
	if want := []bool{false, true, true, true}; err != nil || !slices.Equal(done, want) || !slices.Equal(checked, targets) {
		t.Fatalf("done %v, checked %+v, err %v", done, checked, err)
	}
	if read := p.ReadRule(s, decisionAction, "removed"); read.Outcome != wire.RuleReadOutcomeUnknown {
		t.Fatalf("a removed permit returned: %+v", read)
	}
	if read := p.ReadRule(s, decisionAction, "existing deny"); read.Outcome != wire.RuleReadOutcomeFound || read.Record.Rule.Permit {
		t.Fatalf("a preexisting deny changed: %+v", read)
	}
}
