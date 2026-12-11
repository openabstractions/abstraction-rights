package rights

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// An applied edit that leaves the answer as it was writes the editor as the
// rule's setter, the edit's time and its reason, and the rule's digest
// changes with them.
func TestUnchangedEditRestampsRule(t *testing.T) {
	const action = "example.service/read"
	p, from, _, _ := moveAnswererFixture(t)
	now := time.Now()
	p.Clock = func() time.Time { return now }
	if err := p.Set(from, action, "target", true); err != nil {
		t.Fatal(err)
	}
	before, ok, _ := p.RuleDigest(t.Context(), from, action, "target")
	if !ok {
		t.Fatal("no digest")
	}
	now = now.Add(time.Second)
	allow := true
	editor := wire.Subject{Account: from.Account, Program: from.Program}
	edit, err := p.ChangeRule(selectorRevision(t, p), from, action, "target", RuleEdit{Permit: &allow, By: editor, Why: "person"}, func() error { return nil })
	if err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("edit %+v %v", edit, err)
	}
	read := p.ReadRule(from, action, "target")
	if read.Record == nil || !read.Record.Rule.Permit || read.Record.Why != "person" || read.Record.SetAt != now.UTC().Format(StampFormat) {
		t.Fatalf("an unchanged answer kept its old stamp: %+v", read.Record)
	}
	if after, _, _ := p.RuleDigest(t.Context(), from, action, "target"); after == before {
		t.Fatal("the digest did not follow the restamp")
	}
}

// A carry whose earlier form holds a Never set after the rule held on the
// new resource replaces that rule; an older Never leaves it.
func TestCarryNewerBlockReplacesHeld(t *testing.T) {
	const action = "example.service/read"
	p, from, _, _ := moveAnswererFixture(t)
	now := time.Now()
	p.Clock = func() time.Time { return now }
	if err := p.Set(from, action, "old", true); err != nil {
		t.Fatal(err)
	}
	carry := []RuleCarry{{Subject: from, Action: action, To: "new", Blocks: []string{"old"}, Permits: []string{"old"}}}
	if got, err := p.CarryRules(t.Context(), carry, RuleEdit{By: p.native, Why: "upgrade"}, func() error { return nil }); err != nil || len(got) != 1 || got[0].From != "old" || !got[0].Permit {
		t.Fatalf("carry %+v %v", got, err)
	}
	if got, err := p.CarryRules(t.Context(), carry, RuleEdit{By: p.native, Why: "upgrade"}, func() error { return nil }); err != nil || len(got) != 0 {
		t.Fatalf("a repeated carry wrote %+v %v", got, err)
	}
	now = now.Add(time.Second)
	if err := p.Set(from, action, "old", false); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	if got, err := p.CarryRules(t.Context(), carry, RuleEdit{By: p.native, Why: "upgrade"}, func() error { return nil }); err != nil || len(got) != 1 || got[0].Permit {
		t.Fatalf("a later Never did not carry: %+v %v", got, err)
	}
	if read := p.ReadRule(from, action, "new"); read.Record == nil || read.Record.Rule.Permit {
		t.Fatalf("held %+v", read.Record)
	}
	now = now.Add(time.Second)
	if err := p.Set(from, action, "new", true); err != nil {
		t.Fatal(err)
	}
	if got, err := p.CarryRules(t.Context(), carry, RuleEdit{By: p.native, Why: "upgrade"}, func() error { return nil }); err != nil || len(got) != 0 {
		t.Fatalf("an older Never replaced a newer answer: %+v %v", got, err)
	}
}

// The observer sees each carried rule with its label and each moved rule,
// with the digests the saved file holds; its error leaves the file as it
// was.
func TestRuleWriteObserverSeesSavedDigests(t *testing.T) {
	const action = "example.service/read"
	p, from, to, _ := moveAnswererFixture(t)
	if err := p.Set(from, action, "old", true); err != nil {
		t.Fatal(err)
	}
	var seen []RuleWrite
	fail := errors.New("stop")
	p.ObserveRuleWrites(func(_ context.Context, w []RuleWrite) error {
		seen = w
		return fail
	})
	carry := []RuleCarry{{Subject: from, Action: action, To: "new", Permits: []string{"old"}, Label: "kept"}}
	if _, err := p.MoveSubjectRulesCarrying(t.Context(), from, to, carry, RuleEdit{By: p.native, Why: "upgrade"}, func() error { return nil }); !errors.Is(err, fail) {
		t.Fatalf("observer error: %v", err)
	}
	if read := p.ReadRule(from, action, "new"); read.Record != nil {
		t.Fatalf("an aborted edit was saved: %+v", read.Record)
	}
	p.ObserveRuleWrites(func(_ context.Context, w []RuleWrite) error {
		seen = w
		return nil
	})
	if _, err := p.MoveSubjectRulesCarrying(t.Context(), from, to, carry, RuleEdit{By: p.native, Why: "upgrade"}, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	written, _, _ := p.RuleDigest(t.Context(), to, action, "new")
	source, _, _ := p.RuleDigest(t.Context(), to, action, "old")
	var labelled bool
	for _, w := range seen {
		if w.Label == "kept" {
			labelled = w.Written == written && w.Source == source
		}
	}
	if !labelled || written == "" {
		t.Fatalf("writes %+v, written %s source %s", seen, written, source)
	}
}

// The runtime repeats its own rules at each start without a person:
// EnsureRules and a carry. A repeat that changes no answer
// leaves the rights file byte for byte as it was, also at a later time.
func TestRuntimeRepeatWritesNothing(t *testing.T) {
	const action = "example.service/read"
	p, from, _, app := moveAnswererFixture(t)
	now := time.Now()
	p.Clock = func() time.Time { return now }
	allow := func() error { return nil }
	carry := []RuleCarry{{Subject: from, Action: action, To: "new", Blocks: []string{"old"}, Permits: []string{"old"}}}
	ensure := []wire.PolicyRule{{Subject: app, Action: action, Resource: "ensured", Permit: true}}
	if err := p.Set(from, action, "old", true); err != nil {
		t.Fatal(err)
	}
	repeat := func() {
		t.Helper()
		if _, err := p.EnsureRules(t.Context(), ensure, RuleEdit{By: p.native, Why: "installed"}, allow); err != nil {
			t.Fatal(err)
		}
		if _, err := p.CarryRules(t.Context(), carry, RuleEdit{By: p.native, Why: "upgrade"}, allow); err != nil {
			t.Fatal(err)
		}
	}
	repeat()
	before, err := os.ReadFile(p.path)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	repeat()
	after, err := os.ReadFile(p.path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("a repeat rewrote the rights file:\nbefore %s\nafter  %s", before, after)
	}
}
