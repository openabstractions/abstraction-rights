package rights

import (
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
	"path/filepath"
	"strings"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// A carried rule is written only while its source still holds it: a permit
// the person blocked or never gave after the caller's read is not written at
// the target.
func TestEnsureRulesFromWritesOnlyWhileSourceHolds(t *testing.T) {
	const read = "example.service/read"
	p, err := LoadDecisionPolicy(filepath.Join(personfolders.TempDir(t), "decisions.json"), []string{read})
	if err != nil {
		t.Fatal(err)
	}
	actor := subject(t)
	if err := p.ConfigureDefaults(actor.Account, nil, nil); err != nil {
		t.Fatal(err)
	}
	dir := personfolders.TempDir(t)
	at := func(name string) wire.Subject {
		return wire.Subject{Account: actor.Account, Program: filepath.Join(dir, name)}
	}
	for _, name := range []string{"kept.exe", "blocked.exe"} {
		if err := p.Set(at(name), read, "*", true); err != nil {
			t.Fatal(err)
		}
	}
	// The person blocks one source after the caller read it as a permit.
	if err := p.Set(at("blocked.exe"), read, "*", false); err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("c", 48)
	connected := wire.PolicyRule{Subject: at("connected.exe"), Action: read, Resource: "*", Permit: true}
	admit := func() error { return nil }
	added, err := p.WriteConnectRules(t.Context(), "editor", id, []wire.PolicyRule{connected}, []ConnectProgram{{Path: connected.Subject.Program}}, actor, false, admit, nil)
	if err != nil || len(added) != 1 {
		t.Fatalf("Connect: %v, %v", added, err)
	}
	var sources, rules []wire.PolicyRule
	for _, name := range []string{"kept.exe", "blocked.exe", "absent.exe", "connected.exe"} {
		sources = append(sources, wire.PolicyRule{Subject: at(name), Action: read, Resource: "*", Permit: true})
		rules = append(rules, wire.PolicyRule{Subject: at("moved-" + name), Action: read, Resource: "*", Permit: true})
	}
	done, err := p.EnsureRulesFrom(t.Context(), sources, rules, RuleEdit{By: actor, Why: "moved"}, admit)
	if err != nil {
		t.Fatal(err)
	}
	if !done[0] || done[1] || done[2] || !done[3] {
		t.Fatalf("done %v", done)
	}
	for i, want := range []wire.DecisionOutcome{wire.DecisionOutcomePermitted, wire.DecisionOutcomeNotGranted, wire.DecisionOutcomeNotGranted, wire.DecisionOutcomePermitted} {
		if got := p.Decide(rules[i].Subject, read, "*").Outcome; got != want {
			t.Fatalf("%s: %s, want %s", rules[i].Subject.Program, got, want)
		}
	}
	moved := p.ReadRule(rules[3].Subject, read, "*")
	if moved.Record == nil || moved.Record.Why != "connect" {
		t.Fatalf("moved Connect provenance: %+v", moved)
	}
	edit, err := p.UndoConnectRules(t.Context(), moved.Revision, "editor/"+id, actor.Account, nil, admit)
	if err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied || edit.Removed != 1 {
		t.Fatalf("Undo after move: %+v, %v", edit, err)
	}
	for _, s := range []wire.Subject{connected.Subject, rules[3].Subject} {
		if got := p.Decide(s, read, "*").Outcome; got != wire.DecisionOutcomeNotGranted {
			t.Fatalf("Undo left a permit for %s: %v", s.Program, got)
		}
	}
}

// A carried Connect rule moves no image pin: the target is pinned to the
// first image rights identifies there.
func TestCarriedConnectRuleMovesNoPin(t *testing.T) {
	const read = "example.service/read"
	p, err := LoadDecisionPolicy(filepath.Join(t.TempDir(), "decisions.json"), []string{read})
	if err != nil {
		t.Fatal(err)
	}
	actor := subject(t)
	if err := p.ConfigureDefaults(actor.Account, nil, nil); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	source := wire.PolicyRule{Subject: wire.Subject{Account: actor.Account, Program: filepath.Join(dir, "helper.exe")}, Action: read, Resource: "*", Permit: true}
	target := source
	target.Subject.Program = filepath.Join(dir, "moved", "helper.exe")
	admit := func() error { return nil }
	program := ConnectProgram{Path: source.Subject.Program, SHA256: strings.Repeat("a", 64), Size: 10}
	if _, err := p.WriteConnectRules(t.Context(), "editor", strings.Repeat("c", 48), []wire.PolicyRule{source}, []ConnectProgram{program}, actor, false, admit, nil); err != nil {
		t.Fatal(err)
	}
	f, _, err := p.readDecisionAdmitted(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := imagePinOf(f, source.Subject); !ok {
		t.Fatal("Connect pinned no image at its source")
	}
	if done, err := p.EnsureRulesFrom(t.Context(), []wire.PolicyRule{source}, []wire.PolicyRule{target}, RuleEdit{By: actor, Why: "moved"}, admit); err != nil || !done[0] {
		t.Fatalf("carry: %v %v", done, err)
	}
	if f, _, err = p.readDecisionAdmitted(t.Context()); err != nil {
		t.Fatal(err)
	}
	if pin, ok := imagePinOf(f, target.Subject); ok {
		t.Fatalf("the carry moved the pin: %+v", pin)
	}
}
