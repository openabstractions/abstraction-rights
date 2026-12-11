package rights

import (
	"encoding/json"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
	"path/filepath"
	"strings"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

func TestConnectRulesRespectSwitchesAndUndoOwnership(t *testing.T) {
	s := scriptHost(t)
	panel := subject(t)
	p := defaultsPolicy(t, filepath.Join(personfolders.TempDir(t), "decisions.json"), s)
	admit := func() error { return nil }
	revision, _, err := p.DefaultsSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	edit, err := p.SetDefault(revision, DefaultDownload, false, panel, admit)
	if err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("switch: %+v, %v", edit, err)
	}
	id := strings.Repeat("a", 48)
	notify := wire.PolicyRule{Subject: s, Action: testNotifyAction, Resource: ResourceAccount, Permit: true}
	job := wire.PolicyRule{Subject: s, Action: ActionJobSubmit, Resource: ResourceDownloadJobs, Permit: true}
	covered := wire.PolicyRule{Subject: panel, Action: testNotifyAction, Resource: ResourceAccount, Permit: true}
	program := ConnectProgram{Path: s.Program}
	added, err := p.WriteConnectRules(t.Context(), "editor", id, []wire.PolicyRule{notify, job, covered},
		[]ConnectProgram{program, program, {Path: panel.Program}}, panel, false, admit, nil)
	if err != nil || len(added) != 1 || added[0] != notify {
		t.Fatalf("added %+v, %v", added, err)
	}
	read := p.ReadRule(s, testNotifyAction, ResourceAccount)
	if read.Record == nil || read.Record.Why != "connect" {
		t.Fatalf("saved rule %+v", read)
	}
	replayed, err := p.WriteConnectRules(t.Context(), "editor", id, []wire.PolicyRule{notify}, []ConnectProgram{program}, panel, false, admit, nil)
	if err != nil || len(replayed) != 0 {
		t.Fatalf("replayed %+v, %v", replayed, err)
	}
	removed, err := p.RemoveConnectRules(t.Context(), "different-app", id, panel, admit)
	if err != nil || len(removed) != 0 {
		t.Fatalf("removed another app's rule: %+v, %v", removed, err)
	}
	removed, err = p.RemoveConnectRules(t.Context(), "editor", id, panel, admit)
	if err != nil || len(removed) != 1 || removed[0] != notify {
		t.Fatalf("undo removed %+v, %v", removed, err)
	}
	if got := decide(t, p, s, testNotifyAction, ResourceAccount); got != wire.DecisionOutcomeNotGranted {
		t.Fatalf("after Undo: %v", got)
	}
}

func TestConnectUndoRemovesOnlyItsUnchangedRules(t *testing.T) {
	s := scriptHost(t)
	panel := subject(t)
	p := defaultsPolicy(t, filepath.Join(personfolders.TempDir(t), "decisions.json"), s)
	admit := func() error { return nil }
	id := strings.Repeat("b", 48)
	job := wire.PolicyRule{Subject: s, Action: ActionJobSubmit, Resource: ResourceDownloadJobs, Permit: true}
	notify := wire.PolicyRule{Subject: s, Action: testNotifyAction, Resource: ResourceAccount, Permit: true}
	pin := ConnectProgram{Path: s.Program}
	added, err := p.WriteConnectRules(t.Context(), "editor", id, []wire.PolicyRule{notify, job}, []ConnectProgram{pin, pin}, panel, false, admit, nil)
	if err != nil || len(added) != 2 {
		t.Fatalf("Connect: %+v, %v", added, err)
	}
	stale := p.ReadRule(s, job.Action, job.Resource).Revision
	if err := p.Set(s, job.Action, job.Resource, false); err != nil {
		t.Fatal(err)
	}
	conflict, err := p.UndoConnectRules(t.Context(), stale, "editor/"+id, s.Account, added, admit)
	if err != nil || conflict.Outcome != wire.PolicyEditOutcomeConflict {
		t.Fatalf("stale Undo: %+v, %v", conflict, err)
	}
	edit, err := p.UndoConnectRules(t.Context(), conflict.Revision, "editor/"+id, s.Account, nil, admit)
	if err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied || edit.Removed != 1 {
		t.Fatalf("Undo: %+v, %v", edit, err)
	}
	if got := decide(t, p, s, job.Action, job.Resource); got != wire.DecisionOutcomeDenied {
		t.Fatalf("the person's Block changed: %v", got)
	}
	if got := decide(t, p, s, notify.Action, notify.Resource); got != wire.DecisionOutcomeNotGranted {
		t.Fatalf("notification permission remained: %v", got)
	}
}

func TestConnectRefusesTwoImagesForOneProgram(t *testing.T) {
	s := scriptHost(t)
	panel := subject(t)
	p := defaultsPolicy(t, filepath.Join(personfolders.TempDir(t), "decisions.json"), s)
	admit := func() error { return nil }
	id := strings.Repeat("d", 48)
	notify := wire.PolicyRule{Subject: s, Action: testNotifyAction, Resource: ResourceAccount, Permit: true}
	job := wire.PolicyRule{Subject: s, Action: ActionJobSubmit, Resource: ResourceDownloadJobs, Permit: true}
	a := ConnectProgram{Path: s.Program, SHA256: strings.Repeat("a", 64), Size: 10}
	b := ConnectProgram{Path: s.Program, SHA256: strings.Repeat("b", 64), Size: 20}
	added, err := p.WriteConnectRules(t.Context(), "editor", id, []wire.PolicyRule{notify, job}, []ConnectProgram{a, b}, panel, false, admit, nil)
	if err == nil || len(added) != 0 {
		t.Fatalf("one program with two images: %+v, %v", added, err)
	}
	if got := decide(t, p, s, testNotifyAction, ResourceAccount); got != wire.DecisionOutcomeNotGranted {
		t.Fatalf("a refused Connect wrote a rule: %v", got)
	}
}

func TestSelectorBatchUndoUsesExactConnectKeys(t *testing.T) {
	s := scriptHost(t)
	panel := subject(t)
	definitions, err := NewDefinitionCatalog(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := LoadDecisionPolicyWithDefinitions(filepath.Join(personfolders.TempDir(t), "decisions.json"), defaultSeed, definitions)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ConfigureDefaults(panel.Account, testAccountDefaults(), func(target wire.Subject) bool { return target == s }); err != nil {
		t.Fatal(err)
	}
	admit := func() error { return nil }
	id := strings.Repeat("e", 48)
	job := wire.PolicyRule{Subject: s, Action: ActionJobSubmit, Resource: ResourceDownloadJobs, Permit: true}
	notify := wire.PolicyRule{Subject: s, Action: testNotifyAction, Resource: ResourceAccount, Permit: true}
	pin := ConnectProgram{Path: s.Program}
	written, err := p.WriteConnectRules(t.Context(), "editor", id, []wire.PolicyRule{notify, job}, []ConnectProgram{pin, pin}, panel, false, admit, nil)
	if err != nil || len(written) != 2 {
		t.Fatal(written, err)
	}
	if err := p.Set(s, job.Action, job.Resource, false); err != nil {
		t.Fatal(err)
	}
	edit := wire.SelectorRulesEdit{ExpectedRevision: p.ReadRule(s, job.Action, job.Resource).Revision}
	for _, rule := range written {
		resource, err := json.Marshal(rule.Resource)
		if err != nil {
			t.Fatal(err)
		}
		edit.Remove = append(edit.Remove, wire.SelectorRuleKey{
			Subject: rule.Subject, Origin: "editor/" + id,
			Selection: wire.PermissionSelection{
				Permission: wire.PermissionKey{Action: rule.Action, ResourceProfile: LegacyExactResourceProfile},
				Selector:   wire.ResourceSelector{Kind: wire.ResourceSelectorKindOne, Target: resource},
			},
		})
	}
	result, err := p.EditSelectorRulesContext(t.Context(), edit, panel, admit)
	if err != nil || result.Outcome != wire.PolicyEditOutcomeApplied || result.Removed != 1 || result.Kept != 1 {
		t.Fatal(result, err)
	}
	if got := decide(t, p, s, job.Action, job.Resource); got != wire.DecisionOutcomeDenied {
		t.Fatalf("the person's Block changed: %v", got)
	}
	if got := decide(t, p, s, notify.Action, notify.Resource); got != wire.DecisionOutcomeNotGranted {
		t.Fatalf("the Connect permission remained: %v", got)
	}
}

// The person connects an app that asks for notifications and downloads,
// then connects it again after its declaration dropped downloads. The second
// Connect's receipt holds the notification rule alone, the earlier
// receipt's download rule leaves, and Undo of the second Connect leaves
// none of the app's rules.
func TestReconnectWithNarrowedDeclarationRemovesEarlierReceipt(t *testing.T) {
	s := scriptHost(t)
	panel := subject(t)
	p := defaultsPolicy(t, filepath.Join(personfolders.TempDir(t), "decisions.json"), s)
	admit := func() error { return nil }
	first, second := strings.Repeat("c", 48), strings.Repeat("d", 48)
	notify := wire.PolicyRule{Subject: s, Action: testNotifyAction, Resource: ResourceAccount, Permit: true}
	job := wire.PolicyRule{Subject: s, Action: ActionJobSubmit, Resource: ResourceDownloadJobs, Permit: true}
	program := ConnectProgram{Path: s.Program}
	if added, err := p.WriteConnectRules(t.Context(), "editor", first, []wire.PolicyRule{notify, job}, []ConnectProgram{program, program}, panel, false, admit, nil); err != nil || len(added) != 2 {
		t.Fatalf("first Connect: %+v, %v", added, err)
	}
	if added, err := p.WriteConnectRules(t.Context(), "editor", second, []wire.PolicyRule{notify}, []ConnectProgram{program}, panel, false, admit, nil); err != nil || len(added) != 1 {
		t.Fatalf("second Connect: %+v, %v", added, err)
	}
	if got := decide(t, p, s, job.Action, job.Resource); got != wire.DecisionOutcomeNotGranted {
		t.Fatalf("the earlier receipt's download rule stayed: %v", got)
	}
	if id, ok := p.StandingConnectReceipt(t.Context(), "editor"); !ok || id != second {
		t.Fatalf("standing receipt %q, %v; want the second Connect's", id, ok)
	}
	if removed, err := p.RemoveConnectRules(t.Context(), "editor", second, panel, admit); err != nil || len(removed) != 1 {
		t.Fatalf("Undo of the second Connect removed %+v, %v", removed, err)
	}
	for _, r := range []wire.PolicyRule{notify, job} {
		if got := decide(t, p, s, r.Action, r.Resource); got != wire.DecisionOutcomeNotGranted {
			t.Fatalf("%s after Undo: %v", r.Action, got)
		}
	}
}

