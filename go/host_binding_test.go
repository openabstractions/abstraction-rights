package rights

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/service/enforce"
	watch "github.com/openabstractions/abstraction-watch/go"
)

func requireHostDecision(t *testing.T, p *DecisionPolicy, subject wire.Subject, resource string, want wire.DecisionOutcome) {
	t.Helper()
	requireHostDecisionContext(t, t.Context(), p, subject, resource, want)
}

func requireHostDecisionContext(t *testing.T, ctx context.Context, p *DecisionPolicy, subject wire.Subject, resource string, want wire.DecisionOutcome) {
	t.Helper()
	got := p.DecideContext(ctx, subject, decisionAction, resource)
	if got.Outcome != want || (got.PolicyRevision == "") != (want == wire.DecisionOutcomeUnavailable) {
		t.Fatalf("%s: got %+v, want %s", resource, got, want)
	}
	explained := p.ExplainForContext(ctx, subject, decisionAction, resource)
	if explained.Outcome != got.Outcome || explained.PolicyRevision != got.PolicyRevision {
		t.Fatalf("%s: Decide %+v, Explain %+v", resource, got, explained)
	}
	if p.revisionConfiguration != "" {
		ordered := p.DecideForAtLeastRevisionContext(ctx, subject, decisionAction, resource, "")
		if ordered.Decision != got || (ordered.ObservedRevision == "") != (want == wire.DecisionOutcomeUnavailable) {
			t.Fatalf("%s: Decide %+v, ordered %+v", resource, got, ordered)
		}
	}
}

func hostDecisionBytes(t *testing.T, p *DecisionPolicy) []byte {
	t.Helper()
	data, err := os.ReadFile(p.path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestRetireHostRequiresStoredAdoptedProfile(t *testing.T) {
	for _, mode := range []string{"missing", "legacy ordered policy"} {
		t.Run(mode, func(t *testing.T) {
			f := newMetaFixture(t)
			p := f.p
			t.Cleanup(p.Close)
			var before []byte
			if mode == "legacy ordered policy" {
				if err := p.EnableRevisionDecisions("host retirement fixture"); err != nil {
					t.Fatal(err)
				}
				if err := p.Set(f.appA, decisionAction, "host:x", true); err != nil {
					t.Fatal(err)
				}
				before = hostDecisionBytes(t, p)
				var saved decisionFile
				if err := json.Unmarshal(before, &saved); err != nil || saved.Profile != orderedDecisionProfile {
					t.Fatalf("legacy fixture profile: %q, %v", saved.Profile, err)
				}
			} else if _, err := os.Stat(p.path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("missing fixture state: %v", err)
			}
			p.BeforeRemoval = func(context.Context, []wire.PolicyRule) {
				t.Error("unadopted policy reached removal")
			}
			if count, err := p.RebindHost(t.Context(), "x", "B1", ""); count != 0 || !errors.Is(err, errHostBindingUnavailable) {
				t.Fatalf("retirement without a stored adopted policy: %d %v", count, err)
			}
			if before == nil {
				if _, err := os.Stat(p.path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("refused retirement changed missing state: %v", err)
				}
			} else if !bytes.Equal(before, hostDecisionBytes(t, p)) {
				t.Fatal("refused retirement changed the legacy policy")
			}
		})
	}
}

func TestFirstUseHostPermitFollowsExactBindingAndKeepsAnswer(t *testing.T) {
	f := newMetaFixture(t)
	p := f.p
	binding, known := "B1", true
	p.CurrentHostBinding = func(string) (string, bool) { return binding, known }
	t.Cleanup(p.Close)
	if err := p.EnableRevisionDecisions("host binding fixture"); err != nil {
		t.Fatal(err)
	}
	if err := p.AdoptHostBindings(t.Context(), map[string]string{"x": binding}); err != nil {
		t.Fatal(err)
	}
	rule := wire.PolicyRule{Subject: f.appA, Action: decisionAction, Resource: "host:x", Permit: true}
	edit := RuleEdit{By: f.panel, Permit: &rule.Permit, Exact: true, HostBinding: binding}
	authorize := func() error { return nil }
	apply := func(id string, retained []string) wire.PolicyEdit {
		t.Helper()
		result, err := p.ApplyFirstUseAllow(t.Context(), f.revision(t), []wire.PolicyRule{rule}, edit, id, retained, authorize)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if result := apply(operatorQ1, []string{operatorQ1}); result.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(result)
	}
	requireHostDecision(t, p, f.appA, "host:x", wire.DecisionOutcomePermitted)
	binding = "B2"
	requireHostDecision(t, p, f.appA, "host:x", wire.DecisionOutcomeNotGranted)
	binding = ""
	requireHostDecision(t, p, f.appA, "host:x", wire.DecisionOutcomeNotGranted)
	known = false
	requireHostDecision(t, p, f.appA, "host:x", wire.DecisionOutcomeUnavailable)
	resolve := p.CurrentHostBinding
	p.CurrentHostBinding = nil
	requireHostDecision(t, p, f.appA, "host:x", wire.DecisionOutcomeUnavailable)
	p.CurrentHostBinding = resolve
	binding, known = "B2", true

	if count, err := p.RebindHost(t.Context(), "x", "B1", "B2"); err != nil || count != 1 {
		t.Fatalf("carry: %d %v", count, err)
	}
	requireHostDecision(t, p, f.appA, "host:x", wire.DecisionOutcomePermitted)
	state, _, err := p.readDecision()
	if err != nil || len(state.Rules) != 1 || state.Rules[0].QuestionID != operatorQ1 {
		t.Fatalf("carry lost answer: %+v %v", state.Rules, err)
	}
	var removed []wire.PolicyRule
	p.BeforeRemoval = func(_ context.Context, rules []wire.PolicyRule) { removed = append(removed, rules...) }
	if count, err := p.RebindHost(t.Context(), "x", "B1", ""); err != nil || count != 0 || len(removed) != 0 {
		t.Fatalf("wrong generation retired: %d %v %v", count, err, removed)
	}
	if count, err := p.RebindHost(t.Context(), "x", "B2", ""); err != nil || count != 1 || len(removed) != 1 || removed[0].Resource != "host:x" {
		t.Fatalf("retire: %d %v %v", count, err, removed)
	}
	before := hostDecisionBytes(t, p)
	restored, err := p.RevokeAnswerPermits(f.revision(t), f.panel, f.appA, []string{decisionAction}, "host:x", operatorQ1, authorize)
	if err != nil || restored.Outcome != wire.PolicyEditOutcomeConflict || !bytes.Equal(before, hostDecisionBytes(t, p)) {
		t.Fatalf("Undo changed retired effect: %v %v", restored, err)
	}
	binding = "B3"
	requireHostDecision(t, p, f.appA, "host:x", wire.DecisionOutcomeNotGranted)
	edit.HostBinding = binding
	if result := apply(operatorQ1, []string{operatorQ1}); result.Outcome != wire.PolicyEditOutcomeConflict {
		t.Fatal(result)
	}
	if applied, err := p.AppliedFirstUseAllow(operatorQ1); err != nil || !applied {
		t.Fatalf("retirement lost receipt: %v %v", applied, err)
	}
	requireHostDecision(t, p, f.appA, "host:x", wire.DecisionOutcomeNotGranted)
}

func TestSelectedHostBindingMatchesPermitAndCurrent(t *testing.T) {
	f := newMetaFixture(t)
	p := f.p
	binding, known := "B2", true
	p.CurrentHostBinding = func(string) (string, bool) { return binding, known }
	t.Cleanup(p.Close)
	if err := p.EnableRevisionDecisions("selected host binding fixture"); err != nil {
		t.Fatal(err)
	}
	if err := p.AdoptHostBindings(t.Context(), map[string]string{"x": binding}); err != nil {
		t.Fatal(err)
	}
	const resource = "host:x"
	rule := wire.PolicyRule{Subject: f.appA, Action: decisionAction, Resource: resource, Permit: true}
	edit := RuleEdit{By: f.panel, Permit: &rule.Permit, Exact: true, HostBinding: binding}
	if got, err := p.ApplyFirstUseAllow(t.Context(), f.revision(t), []wire.PolicyRule{rule}, edit, operatorQ1, []string{operatorQ1}, func() error { return nil }); err != nil || got.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(got, err)
	}
	for _, row := range []struct {
		subject  wire.Subject
		resource string
		permit   bool
	}{
		{f.appB, resource, true},
		{f.appC, resource, false},
		{f.appA, "credential:x", true},
	} {
		if err := p.Set(row.subject, decisionAction, row.resource, row.permit); err != nil {
			t.Fatal(err)
		}
	}
	before := hostDecisionBytes(t, p)
	for _, test := range []struct {
		name        string
		host        string
		expected    string
		current     string
		unavailable bool
		mismatch    bool
		want        wire.DecisionOutcome
	}{
		{name: "outside inference", current: "B2", want: wire.DecisionOutcomePermitted},
		{name: "another host", host: "y", expected: "B1", current: "B2", want: wire.DecisionOutcomePermitted},
		{name: "all match", host: "x", expected: "B2", current: "B2", want: wire.DecisionOutcomePermitted},
		{name: "selection precedes replacement", host: "x", expected: "B1", current: "B2", mismatch: true, want: wire.DecisionOutcomeNotGranted},
		{name: "current moved away", host: "x", expected: "B2", current: "B1", mismatch: true, want: wire.DecisionOutcomeNotGranted},
		{name: "rule belongs to another binding", host: "x", expected: "B1", current: "B1", mismatch: true, want: wire.DecisionOutcomeNotGranted},
		{name: "empty selected binding", host: "x", current: "B2", mismatch: true, want: wire.DecisionOutcomeNotGranted},
		{name: "host absent", host: "x", expected: "B2", want: wire.DecisionOutcomeNotGranted},
		{name: "host unreadable", host: "x", expected: "B2", unavailable: true, want: wire.DecisionOutcomeUnavailable},
		{name: "host unreadable and selection differs", host: "x", expected: "B1", unavailable: true, want: wire.DecisionOutcomeUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			var logs bytes.Buffer
			p.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
			binding, known = test.current, !test.unavailable
			ctx := t.Context()
			if test.host != "" {
				ctx = enforce.WithExpectedHostBinding(ctx, test.host, test.expected)
			}
			requireHostDecisionContext(t, ctx, p, f.appA, resource, test.want)
			requireHostDecisionContext(t, ctx, p, f.appB, resource, wire.DecisionOutcomePermitted)
			requireHostDecisionContext(t, ctx, p, f.appC, resource, wire.DecisionOutcomeDenied)
			requireHostDecisionContext(t, ctx, p, f.appA, "credential:x", wire.DecisionOutcomePermitted)
			if !test.mismatch {
				if logs.Len() != 0 {
					t.Fatalf("unexpected decision log: %s", &logs)
				}
				return
			}
			var fact map[string]string
			if err := json.Unmarshal(logs.Bytes(), &fact); err != nil || fact["msg"] != "rights decision" ||
				fact["oa_event"] != hostBindingMismatch || fact["outcome"] != test.want.String() ||
				fact["program"] != f.appA.Program || fact["host"] != "x" || fact["policy_revision"] == "" {
				t.Fatalf("want one same-evaluation mismatch record, got %s (%v)", &logs, err)
			}
		})
	}
	if !bytes.Equal(before, hostDecisionBytes(t, p)) {
		t.Fatal("selected binding decisions changed the policy file")
	}
}

func TestHeldPublisherHostBindingMismatchReachesDecisionLog(t *testing.T) {
	f := newMetaFixture(t)
	p := f.p
	t.Cleanup(p.Close)
	current := "B1"
	p.CurrentHostBinding = func(string) (string, bool) { return current, true }
	if err := p.AdoptHostBindings(t.Context(), map[string]string{"x": current}); err != nil {
		t.Fatal(err)
	}
	path := wire.Subject{Account: f.appA.Account, Program: filepath.Join(filepath.Dir(p.path), "held.exe")}
	publisher := rememberTestPublisher(t, p, path)
	const resource = "host:x"
	rule := wire.PolicyRule{Subject: publisher, Action: decisionAction, Resource: resource, Permit: true}
	edit := RuleEdit{By: f.panel, Permit: &rule.Permit, Exact: true}
	if got, err := p.ApplyFirstUseAllow(t.Context(), f.revision(t), []wire.PolicyRule{rule}, edit, operatorQ1, []string{operatorQ1}, func() error { return nil }); err != nil || got.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("publisher Allow %+v %v", got, err)
	}
	// This unrelated path rule requires conversion, keeping the unclear
	// publisher move active while the queried host has no path rule.
	if err := p.Set(path, decisionAction, "another resource", false); err != nil {
		t.Fatal(err)
	}
	path = seedHeldPublisherMove(t, p, path, publisher)
	if binding := p.ruleSubject(t.Context(), path, false); !binding.held || binding.rule != publisher || binding.caller != path {
		t.Fatalf("decision lacks its two held subjects: %+v", binding)
	}
	var logs bytes.Buffer
	p.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
	requireHostDecisionContext(t, enforce.WithExpectedHostBinding(t.Context(), "x", current), p, path, resource, wire.DecisionOutcomeUnavailable)
	if logs.Len() != 0 {
		t.Fatalf("unavailable decision logged mismatch: %s", &logs)
	}
	current = "B2"
	ctx := enforce.WithExpectedHostBinding(t.Context(), "x", current)
	requireHostDecisionContext(t, ctx, p, path, resource, wire.DecisionOutcomeNotGranted)
	var fact map[string]string
	if err := json.Unmarshal(logs.Bytes(), &fact); err != nil || fact["msg"] != "rights decision" || fact["oa_event"] != hostBindingMismatch ||
		fact["outcome"] != wire.DecisionOutcomeNotGranted.String() || fact["program"] != path.Program || fact["host"] != "x" {
		t.Fatalf("want the held publisher mismatch on the final decision, got %s (%v)", &logs, err)
	}
	logs.Reset()
	if err := p.Set(path, decisionAction, resource, false); err != nil {
		t.Fatal(err)
	}
	requireHostDecisionContext(t, ctx, p, path, resource, wire.DecisionOutcomeDenied)
	if logs.Len() != 0 {
		t.Fatalf("denied decision logged mismatch: %s", &logs)
	}
}

func TestExplicitHostRulesAndBlocksStayNameKeyed(t *testing.T) {
	f := newMetaFixture(t)
	p := f.p
	binding := "B1"
	p.CurrentHostBinding = func(string) (string, bool) { return binding, binding != "" }
	t.Cleanup(p.Close)
	if err := p.AdoptHostBindings(t.Context(), map[string]string{"x": binding}); err != nil {
		t.Fatal(err)
	}
	authorize := func() error { return nil }
	rule := wire.PolicyRule{Subject: f.appA, Action: decisionAction, Resource: "host:x", Permit: true}
	edit := RuleEdit{By: f.panel, Permit: &rule.Permit, HostBinding: binding}
	if got, err := p.ChangeRules(f.revision(t), []wire.PolicyRule{rule}, edit, authorize); err != nil || got.Outcome != wire.PolicyEditOutcomeInvalid {
		t.Fatalf("grouped person binding: %v %v", got, err)
	}
	if got, err := p.ChangeRule(f.revision(t), f.appA, decisionAction, "host:x", edit, authorize); err != nil || got.Outcome != wire.PolicyEditOutcomeInvalid {
		t.Fatalf("single person binding: %v %v", got, err)
	}
	if got, err := p.ApplyFirstUseAllow(t.Context(), f.revision(t), []wire.PolicyRule{rule}, edit, operatorQ1, []string{operatorQ1}, authorize); err != nil || got.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(got, err)
	}
	edit.HostBinding = ""
	if got, err := p.ChangeRule(f.revision(t), f.appA, decisionAction, "host:x", edit, authorize); err != nil || got.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(got, err)
	}
	binding = "B2"
	requireHostDecision(t, p, f.appA, "host:x", wire.DecisionOutcomePermitted)
	if err := p.Set(f.appB, decisionAction, "host:x", false); err != nil {
		t.Fatal(err)
	}
	binding = ""
	requireHostDecision(t, p, f.appA, "host:x", wire.DecisionOutcomePermitted)
	requireHostDecision(t, p, f.appB, "host:x", wire.DecisionOutcomeDenied)
}

func TestAdoptHostBindingsKeepsOrderAndOnlyUsesVerifiedViewOnce(t *testing.T) {
	f := newMetaFixture(t)
	p := f.p
	p.CurrentHostBinding = func(name string) (string, bool) {
		if name == "x" {
			return "B1", true
		}
		return "", true
	}
	t.Cleanup(p.Close)
	for _, resource := range []string{"host:x", "host:y", "credential:y"} {
		if err := p.Set(f.appA, decisionAction, resource, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.Set(f.appB, decisionAction, "host:y", false); err != nil {
		t.Fatal(err)
	}
	if err := p.EnableRevisionDecisions("host binding fixture"); err != nil {
		t.Fatal(err)
	}
	before, _, err := p.readDecision()
	if err != nil || before.Profile != orderedDecisionProfile || before.Order == nil {
		t.Fatal(before, err)
	}
	raw := hostDecisionBytes(t, p)
	if err := p.AdoptHostBindings(t.Context(), nil); !errors.Is(err, errHostBindingUnavailable) || !bytes.Equal(raw, hostDecisionBytes(t, p)) {
		t.Fatalf("unreadable view adoption: %v", err)
	}
	if err := p.AdoptHostBindings(t.Context(), map[string]string{"x": "B1"}); err != nil {
		t.Fatal(err)
	}
	after, _, err := p.readDecision()
	if err != nil || after.Profile != hostDecisionProfile || after.Order == nil || after.Order.Epoch != before.Order.Epoch || after.Order.Sequence != before.Order.Sequence+1 {
		t.Fatal(after, err)
	}
	requireHostDecision(t, p, f.appA, "host:x", wire.DecisionOutcomePermitted)
	requireHostDecision(t, p, f.appA, "host:y", wire.DecisionOutcomeNotGranted)
	requireHostDecision(t, p, f.appA, "credential:y", wire.DecisionOutcomePermitted)
	requireHostDecision(t, p, f.appB, "host:y", wire.DecisionOutcomeDenied)
	if err := p.Set(f.appC, decisionAction, "host:y", true); err != nil {
		t.Fatal(err)
	}
	raw = hostDecisionBytes(t, p)
	if err := p.AdoptHostBindings(t.Context(), map[string]string{}); err != nil || !bytes.Equal(raw, hostDecisionBytes(t, p)) {
		t.Fatalf("repeat adoption wrote: %v", err)
	}
	requireHostDecision(t, p, f.appC, "host:y", wire.DecisionOutcomePermitted)
}

func TestEnsureAndResponderWriteCurrentHostBinding(t *testing.T) {
	f := newMetaFixture(t)
	p := f.p
	current := map[string]string{"x": "BX", "y": "BY"}
	p.CurrentHostBinding = func(name string) (string, bool) { return current[name], true }
	t.Cleanup(p.Close)
	if err := p.AdoptHostBindings(t.Context(), current); err != nil {
		t.Fatal(err)
	}
	authorize := func() error { return nil }
	for _, exact := range []bool{false, true} {
		rules := []wire.PolicyRule{
			{Subject: f.appA, Action: decisionAction, Resource: "host:x", Permit: true},
			{Subject: f.appA, Action: decisionAction, Resource: "host:y", Permit: true},
			{Subject: f.appA, Action: decisionAction, Resource: "credential:y", Permit: true},
		}
		if exact {
			for i := range rules {
				rules[i].Subject = f.appB
			}
		}
		done, err := p.EnsureRules(t.Context(), rules, RuleEdit{By: f.panel, Exact: exact}, authorize)
		if err != nil || len(done) != 3 || !done[0] || !done[1] || !done[2] {
			t.Fatal(done, err)
		}
	}
	f.enroll(t, 0)
	result, err := p.ChangeRulesUnderAnswerContext(t.Context(), f.holder, f.appC, []string{decisionAction}, "host:x", "allowed by enrolled responder", operatorQ1, authorize)
	if err != nil || result.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(result, err)
	}
	current["x"] = "B-new"
	requireHostDecision(t, p, f.appA, "host:x", wire.DecisionOutcomeNotGranted)
	requireHostDecision(t, p, f.appB, "host:x", wire.DecisionOutcomeNotGranted)
	requireHostDecision(t, p, f.appC, "host:x", wire.DecisionOutcomeNotGranted)
	requireHostDecision(t, p, f.appA, "host:y", wire.DecisionOutcomePermitted)
	requireHostDecision(t, p, f.appB, "credential:y", wire.DecisionOutcomePermitted)
	before := hostDecisionBytes(t, p)
	done, err := p.EnsureRules(t.Context(), []wire.PolicyRule{{Subject: f.appA, Action: decisionAction, Resource: "host:x", Permit: true}}, RuleEdit{By: f.panel}, authorize)
	if err != nil || len(done) != 1 || done[0] || !bytes.Equal(before, hostDecisionBytes(t, p)) {
		t.Fatalf("setup renewed stale binding: %v %v", done, err)
	}
}

func TestReadRuleForRestoreChecksProvenanceAtItsRevision(t *testing.T) {
	f := newMetaFixture(t)
	p := f.p
	p.CurrentHostBinding = func(string) (string, bool) { return "B1", true }
	t.Cleanup(p.Close)
	if err := p.AdoptHostBindings(t.Context(), map[string]string{"x": "B1"}); err != nil {
		t.Fatal(err)
	}
	authorize := func() error { return nil }
	rule := wire.PolicyRule{Subject: f.appA, Action: decisionAction, Resource: "host:x", Permit: true}
	if err := p.Set(f.appA, decisionAction, rule.Resource, true); err != nil {
		t.Fatal(err)
	}
	read := func(subject wire.Subject, resource string) (wire.RuleRead, bool) {
		t.Helper()
		result, restorable := p.ReadRuleForRestore(t.Context(), subject, decisionAction, resource)
		public := p.ReadRule(subject, decisionAction, resource)
		if result.Outcome != public.Outcome || result.Revision != public.Revision || (result.Record == nil) != (public.Record == nil) ||
			result.Record != nil && *result.Record != *public.Record {
			t.Fatalf("restore read changed public projection: %+v %+v", result, public)
		}
		return result, restorable
	}
	person, restorable := read(f.appA, rule.Resource)
	if !restorable || person.Outcome != wire.RuleReadOutcomeFound || person.Revision != f.revision(t) {
		t.Fatalf("explicit permit: %+v %v", person, restorable)
	}
	edit := RuleEdit{By: f.panel, Permit: &rule.Permit, Exact: true}
	bound, err := p.ApplyFirstUseAllow(t.Context(), person.Revision, []wire.PolicyRule{rule}, edit, operatorQ1, []string{operatorQ1}, authorize)
	if err != nil || bound.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(bound, err)
	}
	saved, restorable := read(f.appA, rule.Resource)
	if restorable || saved.Outcome != wire.RuleReadOutcomeFound || saved.Revision == person.Revision || saved.Revision != bound.Revision {
		t.Fatalf("bound permit: %+v %v", saved, restorable)
	}
	result, err := p.ChangeRuleContext(t.Context(), person.Revision, f.appB, decisionAction, rule.Resource, edit, authorize)
	if err != nil || result.Outcome != wire.PolicyEditOutcomeConflict {
		t.Fatalf("stale copy committed: %+v %v", result, err)
	}
	if missing, restorable := read(f.appB, rule.Resource); restorable || missing.Outcome != wire.RuleReadOutcomeUnknown {
		t.Fatalf("absent rule: %+v %v", missing, restorable)
	}
	if err := p.Set(f.appB, decisionAction, rule.Resource, false); err != nil {
		t.Fatal(err)
	}
	if block, restorable := read(f.appB, rule.Resource); !restorable || block.Outcome != wire.RuleReadOutcomeFound || block.Record.Rule.Permit {
		t.Fatalf("name-keyed Block: %+v %v", block, restorable)
	}
	if err := os.WriteFile(p.path, []byte(`{"profile":"rights-decisions@10"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// A write by another program takes effect when the folder's notice is
	// read, which under load can come between two reads; CheckState takes
	// the file now, as a caller with its own notice of the change does.
	//unchecked: the unreadable state is the point; the reads below check it
	p.CheckState(t.Context())
	if unreadable, restorable := read(f.appA, rule.Resource); restorable || unreadable.Outcome != wire.RuleReadOutcomeUnavailable || unreadable.Revision != "" {
		t.Fatalf("unreadable policy: %+v %v", unreadable, restorable)
	}
}

func TestLegacyHostPermitWaitsForRuntimeAdoption(t *testing.T) {
	f := newMetaFixture(t)
	p := f.p
	t.Cleanup(p.Close)
	if err := p.ConfigureDefaults(f.appA.Account, []AccountDefault{{Name: "host-default", Action: decisionAction, Resource: "host:default"}}, nil); err != nil {
		t.Fatal(err)
	}
	permit := true
	result, err := p.ChangeRule(f.revision(t), f.appA, decisionAction, "host:x",
		RuleEdit{By: f.panel, Permit: &permit, Why: "native pairing agreement", Exact: true}, func() error { return nil })
	if err != nil || result.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(result, err)
	}
	if err := p.Set(f.appA, decisionAction, "credential:x", true); err != nil {
		t.Fatal(err)
	}
	if err := p.Set(f.appB, decisionAction, "host:x", false); err != nil {
		t.Fatal(err)
	}
	requireHostDecision(t, p, f.appA, "host:x", wire.DecisionOutcomePermitted)
	if _, restorable := p.ReadRuleForRestore(t.Context(), f.appA, decisionAction, "host:x"); !restorable {
		t.Fatal("standalone legacy rule lost its name-keyed behavior")
	}

	serving := map[string]string{"x": "B1"}
	reads := 0
	p.CurrentHostBinding = func(name string) (string, bool) {
		reads++
		return serving[name], true
	}
	if err := p.EnableRevisionDecisions("host adoption startup fixture"); err != nil {
		t.Fatal(err)
	}
	legacy, _, err := p.readDecision()
	if err != nil || legacy.Profile != orderedDecisionProfile {
		t.Fatalf("early configure did not keep the legacy profile: %+v %v", legacy, err)
	}
	requireHostDecision(t, p, f.appA, "host:x", wire.DecisionOutcomeUnavailable)
	requireHostDecision(t, p, f.appA, "credential:x", wire.DecisionOutcomePermitted)
	requireHostDecision(t, p, f.appB, "host:x", wire.DecisionOutcomeDenied)
	requireHostDecision(t, p, f.appA, "host:default", wire.DecisionOutcomePermitted)
	if reads != 0 {
		t.Fatalf("pre-adoption decisions consulted the serving view %d times", reads)
	}
	permitRead, restorable := p.ReadRuleForRestore(t.Context(), f.appA, decisionAction, "host:x")
	if restorable || permitRead.Outcome != wire.RuleReadOutcomeFound || permitRead.Record == nil ||
		permitRead.Record.Why != "native pairing agreement" || permitRead.Revision != f.revision(t) {
		t.Fatalf("legacy permit restore: %+v %v", permitRead, restorable)
	}
	if block, restorable := p.ReadRuleForRestore(t.Context(), f.appB, decisionAction, "host:x"); !restorable ||
		block.Record == nil || block.Record.Rule.Permit {
		t.Fatalf("legacy Block restore: %+v %v", block, restorable)
	}
	raw := hostDecisionBytes(t, p)
	if err := p.AdoptHostBindings(t.Context(), nil); !errors.Is(err, errHostBindingUnavailable) || !bytes.Equal(raw, hostDecisionBytes(t, p)) {
		t.Fatalf("unproved startup view changed state: %v", err)
	}
	requireHostDecision(t, p, f.appA, "host:x", wire.DecisionOutcomeUnavailable)
	if err := p.AdoptHostBindings(t.Context(), serving); err != nil {
		t.Fatal(err)
	}
	requireHostDecision(t, p, f.appA, "host:x", wire.DecisionOutcomePermitted)
	serving["x"] = "B2"
	requireHostDecision(t, p, f.appA, "host:x", wire.DecisionOutcomeNotGranted)
	if err := p.Set(f.appA, decisionAction, "host:x", true); err != nil {
		t.Fatal(err)
	}
	requireHostDecision(t, p, f.appA, "host:x", wire.DecisionOutcomePermitted)
	if person, restorable := p.ReadRuleForRestore(t.Context(), f.appA, decisionAction, "host:x"); !restorable ||
		person.Outcome != wire.RuleReadOutcomeFound {
		t.Fatalf("new explicit permit restore: %+v %v", person, restorable)
	}
}

// The order behind a loaded failure of the test above: another program
// rewrites the state, a restore read still takes the held bytes because the
// folder's notice has not been read, the notice ends the hold, and the next
// read finds the file unreadable. Each read reports the revision of the
// bytes it read; neither mixes the two.
func TestRuleReadsAroundAnOutsideWriteEachKeepTheirRevision(t *testing.T) {
	quiet := t.TempDir()
	saved := armDecisionHold
	// A hold on a quiet folder stands for a notice not yet read.
	armDecisionHold = func(string) (*watch.DirHold, error) {
		return watch.NativeDirHold(quiet, []string{filepath.Join(quiet, "never")})
	}
	t.Cleanup(func() { armDecisionHold = saved })
	f := newMetaFixture(t)
	p := f.p
	t.Cleanup(p.Close)
	if err := p.Set(f.appA, decisionAction, "host:x", true); err != nil {
		t.Fatal(err)
	}
	before, _ := p.ReadRuleForRestore(t.Context(), f.appA, decisionAction, "host:x")
	if before.Outcome != wire.RuleReadOutcomeFound {
		t.Fatalf("before: %+v", before)
	}
	if err := os.WriteFile(p.path, []byte(`{"profile":"rights-decisions@10"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	restore, restorable := p.ReadRuleForRestore(t.Context(), f.appA, decisionAction, "host:x")
	if restore.Outcome != wire.RuleReadOutcomeFound || restore.Revision != before.Revision || !restorable {
		t.Skipf("no held bytes here; every read takes the file: %+v", restore)
	}
	p.held.drop() // the folder's notice is read
	public := p.ReadRule(f.appA, decisionAction, "host:x")
	if public.Outcome != wire.RuleReadOutcomeUnavailable || public.Revision != "" {
		t.Fatalf("read after the notice: %+v", public)
	}
}
