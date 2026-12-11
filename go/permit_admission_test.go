package rights

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

func TestPermitAdmissionAllLegacyWritersAndRevocation(t *testing.T) {
	for _, writer := range []string{"set", "operator", "grouped", "responder"} {
		t.Run(writer, func(t *testing.T) {
			f := newMetaFixture(t)
			f.enroll(t, 0)
			prepared, guarded := 0, 0
			refused := errors.New("receiver changed")
			if err := f.p.ConfigurePermitAdmission(decisionAction, func(_ context.Context, s wire.Subject, selection wire.PermissionSelection) (func() error, error) {
				prepared++
				if s != normalizedFixtureSubject(t, f.appA) || selection.Permission.Action != decisionAction {
					t.Fatal(s, selection)
				}
				return func() error { guarded++; return refused }, nil
			}); err != nil {
				t.Fatal(err)
			}
			permit := true
			var err error
			switch writer {
			case "set":
				err = f.p.Set(f.appA, decisionAction, "target", true)
			case "operator":
				_, err = f.p.ChangeRule(f.revision(t), f.appA, decisionAction, "target", RuleEdit{Permit: &permit, By: f.panel}, func() error { return nil })
			case "grouped":
				_, err = f.p.ChangeRules(f.revision(t), []wire.PolicyRule{{Subject: f.appA, Action: decisionAction, Resource: "target", Permit: true}}, RuleEdit{Permit: &permit, By: f.panel}, func() error { return nil })
			case "responder":
				_, err = f.p.ChangeRuleUnderAnswer(f.holder, f.appA, decisionAction, "target", true, "answer", "", func() error { return nil })
			}
			if !errors.Is(err, refused) || prepared != 1 || guarded != 1 {
				t.Fatal(err, prepared, guarded)
			}
			if got := f.p.Decide(f.appA, decisionAction, "target"); got.Outcome == wire.DecisionOutcomePermitted {
				t.Fatal(got)
			}
			if err := f.p.Set(f.appA, decisionAction, "target", false); err != nil {
				t.Fatal(err)
			}
			if err := f.p.Revoke(f.appA, decisionAction, "target"); err != nil {
				t.Fatal(err)
			}
			if prepared != 1 || guarded != 1 {
				t.Fatal("non-permit entered provider", prepared, guarded)
			}
		})
	}
}

func TestPermitAdmissionInvalidatesTypedLegacyProfile(t *testing.T) {
	base, err := NewDefinitionCatalog(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	valid := func(raw []byte) bool {
		var value string
		return json.Unmarshal(raw, &value) == nil && boundedDecisionString(value, 1024)
	}
	definition := wire.PermissionDefinition{Action: selectorUse, OwnerContract: "example.service/user@2", Operations: []string{"example.service/user@2#Use"}, ResourceProfile: LegacyExactResourceProfile, ResourceType: "string", EnforcedBy: []string{"example.service/user@2"}, Disclosure: "Use target", Lifecycle: "Target registration", FirstUse: wire.PermissionFirstUseNone, Served: true}
	const bundleRef = "example.targets/use@1"
	bundle := wire.PermissionBundleDefinition{
		BundleRef: bundleRef, OwnerContract: definition.OwnerContract, Label: "Use target", TargetType: definition.ResourceType,
		SupportedSelectors: []wire.ResourceSelectorKind{wire.ResourceSelectorKindOne},
		Members:            []wire.PermissionKey{{Action: definition.Action, ResourceProfile: definition.ResourceProfile}},
		Disclosure:         "Fixture target use",
	}
	catalog, err := base.WithSelectors([]wire.SelectorPermissionDefinition{{Definition: definition, Label: "Use", Collection: "example.targets", RequestType: "string", SupportedSelectors: []wire.ResourceSelectorKind{wire.ResourceSelectorKindOne}}}, map[string]ResourceProfile{LegacyExactResourceProfile: {Prepare: func(raw []byte) ([]byte, error) {
		if !valid(raw) {
			return nil, errors.New("invalid")
		}
		return bytes.Clone(raw), nil
	}, Validate: valid, Equal: bytes.Equal}}, []wire.PermissionBundleDefinition{bundle}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := LoadDecisionPolicyWithDefinitions(filepath.Join(personfolders.TempDir(t), "policy.json"), []string{selectorUse}, catalog)
	if err != nil {
		t.Fatal(err)
	}
	f := newMetaFixture(t)
	now := time.Date(2026, 12, 1, 13, 30, 0, 0, time.UTC)
	p.Clock = func() time.Time { return now }
	selection := func(target string) wire.PermissionSelection {
		raw, _ := json.Marshal(target)
		return wire.PermissionSelection{Permission: wire.PermissionKey{Action: selectorUse, ResourceProfile: LegacyExactResourceProfile}, Selector: wire.ResourceSelector{Kind: wire.ResourceSelectorKindOne, Target: raw}}
	}
	for _, row := range []struct {
		s      wire.Subject
		target string
		permit bool
		ttl    time.Duration
	}{
		{f.appB, "target", false, time.Minute},
		{f.panel, "target", true, time.Minute},
	} {
		out, err := p.SetSelectorRuleContext(t.Context(), selectorRevision(t, p), wire.SelectorRule{Subject: row.s, Selection: selection(row.target), Permit: row.permit}, RuleEdit{By: f.panel, TTL: row.ttl, Why: "fixture selector"}, func() error { return nil })
		if err != nil || out.Outcome != wire.PolicyEditOutcomeApplied {
			t.Fatal(out, err)
		}
	}
	for _, resource := range []string{"target", "other"} {
		out, err := p.ApplyBundleContext(t.Context(), selectorRevision(t, p), f.appA, bundleRef, selection(resource).Selector,
			RuleEdit{By: f.panel, Why: "fixture bundle"}, func() error { return nil })
		if err != nil || out.Outcome != wire.PolicyEditOutcomeApplied {
			t.Fatal(out, err)
		}
	}
	permit := true
	if out, err := p.ChangeRule(selectorRevision(t, p), f.appB, selectorUse, "target", RuleEdit{By: f.panel, Permit: &permit, TTL: time.Minute, Why: "fixture exact"}, func() error { return nil }); err != nil || out.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(out, err)
	}
	if out, err := p.ChangeRule(selectorRevision(t, p), f.appB, selectorUse, "unrelated", RuleEdit{By: f.panel, Permit: &permit, TTL: time.Minute, Why: "fixture exact"}, func() error { return nil }); err != nil || out.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(out, err)
	}
	now = now.Add(time.Minute)
	before, _, err := p.readDecision()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ConfigurePermitAdmission(selectorUse, func(context.Context, wire.Subject, wire.PermissionSelection) (func() error, error) {
		return func() error { return nil }, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := p.InvalidateProviderPermitsContext(t.Context(), "target"); err != nil {
		t.Fatal(err)
	}
	after, _, err := p.readDecision()
	if err != nil || len(before.BundleOrigins) != 2 || len(after.BundleOrigins) != 1 || len(after.SelectorRules) != 2 || len(after.Rules) != 1 {
		t.Fatal(after, err)
	}
	retired := map[string]string{}
	recordRetirement := func(kind string, row any) {
		raw, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		retired[string(raw)] = kind
	}
	expected := before
	expected.Rules = slices.DeleteFunc(slices.Clone(before.Rules), func(row decisionRule) bool {
		if row.Resource != "target" || !row.Permit {
			return false
		}
		recordRetirement("rule", row)
		return true
	})
	target := selection("target").Selector.Target
	expected.SelectorRules = slices.DeleteFunc(slices.Clone(before.SelectorRules), func(row selectorRule) bool {
		if !row.Permit || !bytes.Equal(row.Selection.Selector.Target, target) {
			return false
		}
		recordRetirement("typed_rule", row)
		return true
	})
	expected.BundleOrigins = slices.DeleteFunc(slices.Clone(before.BundleOrigins), func(origin storedBundleOrigin) bool {
		return !slices.ContainsFunc(expected.SelectorRules, func(row selectorRule) bool { return row.OriginID == origin.ID })
	})
	const retirements = 3
	if len(retired) != retirements || before.AuditHead == nil || after.AuditHead == nil || after.AuditHead.Seq != before.AuditHead.Seq+retirements {
		t.Fatalf("want three retirements and three audit entries, got %d records and heads %+v to %+v", len(retired), before.AuditHead, after.AuditHead)
	}
	auditPath := AuditPathFor(p.path)
	audit, err := VerifyAuditLog(auditPath)
	if err != nil || len(audit.Entries) < retirements {
		t.Fatalf("retirement audit: %+v, error %v", audit, err)
	}
	entries := audit.Entries[len(audit.Entries)-retirements:]
	if entries[0].Prev != before.AuditHead.Hash {
		t.Fatal("retirement audit does not continue the preceding saved head")
	}
	for _, entry := range entries {
		record := string(entry.Before)
		kind, ok := retired[record]
		if !ok || entry.Kind != kind || entry.Cause != AuditCauseEdit || entry.Change != "removed" || len(entry.After) != 0 {
			t.Fatalf("unexpected retirement audit entry: %+v", entry)
		}
		delete(retired, record)
	}
	if err := AuditMatchesState(auditPath, p.path); err != nil {
		t.Fatal(err)
	}
	expected.AuditHead = after.AuditHead
	want, _ := json.Marshal(expected)
	got, _ := json.Marshal(after)
	if !bytes.Equal(want, got) {
		t.Fatalf("retirement changed protected typed or exact records: got %s want %s", got, want)
	}
	captured, err := os.ReadFile(p.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.InvalidateProviderPermitsContext(t.Context(), "target"); err != nil {
		t.Fatal(err)
	}
	repeated, err := os.ReadFile(p.path)
	if err != nil || !bytes.Equal(captured, repeated) {
		t.Fatalf("repeated retirement wrote state: %v", err)
	}
	if err := AuditMatchesState(auditPath, p.path); err != nil {
		t.Fatalf("repeated retirement changed the audit: %v", err)
	}
}

func TestPermitAdmissionRechecksPreparedTargetAndExactInvalidation(t *testing.T) {
	f := newMetaFixture(t)
	var current atomic.Int64
	current.Store(1)
	prepared, release := make(chan struct{}), make(chan struct{})
	if err := f.p.ConfigurePermitAdmission(decisionAction, func(context.Context, wire.Subject, wire.PermissionSelection) (func() error, error) {
		captured := current.Load()
		close(prepared)
		<-release
		return func() error {
			if captured != current.Load() {
				return errors.New("receiver changed")
			}
			return nil
		}, nil
	}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- f.p.Set(f.appA, decisionAction, "target", true) }()
	<-prepared
	current.Store(2)
	close(release)
	if err := <-done; err == nil {
		t.Fatal("stale prepared permit committed")
	}
	// Seed retained permits through the unchanged default provider, then reopen
	// with admission configured, as an ordinary lifecycle owner does.
	path := filepath.Join(personfolders.TempDir(t), "retained.json")
	p, err := LoadDecisionPolicy(path, []string{decisionAction, "example/other"})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		s      wire.Subject
		a, r   string
		permit bool
	}{{f.appA, decisionAction, "target", true}, {f.appB, decisionAction, "target", false}, {f.appA, decisionAction, "other", true}, {f.appA, "example/other", "target", true}} {
		if err := p.Set(row.s, row.a, row.r, row.permit); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.ConfigurePermitAdmission(decisionAction, func(context.Context, wire.Subject, wire.PermissionSelection) (func() error, error) {
		return func() error { return nil }, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := p.InvalidateProviderPermitsContext(t.Context(), "target"); err != nil {
		t.Fatal(err)
	}
	if p.Decide(f.appA, decisionAction, "target").Outcome == wire.DecisionOutcomePermitted || p.Decide(f.appB, decisionAction, "target").Outcome != wire.DecisionOutcomeDenied || p.Decide(f.appA, decisionAction, "other").Outcome != wire.DecisionOutcomePermitted || p.Decide(f.appA, "example/other", "target").Outcome != wire.DecisionOutcomePermitted {
		t.Fatal("invalidation changed unrelated rules")
	}
	if err := p.InvalidateProviderPermitsContext(t.Context(), "target"); err != nil {
		t.Fatal("idempotent replay", err)
	}
}

func TestPermitAdmissionTypedAndPreparationFailure(t *testing.T) {
	p, err := LoadDecisionPolicyWithDefinitions(filepath.Join(personfolders.TempDir(t), "policy.json"), []string{selectorUse}, testSelectorCatalog(t, true))
	if err != nil {
		t.Fatal(err)
	}
	s := subject(t)
	refused := errors.New("target unavailable")
	calls := 0
	if err := p.ConfigurePermitAdmission(selectorUse, func(context.Context, wire.Subject, wire.PermissionSelection) (func() error, error) {
		calls++
		return nil, refused
	}); err != nil {
		t.Fatal(err)
	}
	_, err = p.SetSelectorRuleContext(t.Context(), selectorRevision(t, p), wire.SelectorRule{Subject: s, Selection: testSelection(selectorUse, "alpha"), Permit: true}, RuleEdit{By: s}, func() error { return nil })
	if !errors.Is(err, refused) || calls != 1 {
		t.Fatal(err, calls)
	}
	if err := p.ConfigurePermitAdmission(selectorUse, func(context.Context, wire.Subject, wire.PermissionSelection) (func() error, error) { return nil, nil }); err == nil {
		t.Fatal("configuration replaced")
	}
}
