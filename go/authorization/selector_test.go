package authorization

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/listen"
	rights "github.com/openabstractions/abstraction-rights/go"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/client"
	"github.com/openabstractions/abstraction-rights/go/service/enforce"
)

const nativeProfile = "example.native/targets@1"
const nativeAction = "example.native/read"

func nativeTarget(op, name string) []byte {
	return wire.EncodeRequest(&wire.Request{Op: op, Name: name})
}
func nativeSelection(kind wire.ResourceSelectorKind, name string) wire.PermissionSelection {
	s := wire.PermissionSelection{Permission: wire.PermissionKey{Action: nativeAction, ResourceProfile: nativeProfile}, Selector: wire.ResourceSelector{Kind: kind}}
	if kind == wire.ResourceSelectorKindOne {
		s.Selector.Target = nativeTarget("request", name)
	}
	return s
}
func selectorNativeFixture(t *testing.T) (*rights.DecisionPolicy, *wire.SelectorAuthorizationClient, *client.SelectorOperator, wire.Subject) {
	t.Helper()
	p, endpoint, s := selectorNativeFixtureWith(t, bytes.Equal, nil, nil)
	return p, wire.NewSelectorAuthorizationClient(listen.FrameClient{Endpoint: endpoint}), client.NewSelectorOperatorWithTransport(listen.FrameClient{Endpoint: endpoint}), s
}

// selectorNativeFixtureWith serves the native test permission with the given
// target comparison, legacy links and legacy enforcer, and returns its endpoint.
func selectorNativeFixtureWith(t *testing.T, equal func([]byte, []byte) bool, links []rights.LegacyEquivalence, enforcer AuthorizeEnforcer) (*rights.DecisionPolicy, string, wire.Subject) {
	t.Helper()
	if runtime.GOOS == "darwin" {
		t.Skip("native Program evidence unavailable")
	}
	definition := wire.SelectorPermissionDefinition{Definition: wire.PermissionDefinition{Action: nativeAction, OwnerContract: "example.native/reader@2", Operations: []string{"example.native/reader@2#Read"}, ResourceProfile: nativeProfile, ResourceType: "example.Target", EnforcedBy: []string{"example.native/reader@2"}, Disclosure: "Read test target", Lifecycle: "Captured test target", FirstUse: wire.PermissionFirstUseNone, Served: true}, Label: "Read", SupportedSelectors: []wire.ResourceSelectorKind{wire.ResourceSelectorKindOne, wire.ResourceSelectorKindAll}, FirstUseSelectors: []wire.ResourceSelectorKind{wire.ResourceSelectorKindOne, wire.ResourceSelectorKindAll}, Collection: "example.native/targets@1", AllEffect: "Every current and future test target", RequestType: "example.Request"}
	base, err := rights.NewDefinitionCatalog(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := base.WithSelectors([]wire.SelectorPermissionDefinition{definition}, map[string]rights.ResourceProfile{nativeProfile: {AllowAll: true, Prepare: func(raw []byte) ([]byte, error) {
		v, err := wire.DecodeRequest(raw)
		if err != nil || v.Op != "request" || v.Name == "" {
			return nil, errors.New("captured evidence is not a request")
		}
		return nativeTarget("captured", v.Name), nil
	}, Validate: func(raw []byte) bool {
		v, err := wire.DecodeRequest(raw)
		return err == nil && v.Op == "captured" && v.Name != "" && bytes.Equal(raw, nativeTarget(v.Op, v.Name))
	}, Equal: equal}}, nil, links)
	if err != nil {
		t.Fatal(err)
	}
	p, err := rights.LoadDecisionPolicyWithDefinitions(filepath.Join(t.TempDir(), "rights.json"), []string{nativeAction}, catalog)
	if err != nil {
		t.Fatal(err)
	}
	s := nativeSubject(t)
	endpoint := listen.Endpoint(fmt.Sprintf("rights-selector-%d-%d", os.Getpid(), serial.Add(1)))
	h, err := Listen(endpoint, p, enforcer)
	if err != nil {
		t.Fatal(err)
	}
	if err = h.EnableOperator(func(context.Context, *identity.Peer) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err = h.EnableSelectorEnforcer(func(_ context.Context, peer *identity.Peer, selection wire.PermissionSelection) bool {
		actual, err := enforce.SubjectFromPeer(peer)
		return err == nil && actual == s && selection.Permission == definitionKey(definition)
	}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- h.Serve(context.Background()) }()
	t.Cleanup(func() {
		h.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("host did not drain")
		}
	})
	return p, endpoint, s
}
func definitionKey(d wire.SelectorPermissionDefinition) wire.PermissionKey {
	return wire.PermissionKey{Action: d.Definition.Action, ResourceProfile: d.Definition.ResourceProfile}
}
func TestSelectorNativeDiscoveryEditsAndGuardedBatch(t *testing.T) {
	_, reader, operator, subject := selectorNativeFixture(t)
	ctx := context.Background()
	defs, err := reader.WithContext(ctx).ListPermissionDefinitions("", 1)
	if err != nil || defs.Outcome != wire.PolicyPageOutcomePage || len(defs.Definitions) != 1 || !defs.Complete {
		t.Fatal(defs, err)
	}
	rules, err := operator.ListSelectorRulesContext(ctx, "", 64)
	if err != nil {
		t.Fatal(err)
	}
	all := nativeSelection(wire.ResourceSelectorKindAll, "")
	edit, err := operator.SetSelectorRuleContext(ctx, rules.Revision, wire.SelectorRule{Subject: subject, Selection: all, Permit: true}, 0, "native test")
	if err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(edit, err)
	}
	one := nativeSelection(wire.ResourceSelectorKindOne, "alpha")
	block, err := operator.SetSelectorRuleContext(ctx, edit.Revision, wire.SelectorRule{Subject: subject, Selection: one, Permit: false}, 0, "block alpha")
	if err != nil || block.Outcome != wire.PolicyEditOutcomeApplied || len(block.Current) != 1 {
		t.Fatal(block, err)
	}
	key := all.Permission
	request := wire.CheckBatchRequest{ExpectedRevision: block.Revision, CollectionAdmission: &key, Resources: []wire.ConcreteResource{{Permission: key, Target: nativeTarget("captured", "alpha")}, {Permission: key, Target: nativeTarget("captured", "beta")}}}
	decision, err := reader.WithContext(ctx).CheckBatchFor(subject, request)
	if err != nil || decision.Outcome != wire.BatchCheckOutcomeChecked || *decision.CollectionOutcome != wire.DecisionOutcomePermitted || decision.Outcomes[0] != wire.DecisionOutcomeDenied || decision.Outcomes[1] != wire.DecisionOutcomePermitted {
		t.Fatal(decision, err)
	}
	request.ExpectedRevision = edit.Revision
	decision, err = reader.WithContext(ctx).CheckBatchFor(subject, request)
	if err != nil || decision.Outcome != wire.BatchCheckOutcomeConflict || len(decision.Outcomes) != 0 {
		t.Fatal(decision, err)
	}
	// Apps cannot submit captured target evidence through a direct request.
	request.ExpectedRevision = ""
	decision, err = reader.WithContext(ctx).CheckBatch(request)
	if err != nil || decision.Outcome != wire.BatchCheckOutcomeInvalid {
		t.Fatal(decision, err)
	}
	canonical := block.Current[0].Rule.Selection
	retained, err := operator.ReadSelectorRuleContext(ctx, subject, canonical)
	if err != nil || retained.Outcome != wire.RuleReadOutcomeFound {
		t.Fatal(retained, err)
	}
	removed, err := operator.RemoveSelectorRuleContext(ctx, retained.Revision, subject, canonical)
	if err != nil || removed.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(removed, err)
	}
	request.ExpectedRevision = removed.Revision
	decision, err = reader.WithContext(ctx).CheckBatchFor(subject, request)
	if err != nil || decision.Outcomes[0] != wire.DecisionOutcomePermitted {
		t.Fatal(decision, err)
	}
	stale, err := operator.SetSelectorRuleContext(ctx, removed.Revision, wire.SelectorRule{Subject: subject, Selection: one, Permit: true}, 0, "")
	if err != nil || stale.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(stale, err)
	}
	stale, err = operator.RemoveSelectorRuleContext(ctx, removed.Revision, subject, canonical)
	if err != nil || stale.Outcome != wire.PolicyEditOutcomeConflict {
		t.Fatal(stale, err)
	}
}

func TestSelectorBatchEditKeepsLaterRules(t *testing.T) {
	_, _, operator, subject := selectorNativeFixture(t)
	ctx := t.Context()
	page, err := operator.ListSelectorRulesContext(ctx, "", 64)
	if err != nil || page.Outcome != wire.PolicyPageOutcomePage {
		t.Fatal(page, err)
	}
	second := subject
	second.Program = filepath.Join(t.TempDir(), "other.exe")
	alpha := nativeSelection(wire.ResourceSelectorKindOne, "alpha")
	beta := nativeSelection(wire.ResourceSelectorKindOne, "beta")
	set := wire.SelectorRulesEdit{ExpectedRevision: page.Revision, Why: "batch test", Set: []wire.SelectorRule{
		{Subject: subject, Selection: alpha, Permit: true},
		{Subject: second, Selection: beta, Permit: true},
	}}
	saved, err := operator.EditSelectorRulesContext(ctx, set)
	if err != nil || saved.Outcome != wire.PolicyEditOutcomeApplied || saved.Set != 2 || saved.Origin == "" {
		t.Fatal(saved, err)
	}
	// The person's later edit disowns the old batch even when its values
	// are identical.
	later, err := operator.SetSelectorRuleContext(ctx, saved.Revision, set.Set[0], 0, set.Why)
	if err != nil || later.Outcome != wire.PolicyEditOutcomeApplied || later.Revision == saved.Revision {
		t.Fatal(later, err)
	}
	page, err = operator.ListSelectorRulesContext(ctx, "", 64)
	if err != nil || len(page.Records) != 2 {
		t.Fatal(page, err)
	}
	undo := wire.SelectorRulesEdit{ExpectedRevision: saved.Revision}
	for _, row := range page.Records {
		undo.Remove = append(undo.Remove, wire.SelectorRuleKey{Subject: row.Rule.Subject, Selection: row.Rule.Selection, Origin: saved.Origin})
	}
	stale, err := operator.EditSelectorRulesContext(ctx, undo)
	if err != nil || stale.Outcome != wire.PolicyEditOutcomeConflict || stale.Revision != later.Revision || stale.Removed != 0 {
		t.Fatal(stale, err)
	}
	undo.ExpectedRevision = stale.Revision
	foreign := undo.Remove[0]
	foreign.Subject.Account = "foreign-account"
	withForeign := undo
	withForeign.Remove = append(withForeign.Remove, foreign)
	forbidden, err := operator.EditSelectorRulesContext(ctx, withForeign)
	if err != nil || forbidden.Outcome != wire.PolicyEditOutcomeForbidden || forbidden.Removed != 0 {
		t.Fatal(forbidden, err)
	}
	result, err := operator.EditSelectorRulesContext(ctx, undo)
	if err != nil || result.Outcome != wire.PolicyEditOutcomeApplied || result.Removed != 1 || result.Kept != 1 {
		t.Fatal(result, err)
	}
	page, err = operator.ListSelectorRulesContext(ctx, "", 64)
	if err != nil || len(page.Records) != 1 || page.Records[0].Rule.Subject != subject || !page.Records[0].Rule.Permit {
		t.Fatal(page, err)
	}
}
