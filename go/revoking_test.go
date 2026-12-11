package rights

import (
	"context"
	"path/filepath"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/internal/personfolders"
)

// A rule the host names in Revoking reads as absent in every decision
// method and in the operator's lists, while it is still stored.
func TestRevokingRuleIsAbsentInEveryDecisionMethod(t *testing.T) {
	p, e := LoadDecisionPolicy(filepath.Join(personfolders.TempDir(t), "decisions.json"), []string{decisionAction})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(p.Close)
	if err := p.EnableRevisionDecisions("revoking fixture"); err != nil {
		t.Fatal(err)
	}
	s := subject(t)
	if err := p.Set(s, decisionAction, "kept", true); err != nil {
		t.Fatal(err)
	}
	if err := p.Set(s, decisionAction, "revoked", true); err != nil {
		t.Fatal(err)
	}
	p.Revoking = func(_ wire.Subject, action, resource string) bool {
		return action == decisionAction && (resource == "revoked" || resource == "revoked-block")
	}
	ctx := context.Background()
	methods := map[string]func(resource string) wire.DecisionOutcome{
		"DecideContext": func(r string) wire.DecisionOutcome { return p.DecideContext(ctx, s, decisionAction, r).Outcome },
		"DecideForAtLeastRevisionContext": func(r string) wire.DecisionOutcome {
			return p.DecideForAtLeastRevisionContext(ctx, s, decisionAction, r, "").Decision.Outcome
		},
		"CheckLegacyOperationContext": func(r string) wire.DecisionOutcome {
			return p.CheckLegacyOperationContext(ctx, s, wire.LegacyOperationRequest{LegacyAction: decisionAction, LegacyResource: r}).Outcome
		},
		"CheckLegacyOperationAtLeastRevisionContext": func(r string) wire.DecisionOutcome {
			return p.CheckLegacyOperationAtLeastRevisionContext(ctx, s, wire.LegacyOperationRequest{LegacyAction: decisionAction, LegacyResource: r}, "").Decision.Outcome
		},
		"ExplainForContext": func(r string) wire.DecisionOutcome { return p.ExplainForContext(ctx, s, decisionAction, r).Outcome },
	}
	for name, decide := range methods {
		if got := decide("kept"); got != wire.DecisionOutcomePermitted {
			t.Errorf("%s: the kept rule reads %v", name, got)
		}
		if got := decide("revoked"); got != wire.DecisionOutcomeNotGranted {
			t.Errorf("%s: the rule being revoked reads %v, want not_granted", name, got)
		}
	}
	if explained := p.ExplainForContext(ctx, s, decisionAction, "revoked"); explained.Source != nil && *explained.Source == wire.DecisionSourceOwnRule {
		t.Error("ExplainFor still names the rule being revoked as the deciding rule")
	}
	for name, snapshot := range map[string]func() (PolicySnapshot, error){"OperatorSnapshot": p.OperatorSnapshot} {
		got, err := snapshot()
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range got.Rules {
			if r.Resource == "revoked" {
				t.Errorf("%s lists the rule being revoked", name)
			}
		}
	}
	all, err := p.RevokingSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	listed := false
	for _, r := range all.Rules {
		listed = listed || r.Resource == "revoked"
	}
	if !listed {
		t.Error("RevokingSnapshot leaves out the rule the host still has to revoke")
	}

	if got := p.ReadRule(s, decisionAction, "revoked").Outcome; got != wire.RuleReadOutcomeUnknown {
		t.Errorf("ReadRule reads the rule being revoked as %v", got)
	}

	// A Block being revoked reads as absent; a standing Block on a resource
	// Revoking does not name still denies.
	if err := p.Set(s, decisionAction, "revoked-block", false); err != nil {
		t.Fatal(err)
	}
	for name, decide := range methods {
		if got := decide("revoked-block"); got != wire.DecisionOutcomeNotGranted {
			t.Errorf("%s: the Block being revoked reads %v, want not_granted", name, got)
		}
	}
	if err := p.Set(s, decisionAction, "blocked", false); err != nil {
		t.Fatal(err)
	}
	if got := p.DecideContext(ctx, s, decisionAction, "blocked").Outcome; got != wire.DecisionOutcomeDenied {
		t.Errorf("a standing Block reads %v", got)
	}
}
