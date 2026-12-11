package rights

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// With the operator registrations at the 4 MiB bound, the runtime's own
// installation action and its rule, a person's yes, a revoke and a retire all
// write, the file reloads, and the next operator registration is refused.
func TestAFullRegistrationShareLeavesTheRuntimesOwnWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	p, err := LoadDecisionPolicy(path, []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	s := subject(t)
	operator := wire.Subject{Account: "operator", Program: s.Program}
	allow := func() error { return nil }
	name := strings.Repeat("n", 40)
	// The share is filled through the store in one write, with operator
	// actions whose descriptions name a long feature program: a few hundred
	// large records instead of tens of thousands of names.
	feature := wire.Subject{Account: operator.Account, Program: s.Program + strings.Repeat("p", 3000)}
	at := stamp(p.now())
	if err := p.change(func(data []byte) ([]byte, error) {
		f, err := p.decodeDecision(data)
		if err != nil {
			return nil, err
		}
		for i := 0; ; i++ {
			action := fmt.Sprintf("fill/%s%05d", name, i)
			entry := registeredAction{Action: action, By: operator, At: at}
			described := publishedDescription{Description: wire.ActionDescription{Action: action, FeatureApp: feature,
				AppLabel: strings.Repeat("l", 128), Description: strings.Repeat("d", 512), DeclaredRisk: "low"}, By: operator, At: at}
			raw, _ := json.Marshal(described)
			if p.shareFits(f, actionCost(entry)+len(raw)+1) {
				f.Actions = append(f.Actions, entry)
				f.Descriptions = append(f.Descriptions, described)
				continue
			}
			// The rest of the share takes plain actions.
			if !p.shareFits(f, actionCost(entry)) {
				break
			}
			f.Actions = append(f.Actions, entry)
		}
		f.Profile = DecisionProfile
		return json.Marshal(f)
	}); err != nil {
		t.Fatal(err)
	}
	snapshot, err := p.OperatorSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	// The probe costs what the last fill action did, so the room the fill left can never take it;
	// a shorter name fitted where the program path is longer in JSON, as on a Windows runner.
	probe := "probe/" + strings.Repeat("o", len(fmt.Sprintf("fill/%s%05d", name, 0))-len("probe/"))
	refused, err := p.EditAction(snapshot.Revision, probe, true, operator, allow)
	if err != nil || refused.Outcome != wire.ActionEditOutcomeExhausted {
		t.Fatalf("an operator registration past the share: %+v, %v", refused, err)
	}
	if !strings.Contains(ErrCatalogueFull.Error(), "The permissions store is full: registered actions and descriptions use 4 MiB.") {
		t.Fatalf("the refusal does not name the store: %v", ErrCatalogueFull)
	}

	const later = "abstraction.example/later"
	if accepted, refusedNames := p.ConfigureInstallationActions([]string{later}); len(accepted) != 1 || len(refusedNames) != 0 {
		t.Fatalf("reserve the later installation action: %v, %v", accepted, refusedNames)
	}
	if err := p.RegisterAction(later); err != nil {
		t.Fatalf("the update's installation action did not fit: %v", err)
	}
	if err := p.Set(s, later, "account", true); err != nil {
		t.Fatalf("the installation rule did not fit: %v", err)
	}
	snapshot, _ = p.OperatorSnapshot()
	permit := true
	rules := []wire.PolicyRule{{Subject: s, Action: decisionAction, Resource: "asked", Permit: true}}
	if edit, err := p.ApplyFirstUseAllow(t.Context(), snapshot.Revision, rules, RuleEdit{By: s, Permit: &permit}, operatorQ1, []string{operatorQ1}, allow); err != nil || edit.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatalf("the person's yes did not fit: %+v, %v", edit, err)
	}
	if err := p.Revoke(s, later, "account"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	snapshot, _ = p.OperatorSnapshot()
	if retired, err := p.EditAction(snapshot.Revision, "fill/"+name+"00000", false, operator, allow); err != nil || retired.Outcome != wire.ActionEditOutcomeApplied {
		t.Fatalf("retire: %+v, %v", retired, err)
	}
	reloaded, err := LoadDecisionPolicy(path, []string{decisionAction})
	if err != nil {
		t.Fatal(err)
	}
	reloaded.ConfigureInstallationActions([]string{later})
	if got := reloaded.Decide(s, decisionAction, "asked"); got.Outcome != wire.DecisionOutcomePermitted {
		t.Fatalf("the file did not reload with the person's yes: %+v", got)
	}
}
