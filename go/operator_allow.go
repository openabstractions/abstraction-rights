package rights

import (
	"context"
	"slices"
	"strings"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// MaxAppliedOperatorAnswers is the runtime Book's maximum retained occurrences.
const MaxAppliedOperatorAnswers = 4096

func validAnswerID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

type operatorAllowReceipt struct {
	id        string
	retained  []string
	bindHosts bool
	// pin is the first image pin the Allow's edit writes for the program
	// that asked (firstPinFor).
	pin *imagePin
	// replay answers an id already applied whose permits are in force as
	// applied; without it such an id is a conflict.
	replay bool
	// keepBlock answers conflict when a live Block decides any of the
	// rules, while the edit still restamps every live permit.
	keepBlock bool
}

// ApplyFirstUseAllow commits complete derived permits and their occurrence's
// success proof together. The trusted host pins the authoritative Book while
// calling it and supplies every retained ID. Ordinary setters create no proof.
// A completed ID conflicts without rewriting rights, including after revocation.
//
// An enrollment asked at first use (RIGHTS-R16) is a single meta-rule with
// no question identity, so an answerer's Undo can never reach it. Its
// completion proof is recorded as for any other allow.
func (p *DecisionPolicy) ApplyFirstUseAllow(ctx context.Context, expected string, rules []wire.PolicyRule, edit RuleEdit, id string, retained []string, authorize func() error) (wire.PolicyEdit, error) {
	work, err := p.beginDecisionEdit(ctx)
	if err != nil {
		return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeUnavailable}, err
	}
	defer work.finish()
	meta := len(rules) == 1 && IsMetaRule(rules[0].Action, rules[0].Resource)
	receipt, ok := firstUseAllowReceipt(id, retained)
	if !ok || edit.Permit == nil || !*edit.Permit || edit.PreserveOtherSetter ||
		edit.TTL != 0 || !edit.Deadline.IsZero() {
		return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeInvalid}, nil
	}
	if !meta {
		edit.QuestionID = id
	}
	receipt.bindHosts = true
	if !meta {
		if receipt.pin, err = p.firstPinFor(ctx, rules[0].Subject, edit.Asker); err != nil {
			return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeUnavailable}, err
		}
	}
	result, err := p.changeRulesBounded(ctx, work, expected, rules, edit, authorize, receipt, false, false, maxGroupedRules, nil)
	if err == nil {
		p.recordFirstPinSigner(ctx, receipt.pin)
	}
	return result, err
}

func firstUseAllowReceipt(id string, retained []string) (*operatorAllowReceipt, bool) {
	if !validAnswerID(id) || len(retained) > MaxAppliedOperatorAnswers || !slices.Contains(retained, id) {
		return nil, false
	}
	retained = slices.Clone(retained)
	slices.Sort(retained)
	for i, value := range retained {
		if !validAnswerID(value) || i > 0 && retained[i-1] == value {
			return nil, false
		}
	}
	return &operatorAllowReceipt{id: id, retained: retained}, true
}

// AppliedFirstUseAllow reads durable completion, independently of whether its
// current permits still exist. It supplies no authority to an application.
func (p *DecisionPolicy) AppliedFirstUseAllow(id string) (bool, error) {
	return p.AppliedFirstUseAllowContext(context.Background(), id)
}

// AppliedFirstUseAllowContext reads the same saved effect within the caller's lifetime.
func (p *DecisionPolicy) AppliedFirstUseAllowContext(ctx context.Context, id string) (bool, error) {
	f, _, err := p.readDecisionContext(ctx)
	return slices.Contains(f.AppliedOperatorAnswers, id), err
}

// PermitCarriesAnswer reports whether a saved permit records question id as
// its answer. The retained receipts above are bounded and drop old answers;
// the permit itself outlives them. A caller that also reads not_granted for
// that permit knows it is stale, for example bound to a host registration
// that no longer serves, and asks the person again.
func (p *DecisionPolicy) PermitCarriesAnswer(ctx context.Context, id string) (bool, error) {
	if !validAnswerID(id) {
		return false, nil
	}
	f, _, err := p.readDecisionContext(ctx)
	return slices.ContainsFunc(f.Rules, func(r decisionRule) bool { return r.Permit && r.QuestionID == id }), err
}

// Only the complete retained provider setup effect crosses two legacy
// resources. Catalogue membership belongs to native occurrence admission.
func providerFirstUseRules(rules []wire.PolicyRule) bool {
	if len(rules) != 2 || rules[0].Action != "abstraction.credentials/apply" || rules[1].Action != "abstraction.inference/complete" {
		return false
	}
	name, ok := strings.CutPrefix(rules[0].Resource, "credential:")
	return ok && name != "" && rules[1].Resource == "host:"+name
}
