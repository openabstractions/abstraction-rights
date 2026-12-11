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
}

// ApplyFirstUseAllow commits complete derived permits and their occurrence's
// success proof together. The trusted host pins the authoritative Book while
// calling it and supplies every retained ID. Ordinary setters create no proof.
// A completed ID conflicts without rewriting rights, including after revocation.
//
// An enrollment asked at first use (RIGHTS-R16) is the one exception to a
// permanent permit: its single meta-rule carries exactly MetaRuleLapse, as
// the operator UI writes it, and no question identity, so an answerer's
// Undo can never reach it. Its completion proof is recorded as for any
// other allow.
func (p *DecisionPolicy) ApplyFirstUseAllow(ctx context.Context, expected string, rules []wire.PolicyRule, edit RuleEdit, id string, retained []string, authorize func() error) (wire.PolicyEdit, error) {
	work, err := p.beginDecisionEdit(ctx)
	if err != nil {
		return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeUnavailable}, err
	}
	defer work.finish()
	meta := len(rules) == 1 && IsMetaRule(rules[0].Action, rules[0].Resource)
	receipt, ok := firstUseAllowReceipt(id, retained)
	if !ok || edit.Permit == nil || !*edit.Permit || edit.PreserveOtherSetter ||
		!(edit.TTL == 0 && !meta || meta && edit.TTL == MetaRuleLapse) || !edit.Deadline.IsZero() {
		return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeInvalid}, nil
	}
	if !meta {
		edit.QuestionID = id
	}
	receipt.bindHosts = true
	return p.changeRulesBounded(ctx, work, expected, rules, edit, authorize, receipt, false, false, maxGroupedRules, nil)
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
