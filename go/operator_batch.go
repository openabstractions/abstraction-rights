package rights

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// ErrRuleDeadline means the delegated authority cannot cover even one more
// millisecond at the rights edit time.
var ErrRuleDeadline = errors.New("rights: delegated permission deadline passed")

const maxGroupedRules = 2

// ChangeRules writes one or two same-target, same-permit rules in a single
// conditional rights edit. The operator's explicit edit may replace opposite
// rules; a delegated caller sets PreserveOtherSetter to protect the person's
// current rule. Every precondition is checked before either member mutates.
func (p *DecisionPolicy) ChangeRules(expected string, rules []wire.PolicyRule, edit RuleEdit, authorize func() error) (wire.PolicyEdit, error) {
	return p.ChangeRulesContext(context.Background(), expected, rules, edit, authorize)
}

// ChangeRulesContext keeps the outer grouped edit within its caller's context.
func (p *DecisionPolicy) ChangeRulesContext(ctx context.Context, expected string, rules []wire.PolicyRule, edit RuleEdit, authorize func() error) (wire.PolicyEdit, error) {
	return p.changeRules(ctx, expected, rules, edit, authorize)
}

func (p *DecisionPolicy) changeRules(ctx context.Context, expected string, rules []wire.PolicyRule, edit RuleEdit, authorize func() error) (wire.PolicyEdit, error) {
	work, err := p.beginDecisionEdit(ctx)
	if err != nil {
		return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeUnavailable}, err
	}
	defer work.finish()
	return p.changeRulesBounded(ctx, work, expected, rules, edit, authorize, nil, false, false, maxGroupedRules, nil)
}

// ChangeRuleSet writes 1..64 permits for one subject, each on its own action
// and resource, in one conditional rights edit with one setter, time, reason
// and expiry. An opposite rule on a target is replaced. Every member is
// checked before any is written; a refused member writes none. An applied
// edit also returns each member's rule time as the edit wrote it, in member
// order.
func (p *DecisionPolicy) ChangeRuleSet(ctx context.Context, expected string, rules []wire.PolicyRule, edit RuleEdit, authorize func() error) (wire.PolicyEdit, []string, error) {
	if edit.Permit == nil || !*edit.Permit || edit.QuestionID != "" || edit.PreserveOtherSetter || edit.HostBinding != "" {
		return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeInvalid}, nil, nil
	}
	work, err := p.beginDecisionEdit(ctx)
	if err != nil {
		return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeUnavailable}, nil, err
	}
	defer work.finish()
	set := slices.Clone(rules)
	var written []string
	result, err := p.changeRulesBounded(ctx, work, expected, set, edit, authorize, nil, true, false, MaxPermissionEffect, func(f decisionFile, _ string) {
		written = make([]string, len(set))
		key := keyOnce()
		for i, rule := range set {
			if current, found := decidingRule(f.Rules, rule.Subject, rule.Action, rule.Resource, p.now(), key); found {
				written[i] = current.SetAt
			}
		}
	})
	if result.Outcome != wire.PolicyEditOutcomeApplied {
		written = nil
	}
	return result, written, err
}

// The caller owns work admission through preparation and the save and report.
// Set mode admits distinct action and resource pairs on heterogeneous exact
// resources; with a receipt it is remote pairing. Legacy fanout admits one
// action over distinct exact resources, one rule per target.
func (p *DecisionPolicy) changeRulesBounded(ctx context.Context, work *decisionEditAdmission, expected string, rules []wire.PolicyRule, edit RuleEdit, authorize func() error, receipt *operatorAllowReceipt, set, fanout bool, limit int, observe func(decisionFile, string)) (wire.PolicyEdit, error) {
	pairing := set
	providerSetup := receipt != nil && !pairing && providerFirstUseRules(rules)
	bindHosts := receipt != nil && receipt.bindHosts
	fanout = fanout && receipt != nil && !pairing && legacyFanout(rules)
	if len(rules) < 1 || len(rules) > limit || edit.Permit == nil || !boundedDecisionString(expected, 128) ||
		edit.TTL < 0 || edit.TTL > MaxRuleTTL || edit.TTL%time.Millisecond != 0 || !validWhy(edit.Why) ||
		(edit.QuestionID != "" && (!boundedDecisionString(edit.QuestionID, 128) || !*edit.Permit)) ||
		edit.HostBinding != "" && (!bindHosts || !validSuppliedHostBinding(rules, edit.HostBinding)) {
		return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeInvalid}, nil
	}
	by, err := normalizeActor(edit.By)
	if err != nil {
		return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeInvalid}, nil
	}
	base, err := writableSubject(rules[0].Subject)
	if errors.Is(err, ErrUnresolvedShortName) {
		return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeInvalid}, err
	}
	if err != nil {
		return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeInvalid}, nil
	}
	if pairing && receipt != nil && (!remoteSubject(base) || by.Account != base.Account) {
		return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeInvalid}, nil
	}
	for i := range rules {
		s, e := writableSubject(rules[i].Subject)
		if errors.Is(e, ErrUnresolvedShortName) {
			return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeInvalid}, e
		}
		if e != nil || s.Account != base.Account || !sameSubjectPrograms(s.Program, base.Program) || !pairing && !providerSetup && !fanout && rules[i].Resource != rules[0].Resource || rules[i].Permit != *edit.Permit ||
			!ValidDecisionQuery(rules[i].Action, rules[i].Resource) || (edit.QuestionID != "" && IsMetaRule(rules[i].Action, rules[i].Resource)) {
			return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeInvalid}, nil
		}
		if *edit.Permit {
			ctx, err = p.prepareMetaOperation(ctx, rules[i].Action, rules[i].Resource)
			if err != nil {
				return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeUnavailable}, err
			}
		}
		if err := p.refuseHolder(s, rules[i].Action, rules[i].Resource, edit.Permit); err != nil {
			if errors.Is(err, ErrMetaHolderUnavailable) {
				return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeUnavailable}, err
			}
			return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeInvalid}, nil
		}
		for j := 0; j < i; j++ {
			if rules[j].Action == rules[i].Action && (!pairing && !fanout || rules[j].Resource == rules[i].Resource) {
				return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeInvalid}, nil
			}
		}
		rules[i].Subject = s
	}
	if authorize == nil {
		return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeUnavailable}, errors.New("rights: operator admission required")
	}
	if err := p.regular(); err != nil {
		return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeUnavailable}, err
	}
	guards := make([]func() error, 0, len(rules))
	for _, rule := range rules {
		guard, err := p.prepareLegacyPermit(ctx, rule.Subject, rule.Action, rule.Resource, edit.Permit)
		if err != nil {
			return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeUnavailable}, err
		}
		guards = append(guards, guard)
	}
	result := wire.PolicyEdit{}
	noWrite := errors.New("rights: grouped edit without write")
	err = work.save(ctx, func(data []byte) ([]byte, error) {
		result = wire.PolicyEdit{}
		for _, guard := range guards {
			if err := guard(); err != nil {
				return nil, err
			}
		}
		if err := authorize(); err != nil {
			return nil, err
		}
		for _, rule := range rules {
			if err := p.refuseHolder(rule.Subject, rule.Action, rule.Resource, edit.Permit); err != nil {
				return nil, err
			}
		}
		f, err := p.decodeDecision(data)
		if err != nil {
			return nil, err
		}
		defer func() {
			if observe != nil && (result.Outcome == wire.PolicyEditOutcomeApplied || result.Outcome == wire.PolicyEditOutcomeConflict) {
				observe(f, result.Revision)
			}
		}()
		catalogue := p.catalogue(f)
		for _, rule := range rules {
			if !slices.Contains(catalogue, rule.Action) {
				result.Outcome = wire.PolicyEditOutcomeInvalid
				return nil, noWrite
			}
		}
		if applied := receipt != nil && slices.Contains(f.AppliedOperatorAnswers, receipt.id); applied || p.revision(f) != expected {
			// An answer already on record whose permits are still in force
			// is applied at the current revision; nothing is written.
			result = wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeConflict, Revision: p.revision(f)}
			if applied && receipt.replay && p.rulesInForce(f, base, rules, keyOnce()) {
				result.Outcome = wire.PolicyEditOutcomeApplied
			}
			if current, found := decidingRule(f.Rules, base, rules[0].Action, rules[0].Resource, p.now(), keyOnce()); found {
				public := publicRule(current)
				result.Current = &public
			}
			return nil, noWrite
		}
		now := p.now()
		ttl := edit.TTL
		if !edit.Deadline.IsZero() {
			if !now.Before(edit.Deadline) {
				return nil, ErrRuleDeadline
			}
			cap := edit.Deadline.Sub(now).Truncate(time.Millisecond) - time.Millisecond
			if cap < time.Millisecond {
				return nil, ErrRuleDeadline
			}
			if ttl == 0 || ttl > cap {
				ttl = cap
			}
		}
		skip := make([]bool, len(rules))
		if edit.PreserveOtherSetter || receipt != nil && receipt.keepBlock {
			key := keyOnce()
			for i, rule := range rules {
				if current, found := decidingRule(f.Rules, base, rule.Action, rule.Resource, now, key); found && !expired(current, now) {
					if !current.Permit {
						public := publicRule(current)
						result = wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeConflict, Revision: p.revision(f), Current: &public}
						return nil, noWrite
					}
					if edit.PreserveOtherSetter && !setByHolder(current, by, key) {
						skip[i] = true
					}
				}
			}
		}
		changedAny := false
		for i, rule := range rules {
			if skip[i] {
				continue
			}
			permit := rule.Permit
			binding := ""
			if bindHosts {
				binding, err = p.runtimeHostBinding(f, rule.Resource, permit, edit.HostBinding)
				if err != nil {
					return nil, err
				}
			}
			changed, err := applyDecisionRule(&f, rule.Subject, rule.Action, rule.Resource,
				ruleChange{permit: &permit, by: by, at: now, ttl: ttl, why: edit.Why, questionID: edit.QuestionID, hostBinding: binding, family: p.family(edit, rule.Action, rule.Resource)})
			if err != nil {
				return nil, err
			}
			changedAny = changedAny || changed
		}
		if receipt != nil {
			f.AppliedOperatorAnswers = slices.DeleteFunc(f.AppliedOperatorAnswers, func(id string) bool {
				_, retained := slices.BinarySearch(receipt.retained, id)
				return !retained
			})
			f.AppliedOperatorAnswers = append(f.AppliedOperatorAnswers, receipt.id)
			slices.Sort(f.AppliedOperatorAnswers)
			if err := p.addFirstPin(&f, receipt); err != nil {
				return nil, err
			}
			changedAny = true
		}
		if changedAny {
			f.Profile = DecisionProfile
		}
		result = wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeApplied, Revision: p.revision(f)}
		if current, found := decidingRule(f.Rules, base, rules[0].Action, rules[0].Resource, now, keyOnce()); found {
			public := publicRule(current)
			result.Current = &public
		}
		if !changedAny {
			return nil, noWrite
		}
		return json.Marshal(f)
	})
	if errors.Is(err, noWrite) {
		return result, nil
	}
	if errors.Is(err, ErrMetaHolder) {
		return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeInvalid}, nil
	}
	if err != nil {
		return wire.PolicyEdit{Outcome: wire.PolicyEditOutcomeUnavailable}, err
	}
	return result, nil
}

// rulesInForce reports whether each rule decides permitted for base now:
// the rule a decision uses is a live permit.
func (p *DecisionPolicy) rulesInForce(f decisionFile, base wire.Subject, rules []wire.PolicyRule, key programKeys) bool {
	now := p.now()
	for _, rule := range rules {
		current, found := decidingRule(f.Rules, base, rule.Action, rule.Resource, now, key)
		if !found || !current.Permit || expired(current, now) {
			return false
		}
	}
	return true
}
