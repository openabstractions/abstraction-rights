package rights

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// EnsureRules writes, in one change of the state file, each rule in rules
// whose target holds no rule, with edit's setter and reason. A target that
// already holds a rule at the start of the edit is skipped, including a deny
// or expired rule. A path subject a publisher took over reads that publisher's
// rule, as ReadRule does. done[i] reports that rules[i]'s target had a rule at
// the start or received one in this edit. An edit can prune expired rules. A
// rule that cannot be written (an invalid target, an uncatalogued action, a
// refused holder or permit admission) is left out and named in the returned
// error while the others are written. A failed change writes nothing and
// returns its error. Exact selects a single add-only edit that keeps every
// stored rule, including expired and typed rules. A possible Block or typed
// overlap skips that target. Unclear or refused admission fails the whole
// add-only edit with all done values false. TTL, QuestionID, Deadline and
// PreserveOtherSetter must be unset.
func (p *DecisionPolicy) EnsureRules(ctx context.Context, rules []wire.PolicyRule, edit RuleEdit, authorize func() error) ([]bool, error) {
	return p.EnsureRulesExcept(ctx, rules, edit, authorize, nil)
}

// EnsureRulesExcept is EnsureRules with a target exclusion under the state
// lock. except receives each normalized target whose admission prepared
// successfully. It may consult the receipt store and must never call the
// policy or its observers. Excluded targets still report an existing rule.
func (p *DecisionPolicy) EnsureRulesExcept(ctx context.Context, rules []wire.PolicyRule, edit RuleEdit, authorize func() error, except func(wire.PolicyRule) bool) ([]bool, error) {
	done := make([]bool, len(rules))
	work, admissionErr := p.beginDecisionEdit(ctx)
	if admissionErr != nil {
		return done, admissionErr
	}
	defer work.finish()
	if len(rules) == 0 {
		return done, nil
	}
	by, err := normalizeActor(edit.By)
	if err != nil || !validWhy(edit.Why) || edit.Permit != nil || edit.TTL != 0 || edit.QuestionID != "" ||
		!edit.Deadline.IsZero() || edit.PreserveOtherSetter || edit.HostBinding != "" && !validSuppliedHostBinding(rules, edit.HostBinding) {
		return done, errors.New("rights: invalid edit for rules written once")
	}
	if authorize == nil {
		return done, errors.New("rights: operator admission required")
	}
	if err := p.regular(); err != nil {
		return done, err
	}
	var refused []error
	refuse := func(i int, err error) {
		refused = append(refused, fmt.Errorf("rights: rule %s on %s for %s: %w", rules[i].Action, rules[i].Resource, rules[i].Subject.Program, err))
	}
	subjects := make([]wire.Subject, len(rules))
	guards := make([]func() error, len(rules))
	for i, rule := range rules {
		permit := rule.Permit
		s, err := writableSubject(rule.Subject)
		if err == nil && !ValidDecisionQuery(rule.Action, rule.Resource) {
			err = errors.New("invalid exact rule")
		}
		if err == nil {
			err = validMetaEdit(rule.Action, rule.Resource, &permit, 0)
		}
		if err == nil && permit {
			ctx, err = p.prepareMetaOperation(ctx, rule.Action, rule.Resource)
		}
		if err == nil {
			err = p.refuseHolder(s, rule.Action, rule.Resource, &permit)
		}
		if err == nil {
			guards[i], err = p.prepareLegacyPermit(ctx, s, rule.Action, rule.Resource, &permit)
		}
		if err != nil {
			refuse(i, err)
			if edit.Exact {
				return done, refused[0]
			}
			continue
		}
		subjects[i] = s
	}
	if edit.Exact {
		return p.ensureRulesAddOnly(ctx, work, rules, subjects, guards, by, edit, authorize, except)
	}
	var written []bool
	var refusedInside []error
	noWrite := errors.New("rights: rules written once without write")
	err = work.save(ctx, func(data []byte) ([]byte, error) {
		written, refusedInside = make([]bool, len(rules)), nil
		if err := authorize(); err != nil {
			return nil, err
		}
		f, err := p.decodeDecision(data)
		if err != nil {
			return nil, err
		}
		catalogue := p.catalogue(f)
		now := p.now()
		key := keyOnce()
		findRule := func(s wire.Subject, action, resource string) (decisionRule, bool) {
			if prior, found := decidingRule(f.Rules, s, action, resource, now, key); found {
				return prior, true
			}
			if bound, ok := publisherBound(f, s); ok {
				return decidingRule(f.Rules, bound, action, resource, now, key)
			}
			return decisionRule{}, false
		}
		markPrior := func(i int, rule decisionRule) {
			matches, err := p.savedHostBindingMatches(rule)
			if err != nil {
				refusedInside = append(refusedInside, err)
			}
			written[i] = matches
		}
		// Classify the whole batch against the same state. An insertion
		// can prune expired rules, including rules on later targets.
		pending := make([]int, 0, len(rules))
		for i, rule := range rules {
			if guards[i] == nil {
				continue
			}
			rule.Subject = subjects[i]
			excluded := except != nil && except(rule)
			if prior, found := findRule(rule.Subject, rule.Action, rule.Resource); found {
				markPrior(i, prior)
			} else if !excluded {
				pending = append(pending, i)
			}
		}
		changedAny := false
		for _, i := range pending {
			rule, s := rules[i], subjects[i]
			// An earlier pending entry can already have written this
			// target, including another spelling of its program.
			if prior, found := findRule(s, rule.Action, rule.Resource); found {
				markPrior(i, prior)
				continue
			}
			permit := rule.Permit
			err := guards[i]()
			if err == nil {
				err = p.refuseHolder(s, rule.Action, rule.Resource, &permit)
			}
			if err == nil && !slices.Contains(catalogue, rule.Action) {
				err = ErrUnknownRight
			}
			binding := ""
			if err == nil {
				binding, err = p.runtimeHostBinding(f, rule.Resource, permit, edit.HostBinding)
			}
			if err != nil {
				refusedInside = append(refusedInside, fmt.Errorf("rights: rule %s on %s for %s: %w", rule.Action, rule.Resource, s.Program, err))
				continue
			}
			changed, err := applyDecisionRule(&f, s, rule.Action, rule.Resource, ruleChange{permit: &permit, by: by, at: now, why: edit.Why, hostBinding: binding})
			if err != nil {
				return nil, err
			}
			written[i] = true
			changedAny = changedAny || changed
		}
		if !changedAny {
			return nil, noWrite
		}
		f.Profile = DecisionProfile
		return json.Marshal(f)
	})
	if err != nil && !errors.Is(err, noWrite) {
		return done, err
	}
	copy(done, written)
	return done, errors.Join(append(refused, refusedInside...)...)
}

// ensureRulesAddOnly evaluates and appends against the same locked state.
// A successful no-op can report saved rules; a failed change reports none.
func (p *DecisionPolicy) ensureRulesAddOnly(ctx context.Context, work *decisionEditAdmission, rules []wire.PolicyRule, subjects []wire.Subject, guards []func() error, by wire.Subject, edit RuleEdit, authorize func() error, except func(wire.PolicyRule) bool) ([]bool, error) {
	done := make([]bool, len(rules))
	noWrite := errors.New("rights: no add-only rules to write")
	err := work.save(ctx, func(data []byte) ([]byte, error) {
		if err := authorize(); err != nil {
			return nil, err
		}
		if data == nil && p.StateRequired {
			return nil, ErrDecisionStateMissing
		}
		f, err := p.decodeDecision(data)
		if err != nil {
			return nil, err
		}
		before, err := json.Marshal(f)
		if err != nil {
			return nil, err
		}
		if data != nil && !bytes.Equal(data, before) {
			return nil, errors.New("rights: decoding changes add-only decision state")
		}
		catalogue := p.catalogue(f)
		key := keyOnce()
		at := stamp(p.now())
		var added []decisionRule
		for i, rule := range rules {
			rule.Subject = subjects[i]
			if err := guards[i](); err != nil {
				return nil, err
			}
			if err := p.refuseHolder(rule.Subject, rule.Action, rule.Resource, &rule.Permit); err != nil {
				return nil, err
			}
			if !slices.Contains(catalogue, rule.Action) {
				return nil, ErrUnknownRight
			}
			excluded := except != nil && except(rule)
			bound, hasBinding := publisherBound(f, rule.Subject)
			same := func(r decisionRule) bool {
				return sameTarget(r, rule.Subject, rule.Action, rule.Resource, key) ||
					hasBinding && sameTarget(r, bound, rule.Action, rule.Resource, key)
			}
			if prior := slices.IndexFunc(f.Rules, same); prior >= 0 {
				done[i], err = p.savedHostBindingMatches(f.Rules[prior])
				if err != nil {
					return nil, err
				}
				continue
			}
			if prior := slices.IndexFunc(added, same); prior >= 0 {
				done[i], err = p.savedHostBindingMatches(added[prior])
				if err != nil {
					return nil, err
				}
				continue
			}
			if excluded || p.addOnlyOverlap(f, rule) {
				continue
			}
			if len(f.Rules)+len(f.SelectorRules)+len(added) >= MaxDecisionRules {
				return nil, errors.New("rights: rule capacity reached")
			}
			binding, err := p.runtimeHostBinding(f, rule.Resource, rule.Permit, edit.HostBinding)
			if err != nil {
				return nil, err
			}
			added = append(added, decisionRule{
				Subject: rule.Subject, Action: rule.Action, Resource: rule.Resource,
				Permit: rule.Permit, SetBy: by, SetAt: at, Why: edit.Why, HostBinding: binding,
			})
			done[i] = true
		}
		if len(added) == 0 {
			return nil, noWrite
		}
		previousRules := f.Rules
		f.Rules = slices.Concat(previousRules, added)
		slices.SortFunc(f.Rules, func(a, b decisionRule) int { return strings.Compare(ruleKey(a), ruleKey(b)) })
		next, err := json.Marshal(f)
		if err != nil {
			return nil, err
		}
		var saved decisionFile
		if err := json.Unmarshal(next, &saved); err != nil {
			return nil, err
		}
		// Remove only the new exact rows to check the full saved state.
		saved.Rules = slices.DeleteFunc(saved.Rules, func(r decisionRule) bool { return slices.Contains(added, r) })
		if previousRules == nil && len(saved.Rules) == 0 {
			// Decision files distinguish an empty array from a nil slice.
			saved.Rules = nil
		}
		unchanged, err := json.Marshal(saved)
		if err != nil || !bytes.Equal(unchanged, before) {
			return nil, errors.New("rights: add-only edit changed saved decision state")
		}
		f.Profile = DecisionProfile
		return json.Marshal(f)
	})
	if err != nil && !errors.Is(err, noWrite) {
		clear(done)
		return done, err
	}
	return done, nil
}

// addOnlyOverlap covers native paths and publishers whose stored rules could
// apply to this target. It does not infer a publisher or project a typed
// selector onto a live resource.
func (p *DecisionPolicy) addOnlyOverlap(f decisionFile, rule wire.PolicyRule) bool {
	canApply := func(s wire.Subject) bool {
		return s.Account == rule.Subject.Account && (nativePathSubject(s) || publisherSubject(s))
	}
	for _, saved := range f.Rules {
		if saved.Action == rule.Action && saved.Resource == rule.Resource &&
			canApply(saved.Subject) && (!saved.Permit || saved.Expires != "") {
			return true
		}
	}
	for _, saved := range f.SelectorRules {
		if !canApply(saved.Subject) {
			continue
		}
		permission := saved.Selection.Permission
		if permission.Action == rule.Action {
			return true
		}
		// decodeDecision already required a valid stored typed definition.
		for _, link := range p.Definitions.selectors.equivalents {
			if link.Permission == permission && link.Action == rule.Action && (link.Resource == "" || link.Resource == rule.Resource) {
				return true
			}
		}
	}
	return false
}
