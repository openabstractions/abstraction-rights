package rights

import (
	"context"
	"encoding/json"
	"slices"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// ReturnOwnProgram gives path, one of OA's own operator programs, back the
// installed rules a publisher move took from it. A runtime that could not
// read its own publisher treats OA's signature as another publisher's and
// moves the operator's rules; an operator started from an unsigned build
// then decides by its path and holds none of them. A rule of the bound
// publisher subject is copied to path when installed names its action and
// resource or registered reports it as a rule OA writes for a registered
// application, and a typed rule when installed names its action, unless path
// already holds a rule on the same target. A Block replaces a permit there. The publisher subject keeps its
// rules, and the binding is dropped. The audit records the edit with the
// cause "publisher". It reports whether anything changed.
func (p *DecisionPolicy) ReturnOwnProgram(ctx context.Context, path wire.Subject, installed []wire.PolicyRule, registered func(action, resource string) bool) (bool, error) {
	if !nativePathSubject(path) {
		return false, nil
	}
	changed := false
	var outcome decisionSaveOutcome
	err := p.saveContext(withAuditCause(ctx, AuditCausePublisher), func(data []byte) ([]byte, error) {
		changed = false
		f, err := p.decodeDecision(data)
		if err != nil {
			return nil, err
		}
		if !returnOwnRules(&f, path, installed, registered) {
			return data, nil
		}
		changed = true
		f.Profile = DecisionProfile
		return json.Marshal(f)
	}, &outcome)
	return changed && err == nil, err
}

// returnOwnRules copies path's installed and registered rules from its bound publisher
// subject to path and drops the binding. It reports whether f changed.
func returnOwnRules(f *decisionFile, path wire.Subject, installed []wire.PolicyRule, registered func(action, resource string) bool) bool {
	publisher, ok := publisherBound(*f, path)
	if !ok {
		return false
	}
	installs := func(action, resource string, typed bool) bool {
		return slices.ContainsFunc(installed, func(r wire.PolicyRule) bool {
			return r.Action == action && (typed || r.Resource == resource)
		})
	}
	key := keyOnce()
	var rules []decisionRule
	for _, r := range f.Rules {
		if IsMetaRule(r.Action, r.Resource) || !installs(r.Action, r.Resource, false) && !registered(r.Action, r.Resource) ||
			!sameTarget(decisionRule{Subject: r.Subject}, publisher, "", "", key) {
			continue
		}
		held := func(own decisionRule) bool {
			return own.Action == r.Action && own.Resource == r.Resource && sameTarget(own, path, r.Action, r.Resource, key)
		}
		at := slices.IndexFunc(f.Rules, held)
		r.Subject = path
		switch {
		case at < 0:
			rules = append(rules, r)
		case !r.Permit && f.Rules[at].Permit:
			f.Rules[at] = r
		}
	}
	f.Rules = mergeConverted(append(f.Rules, rules...))
	var typed []selectorRule
	for _, r := range f.SelectorRules {
		if r.Subject != publisher || !installs(r.Selection.Permission.Action, "", true) {
			continue
		}
		own := r
		own.Subject = path
		own.Selection = cloneSelection(r.Selection)
		if !slices.ContainsFunc(f.SelectorRules, func(s selectorRule) bool { return selectorRuleKey(s) == selectorRuleKey(own) }) {
			typed = append(typed, own)
		}
	}
	if typed != nil {
		f.SelectorRules = mergeSelectorRules(append(f.SelectorRules, typed...))
	}
	f.PublisherBindings = slices.DeleteFunc(f.PublisherBindings, func(b publisherBinding) bool {
		return b.Account == path.Account && samePathName(b.Program, path.Program)
	})
	if len(f.PublisherBindings) == 0 {
		f.PublisherBindings = nil
	}
	return true
}
