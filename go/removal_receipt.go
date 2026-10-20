package rights

import (
	"encoding/json"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// removedPermits compares stored exact targets on the two sides of a checked
// edit. It includes expired permits and tests for a surviving rule of either
// value. Publisher adoption and program aliases keep a target when its rule
// survives in the new spelling. Remote pairing and typed selectors have no
// automatic receipt targets.
func removedPermits(data, next []byte) []wire.PolicyRule {
	var before, after decisionFile
	if len(data) == 0 || json.Unmarshal(data, &before) != nil || json.Unmarshal(next, &after) != nil {
		return nil
	}
	type target struct {
		subject          wire.Subject
		action, resource string
	}
	type scope struct{ account, action, resource string }
	exact := make(map[target]bool, len(after.Rules))
	groups := make(map[scope][]decisionRule)
	for _, rule := range after.Rules {
		exact[target{rule.Subject, rule.Action, rule.Resource}] = true
		name := scope{rule.Subject.Account, rule.Action, rule.Resource}
		groups[name] = append(groups[name], rule)
	}
	key := keyOnce()
	hasDirect := func(s wire.Subject, action, resource string) bool {
		if exact[target{s, action, resource}] {
			return true
		}
		for _, other := range groups[scope{s.Account, action, resource}] {
			if sameTarget(other, s, action, resource, key) {
				return true
			}
		}
		return false
	}
	hasRule := func(r wire.PolicyRule) bool {
		if hasDirect(r.Subject, r.Action, r.Resource) {
			return true
		}
		bound, ok := publisherBound(after, r.Subject)
		return ok && !IsMetaRule(r.Action, r.Resource) && hasDirect(bound, r.Action, r.Resource)
	}
	boundPaths := make(map[wire.Subject][]wire.Subject)
	for _, binding := range before.PublisherBindings {
		publisher := wire.Subject{Account: binding.Account, Program: binding.Publisher}
		path := wire.Subject{Account: binding.Account, Program: binding.Program}
		boundPaths[publisher] = append(boundPaths[publisher], path)
	}
	var removed []wire.PolicyRule
	emitted := make(map[wire.PolicyRule]bool)
	add := func(r wire.PolicyRule) {
		if !emitted[r] {
			removed = append(removed, r)
			emitted[r] = true
		}
	}
	for _, prior := range before.Rules {
		if !prior.Permit || remoteSubject(prior.Subject) {
			continue
		}
		rule := publicRule(prior)
		if hasRule(rule) {
			continue
		}
		add(rule)
		for _, path := range boundPaths[rule.Subject] {
			pathRule := rule
			pathRule.Subject = path
			if !hasRule(pathRule) {
				add(pathRule)
			}
		}
	}
	return removed
}
