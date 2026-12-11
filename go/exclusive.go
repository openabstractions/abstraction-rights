package rights

import (
	"context"
	"errors"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// ErrExclusiveHeld refuses a permit on a resource whose exclusive action
// another subject of the same account already holds.
var ErrExclusiveHeld = errors.New("rights: another app holds this permit")

// Exclusive reports a defined action of which at most one subject holds a
// permit on any one resource.
func (c *DefinitionCatalog) Exclusive(action string) bool {
	if c == nil {
		return false
	}
	_, ok := c.definitions[action]
	return ok && c.exclusive[action]
}

type exclusiveKey struct{ account, action, resource string }

// exclusiveConflict refuses next when it adds a permit on an exclusive
// action's resource that another subject also holds a permit on. A state
// that already held two such permits before this change is left to the
// person: the change is refused only for the permits it adds.
func exclusiveConflict(catalog *DefinitionCatalog, prev, next decisionFile) error {
	if catalog == nil {
		return nil
	}
	held := map[exclusiveKey][]wire.Subject{}
	for _, r := range next.Rules {
		if r.Permit && catalog.Exclusive(r.Action) {
			k := exclusiveKey{r.Subject.Account, r.Action, r.Resource}
			held[k] = append(held[k], r.Subject)
		}
	}
	before := map[exclusiveKey]map[wire.Subject]bool{}
	for _, r := range prev.Rules {
		if r.Permit && catalog.Exclusive(r.Action) {
			k := exclusiveKey{r.Subject.Account, r.Action, r.Resource}
			if before[k] == nil {
				before[k] = map[wire.Subject]bool{}
			}
			before[k][r.Subject] = true
		}
	}
	for k, subjects := range held {
		if len(subjects) < 2 {
			continue
		}
		for _, s := range subjects {
			if !before[k][s] {
				return ErrExclusiveHeld
			}
		}
	}
	return nil
}

// ExclusiveHolder reports the subject of account that holds a permit for
// the exclusive action on resource. A caller asks nothing of the person
// for a resource another subject holds.
func (p *DecisionPolicy) ExclusiveHolder(ctx context.Context, account, action, resource string) (wire.Subject, bool, error) {
	if !p.Definitions.Exclusive(action) {
		return wire.Subject{}, false, nil
	}
	file, _, err := p.readDecisionContext(ctx)
	if err != nil {
		return wire.Subject{}, false, err
	}
	for _, r := range file.Rules {
		if r.Permit && r.Action == action && r.Resource == resource && r.Subject.Account == account {
			return r.Subject, true, nil
		}
	}
	return wire.Subject{}, false, nil
}

// ExclusiveRefused reports whether account holds a block rule for the
// exclusive action on resource: the person answered Never allow.
func (p *DecisionPolicy) ExclusiveRefused(ctx context.Context, account, action, resource string) (bool, error) {
	file, _, err := p.readDecisionContext(ctx)
	if err != nil {
		return false, err
	}
	for _, r := range file.Rules {
		if !r.Permit && r.Action == action && r.Resource == resource && r.Subject.Account == account {
			return true, nil
		}
	}
	return false, nil
}
