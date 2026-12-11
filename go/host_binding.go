package rights

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/service/enforce"
)

const hostDecisionProfile = "rights-decisions@9"

var errHostBindingUnavailable = errors.New("rights: current host binding unavailable")

// ErrHostBindingUnavailable refuses a host permit while the runtime has not
// published the host's current binding. A caller may write again after the
// next publication.
var ErrHostBindingUnavailable = errHostBindingUnavailable

func hostResourceName(resource string) (string, bool) {
	name, host := strings.CutPrefix(resource, "host:")
	return name, host && name != ""
}

func validRuleHostBinding(resource string, permit bool, binding string) bool {
	_, host := hostResourceName(resource)
	return permit && host && boundedDecisionString(binding, 128)
}

// One supplied binding can cover only one named host. Credential and Block
// entries can share a batch but never take host provenance.
func validSuppliedHostBinding(rules []wire.PolicyRule, binding string) bool {
	if !boundedDecisionString(binding, 128) {
		return false
	}
	var host string
	for _, rule := range rules {
		name, named := hostResourceName(rule.Resource)
		if !rule.Permit || !named {
			continue
		}
		if host != "" && host != name {
			return false
		}
		host = name
	}
	return host != ""
}

func (p *DecisionPolicy) readHostBinding(name string) (binding string, known bool) {
	if p.CurrentHostBinding == nil {
		return "", false
	}
	binding, known = p.CurrentHostBinding(name)
	return binding, known && (binding == "" || boundedDecisionString(binding, 128))
}

// A runtime that supplies the serving view must adopt the old file before it
// can use a legacy host permit. The stored rule cannot prove its original host.
func (p *DecisionPolicy) hostAdoptionPending(f decisionFile) bool {
	return p.CurrentHostBinding != nil && f.Profile != hostDecisionProfile
}

// runtimeHostBinding is read at the actual edit, after the existing
// authorizer. A supplied binding must still be the current one.
func (p *DecisionPolicy) runtimeHostBinding(f decisionFile, resource string, permit bool, supplied string) (string, error) {
	name, host := hostResourceName(resource)
	if !permit || !host {
		return "", nil
	}
	current, ok := p.readHostBinding(name)
	switch {
	case f.Profile != hostDecisionProfile:
		return "", fmt.Errorf("%w: the decisions are not adopted (%s)", errHostBindingUnavailable, f.Profile)
	case !ok:
		return "", fmt.Errorf("%w: the serving view of %s is not ready", errHostBindingUnavailable, name)
	case current == "":
		return "", fmt.Errorf("%w: %s is not serving", errHostBindingUnavailable, name)
	case supplied != "" && supplied != current:
		return "", fmt.Errorf("%w: %s changed binding", errHostBindingUnavailable, name)
	}
	return current, nil
}

func (p *DecisionPolicy) savedHostBindingMatches(rule decisionRule) (bool, error) {
	if rule.HostBinding == "" {
		return true, nil
	}
	name, _ := hostResourceName(rule.Resource)
	current, known := p.readHostBinding(name)
	if !known {
		return false, errHostBindingUnavailable
	}
	return current == rule.HostBinding, nil
}

// Legacy decisions ignore a mismatched permit without weakening applicable
// Blocks, including when another spelling of the same program has a rule.
func (p *DecisionPolicy) decidingHostRule(ctx context.Context, f decisionFile, subject wire.Subject, action, resource string, now time.Time, key programKeys) (rule decisionRule, found, bindingKnown, mismatch bool) {
	rule, found, bindingKnown, mismatch = p.decidingStoredHostRule(ctx, f, subject, action, resource, now, key)
	if found && p.revoking(rule) {
		// A rule being revoked reads as absent: a Block on another rule
		// still denies, and a default can still decide.
		return decisionRule{}, false, bindingKnown, mismatch
	}
	return rule, found, bindingKnown, mismatch
}

// revoking reports a stored rule the host is revoking (Revoking).
func (p *DecisionPolicy) revoking(r decisionRule) bool {
	return p.Revoking != nil && p.Revoking(r.Subject, r.Action, r.Resource)
}

func (p *DecisionPolicy) decidingStoredHostRule(ctx context.Context, f decisionFile, subject wire.Subject, action, resource string, now time.Time, key programKeys) (rule decisionRule, found, bindingKnown, mismatch bool) {
	name, host := hostResourceName(resource)
	if !host {
		rule, found := decidingRule(f.Rules, subject, action, resource, now, key)
		return rule, found, true, false
	}
	if p.HostDamaged != nil && p.HostDamaged(name) {
		rule, found := decidingRule(f.Rules, subject, action, resource, now, key)
		blocked := found && !rule.Permit && !expired(rule, now)
		return rule, found, blocked, false
	}
	if p.hostAdoptionPending(f) {
		rule, found := decidingRule(f.Rules, subject, action, resource, now, key)
		return rule, found, !found || !rule.Permit || expired(rule, now), false
	}
	expected, selected := enforce.ExpectedHostBinding(ctx, name)
	var current string
	var known, read bool
	rule, found = decidingMatchingRule(f.Rules, subject, action, resource, now, key, func(r decisionRule) bool {
		if r.HostBinding == "" || expired(r, now) {
			return true
		}
		if !read {
			current, known = p.readHostBinding(name)
			read = true
		}
		if known && (current != "" && r.HostBinding != current || selected && r.HostBinding != expected) {
			mismatch = true
		}
		return !known || r.HostBinding == current && (!selected || r.HostBinding == expected)
	})
	return rule, found, !found || rule.HostBinding == "" || expired(rule, now) || known, mismatch
}

const hostBindingMismatch = "host_binding_mismatch"

func (p *DecisionPolicy) logHostBindingMismatch(ctx context.Context, subject wire.Subject, req wire.LegacyOperationRequest, out legacyExplanation) {
	if !out.hostBindingMismatch || out.Outcome != wire.DecisionOutcomeNotGranted || ctx.Err() != nil || p.Logger == nil {
		return
	}
	name, _ := hostResourceName(req.LegacyResource)
	p.Logger.InfoContext(ctx, "rights decision", "oa_event", hostBindingMismatch, "outcome", out.Outcome.String(),
		"action", req.LegacyAction, "resource", req.LegacyResource, "policy_revision", out.PolicyRevision,
		"program", subject.Program, "host", name)
}

// RebindHost moves permits held for one registration to its replacement.
// An empty to retires them after the stored policy has adopted host bindings.
// The serving-view owner decides whether to carry permits. The state edit
// only addresses the exact prior binding.
func (p *DecisionPolicy) RebindHost(ctx context.Context, name, from, to string) (int, error) {
	work, err := p.beginDecisionEdit(ctx)
	if err != nil {
		return 0, err
	}
	defer work.finish()
	resource := "host:" + name
	if name == "" || !boundedDecisionString(resource, 1024) || !validRuleHostBinding(resource, true, from) ||
		to != "" && !validRuleHostBinding(resource, true, to) {
		return 0, errors.New("rights: invalid host rebind")
	}
	if from == to {
		return 0, nil
	}
	changed := 0
	noWrite := errors.New("rights: no permits on the previous host binding")
	err = work.save(ctx, func(data []byte) ([]byte, error) {
		changed = 0
		f, err := p.storedHostDecision(data)
		if err != nil {
			return nil, err
		}
		if to == "" && (data == nil || f.Profile != hostDecisionProfile) {
			return nil, errHostBindingUnavailable
		}
		matches := func(rule decisionRule) bool {
			return rule.Permit && rule.Resource == resource && rule.HostBinding == from
		}
		if to == "" {
			f.Rules = slices.DeleteFunc(f.Rules, func(rule decisionRule) bool {
				if matches(rule) {
					changed++
					return true
				}
				return false
			})
		} else {
			for i := range f.Rules {
				rule := &f.Rules[i]
				if matches(*rule) {
					rule.HostBinding = to
					changed++
				}
			}
		}
		if changed == 0 {
			return nil, noWrite
		}
		return json.Marshal(f)
	})
	if errors.Is(err, noWrite) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return changed, nil
}

// AdoptHostBindings upgrades a legacy decision file once, using the serving
// registry after reconciliation. Call before serving Rights. It leaves @9
// decisions alone, including subsequent explicit name-keyed permits.
func (p *DecisionPolicy) AdoptHostBindings(ctx context.Context, current map[string]string) error {
	work, err := p.beginDecisionEdit(ctx)
	if err != nil {
		return err
	}
	defer work.finish()
	noWrite := errors.New("rights: host bindings already adopted")
	err = work.save(ctx, func(data []byte) ([]byte, error) {
		f, err := p.storedHostDecision(data)
		if err != nil {
			return nil, err
		}
		if f.Profile == hostDecisionProfile {
			return nil, noWrite
		}
		if current == nil {
			return nil, errHostBindingUnavailable
		}
		var updated []decisionRule
		if f.Rules != nil {
			updated = f.Rules[:0]
		}
		for _, rule := range f.Rules {
			name, host := hostResourceName(rule.Resource)
			if host && rule.Permit {
				binding, serves := current[name]
				if !serves {
					continue
				}
				if !validRuleHostBinding(rule.Resource, true, binding) {
					return nil, errHostBindingUnavailable
				}
				rule.HostBinding = binding
			}
			updated = append(updated, rule)
		}
		f.Rules = updated
		f.Profile = hostDecisionProfile
		return json.Marshal(f)
	})
	if errors.Is(err, noWrite) {
		return nil
	}
	return err
}

// Decode validates the complete file, then the raw representation preserves
// the saved spelling and fields unrelated to host binding.
func (p *DecisionPolicy) storedHostDecision(data []byte) (decisionFile, error) {
	f, err := p.decodeDecision(data)
	if err == nil && data != nil {
		f = decisionFile{}
		err = json.Unmarshal(data, &f)
	}
	return f, err
}
