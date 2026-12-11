package rights

import (
	"context"
	"errors"
	"maps"
	"slices"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

const (
	boxOwnSource = "box-own"
	boxOwnAction = "abstraction.facade/application.message_retain"
)

// BoxOwn is one box application's compiled own-row default: App's boxes may
// keep their own chats when Proved accepts the call's native evidence.
type BoxOwn struct {
	App    string
	Proved func(context.Context, wire.Subject) bool
}

// ConfigureBoxOwn binds the compiled own-row decision for the boxes of each
// listed app to the runtime owner's per-call native evidence. Each app's own
// Proved reaches only its own app:<app> rows (RULING-2026-12-05-batch-2
// 7(c)). Configure once before exposing the policy or initializing revision
// decisions. The owner's revision label versions its list of apps as it
// versions each Proved. Proved must look only at evidence the in-process
// receiving owner sealed after verifying the live box.
func (p *DecisionPolicy) ConfigureBoxOwn(apps []BoxOwn) error {
	if len(apps) == 0 || p.boxOwn != nil || p.revisionConfiguration != "" {
		return errors.New("rights: box-own proof configuration is invalid or frozen")
	}
	configured := make(map[string]func(context.Context, wire.Subject) bool, len(apps))
	for _, a := range apps {
		if !identity.ValidBoxApp(a.App) || a.Proved == nil || configured[a.App] != nil {
			return errors.New("rights: box-own proof configuration is invalid or frozen")
		}
		configured[a.App] = a.Proved
	}
	p.boxOwn = configured
	p.decoded.reset()
	return nil
}

// CompiledDefaults lists the metadata of the defaults configured in this
// engine, in app order. Each actual decision still needs the evidence
// required by its rule.
func (p *DecisionPolicy) CompiledDefaults() []wire.CompiledDefault {
	defaults := []wire.CompiledDefault{}
	for _, app := range p.BoxOwnApplications() {
		defaults = append(defaults, wire.CompiledDefault{Name: boxOwnSource, Action: boxOwnAction, Resource: "app:" + app})
	}
	return defaults
}

// BoxOwnApplications are the box applications ConfigureBoxOwn set, sorted.
// The owner's revision label names them (RULING-2026-12-05-big-batch 1.1).
func (p *DecisionPolicy) BoxOwnApplications() []string {
	return slices.Sorted(maps.Keys(p.boxOwn))
}

// decideBoxOwn is the final legacy decision step for a native admission.
// The preceding evaluation owns rules, blocks and refusal outcomes. A wire
// explanation lacks the receiver's native evidence and uses its existing
// closed explanation vocabulary.
func (p *DecisionPolicy) decideBoxOwn(ctx context.Context, subject wire.Subject, request wire.LegacyOperationRequest, decision wire.Decision) wire.Decision {
	if decision.Outcome != wire.DecisionOutcomeNotGranted || decision.PolicyRevision == "" ||
		request.LegacyAction != boxOwnAction || request.ConcreteOperation != nil ||
		subject.Account != p.native.Account || ctx.Err() != nil {
		return decision
	}
	app, workspace, ok := identity.ParseBoxSubject(subject.Program)
	proved := p.boxOwn[app]
	if !ok || proved == nil || request.LegacyResource != "app:"+app || workspace == "" || !proved(ctx, subject) || ctx.Err() != nil {
		return decision
	}
	decision.Outcome = wire.DecisionOutcomePermitted
	if p.Logger != nil {
		p.Logger.InfoContext(ctx, "rights decision",
			"source", boxOwnSource, "outcome", decision.Outcome.String(), "action", request.LegacyAction,
			"resource", request.LegacyResource, "policy_revision", decision.PolicyRevision)
	}
	return decision
}
