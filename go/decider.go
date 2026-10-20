package rights

import (
	"context"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/service/enforce"
)

// Require decides one exact rule in this process for the caller a receiving
// service bound, with the same result shape as enforce.Require: nil for
// permitted, a *enforce.DecisionError for every other decision outcome, and the
// evidence error when the peer carries no Program proof. The subject comes from
// enforce.SubjectFromPeer. Each call reads the policy file afresh; no decision is
// cached. A host that serves its own resource services decides through this
// method and needs no enforcer designation.
func (p *DecisionPolicy) Require(ctx context.Context, peer *identity.Peer, action, resource string) error {
	finish := p.lifetime.beginRead()
	if finish == nil {
		return &enforce.DecisionError{Outcome: wire.DecisionOutcomeUnavailable.String()}
	}
	defer finish()
	if p.guardsDeferredChange(ctx) {
		return &enforce.DecisionError{Outcome: wire.DecisionOutcomeUnavailable.String()}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	subject, err := enforce.SubjectFromPeer(peer)
	if err != nil {
		return err
	}
	decision := p.checkLegacyOperationAdmitted(WithBoundPeer(ctx, peer), subject, wire.LegacyOperationRequest{LegacyAction: action, LegacyResource: resource})
	if decision.Outcome != wire.DecisionOutcomePermitted {
		return &enforce.DecisionError{Outcome: decision.Outcome.String(), PolicyRevision: decision.PolicyRevision}
	}
	return nil
}
