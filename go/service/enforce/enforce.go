// Package enforce holds the helpers a receiving service uses to enforce a
// rights decision: the subject a peer's proof names, the one decision a
// service requires, and the refusal it returns (rulings 2026-11-24
// generated-only-3, 7(a)). Services call them; an application does not.
package enforce

import (
	"context"
	"errors"
	"fmt"

	identity "github.com/openabstractions/abstraction-identity"
	"github.com/openabstractions/abstraction-identity/listen"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/client"
)

// SubjectFromPeer is identity.SubjectOf at listen.Program, the proof a
// receiving service requires, in this contract's Subject. Its serialized
// result remains an attributed assertion at the decision service.
func SubjectFromPeer(peer *identity.Peer) (wire.Subject, error) {
	s, e := identity.SubjectOf(peer, listen.Program)
	if e != nil {
		return wire.Subject{}, e
	}
	return wire.Subject{Account: s.Account, Program: s.Program}, nil
}

var ErrNotPermitted = errors.New("rights: not permitted")

// Evaluated reports a policy decision carrying a policy revision. Boundary
// errors and unknown enum values carry no policy decision. Only permitted
// authorizes access; an evaluated refusal still refuses.
func Evaluated(outcome wire.DecisionOutcome) bool {
	switch outcome {
	case wire.DecisionOutcomePermitted, wire.DecisionOutcomeDenied, wire.DecisionOutcomeNotGranted, wire.DecisionOutcomeUnknownAction:
		return true
	}
	return false
}

// PermittedOrNotGranted reports a known permit or a missing grant. A caller
// may continue to its separate admission checks in either case. Only a
// permitted outcome authorizes access through Rights itself.
func PermittedOrNotGranted(outcome wire.DecisionOutcome) bool {
	switch outcome {
	case wire.DecisionOutcomePermitted, wire.DecisionOutcomeNotGranted:
		return true
	default:
		return false
	}
}

type DecisionError struct {
	Outcome        string
	PolicyRevision string
}

// DecisionOutcome reads the generated outcome vocabulary from the published
// string field. An unrecognized word returns the enum's invalid zero value.
func (e *DecisionError) DecisionOutcome() wire.DecisionOutcome {
	if e == nil {
		return 0
	}
	outcome, _ := wire.ParseDecisionOutcome(e.Outcome)
	return outcome
}

func (e *DecisionError) Error() string {
	return fmt.Sprintf("rights: %s (policy %s)", e.Outcome, e.PolicyRevision)
}
func (e *DecisionError) Unwrap() error { return ErrNotPermitted }

// Require is a native enforcement helper over the authorization@1 client c.
// Only the decision point's permitted result succeeds. Every refusal or transport failure stops resource access.
func Require(ctx context.Context, c *client.Client, peer *identity.Peer, action, resource string) error {
	subject, e := SubjectFromPeer(peer)
	if e != nil {
		return e
	}
	v, e := c.DecideForContext(ctx, subject, action, resource)
	if e != nil {
		return e
	}
	if v.Outcome != wire.DecisionOutcomePermitted {
		return &DecisionError{v.Outcome.String(), v.PolicyRevision}
	}
	return nil
}
