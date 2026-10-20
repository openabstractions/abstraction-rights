// Package client binds an explicitly selected rights decision service.
package client

import (
	"context"
	"errors"
	"github.com/openabstractions/abstraction-identity/listen"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"time"
)

type Subject = wire.Subject
type Decision = wire.Decision
type RevisionDecision = wire.RevisionDecision

// The runtime supplies endpoint and server image to the provider it starts.
const (
	EndpointVariable      = "ABSTRACTION_RIGHTS_ENDPOINT"
	ServerProgramVariable = "ABSTRACTION_RIGHTS_SERVER_PROGRAM"
)

// Client calls authorization@1 (facade ResolveRightsAuthorization): exact
// action and resource strings through DecideContext, DecideForContext,
// DecideForAtLeastRevisionContext and ListActionDescriptionsContext.
// authorization@2's typed permissions and selectors are the generated
// SelectorAuthorizationClient that ResolveRightsAuthorizationV2 returns, and a
// receiving service enforces with enforce.Require (rulings 2026-11-24
// generated-only-3, 7).
type Client struct{ transport listen.FrameClient }

// NewWithTransport retains the caller's endpoint, server trust and waiting limits.
func NewWithTransport(transport listen.FrameClient) *Client {
	return &Client{transport: transport.WithDefaults(5*time.Second, 1<<20)}
}

func (c *Client) DecideContext(ctx context.Context, action, resource string) (Decision, error) {
	if e := ctx.Err(); e != nil {
		return Decision{}, e
	}
	v, e := wire.NewAuthorizationClient(c.transport.WithContext(ctx)).Decide(action, resource)
	return checked(v, e)
}
func (c *Client) DecideForContext(ctx context.Context, subject Subject, action, resource string) (Decision, error) {
	if e := ctx.Err(); e != nil {
		return Decision{}, e
	}
	v, e := wire.NewAuthorizationClient(c.transport.WithContext(ctx)).DecideFor(subject, action, resource)
	return checked(v, e)
}

type authorizationExchange func([]byte) ([]byte, error)

func (exchange authorizationExchange) ExchangeFrame(frame []byte) ([]byte, error) {
	return exchange(frame)
}

// DecideForOnReadyConnectionContext sends one request after the independent server
// proof and session hello succeed. The session itself conveys no permission.
// An absent listener returns immediately. The verified hello and exchange
// both remain bounded by ctx.
func (c *Client) DecideForOnReadyConnectionContext(ctx context.Context, subject Subject, action, resource string) (Decision, error) {
	session, err := c.transport.OpenSession(ctx)
	if err != nil {
		return Decision{}, err
	}
	defer session.Close()
	transport := authorizationExchange(func(frame []byte) ([]byte, error) {
		return session.ExchangeFrameContext(ctx, frame)
	})
	return checked(wire.NewAuthorizationClient(transport).DecideFor(subject, action, resource))
}
func checked(v Decision, e error) (Decision, error) {
	if e != nil {
		return Decision{}, e
	}
	if _, valid := v.Outcome.WireName(); !valid {
		return Decision{}, errors.New("rights: unknown decision outcome")
	}
	if evaluated(v.Outcome) != (v.PolicyRevision != "") {
		return Decision{}, errors.New("rights: inconsistent decision revision")
	}
	return v, nil
}

// DecideForAtLeastRevisionContext never falls back to a method without minimum.
func (c *Client) DecideForAtLeastRevisionContext(ctx context.Context, subject Subject, action, resource, minimum string) (wire.RevisionDecision, error) {
	if e := ctx.Err(); e != nil {
		return wire.RevisionDecision{}, e
	}
	v, e := wire.NewAuthorizationClient(c.transport.WithContext(ctx)).DecideForAtLeastRevision(subject, action, resource, minimum)
	if e != nil {
		return wire.RevisionDecision{}, e
	}
	d, e := checked(v.Decision, nil)
	if e != nil {
		return wire.RevisionDecision{}, e
	}
	if (d.PolicyRevision != "") != (v.ObservedRevision != "") || len(v.ObservedRevision) > 128 {
		return wire.RevisionDecision{}, errors.New("rights: inconsistent freshness observation")
	}
	return v, nil
}

// evaluated is enforce.Evaluated, which this package's reply checks use: a
// policy decision that carries a policy revision.
func evaluated(outcome wire.DecisionOutcome) bool {
	switch outcome {
	case wire.DecisionOutcomePermitted, wire.DecisionOutcomeDenied, wire.DecisionOutcomeNotGranted, wire.DecisionOutcomeUnknownAction:
		return true
	}
	return false
}
