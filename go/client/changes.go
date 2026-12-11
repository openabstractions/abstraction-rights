package client

import (
	"context"
	"errors"
	"time"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// Change requests (RIGHTS-O17): an operator program other than the Panel
// window requests a typed change, which the person confirms in the service's
// popup. ctx must outlive waitMS.

// RequestChangeContext requests one typed change and waits up to waitMS
// (0..30000) for the person's answer. A lost reply is uncertain: list the
// requests before asking again.
func (c *Operator) RequestChangeContext(ctx context.Context, change wire.PolicyChange, waitMS int64) (wire.ChangeRequestState, error) {
	if err := ctx.Err(); err != nil {
		return wire.ChangeRequestState{}, err
	}
	if waitMS < 0 || waitMS > 30000 || (change.ExpectedRevision != "" && !boundedOperatorString(change.ExpectedRevision, 128)) {
		return wire.ChangeRequestState{}, errors.New("rights: invalid change request")
	}
	result, err := c.changeRequestClient(ctx, waitMS).RequestChange(change, waitMS)
	if err != nil {
		return wire.ChangeRequestState{}, err
	}
	return result, validChangeState(result)
}

// ObserveChangeRequestContext waits up to waitMS (0..30000) for one request
// this program made to settle.
func (c *Operator) ObserveChangeRequestContext(ctx context.Context, id string, waitMS int64) (wire.ChangeRequestState, error) {
	if err := ctx.Err(); err != nil {
		return wire.ChangeRequestState{}, err
	}
	if waitMS < 0 || waitMS > 30000 || !boundedOperatorString(id, 128) {
		return wire.ChangeRequestState{}, errors.New("rights: invalid change request observation")
	}
	result, err := c.changeRequestClient(ctx, waitMS).ObserveChangeRequest(id, waitMS)
	if err != nil {
		return wire.ChangeRequestState{}, err
	}
	if err := validChangeState(result); err != nil {
		return wire.ChangeRequestState{}, err
	}
	if result.ID != "" && result.ID != id {
		return wire.ChangeRequestState{}, errors.New("rights: mismatched change request")
	}
	return result, nil
}

// A waiting call's transport limit grows by its observation interval, as the
// other observe clients do (listen.FrameClient.WithWait). The caller's
// context deadline, when it has one, remains the whole budget.
func (c *Operator) changeRequestClient(ctx context.Context, waitMS int64) *wire.AuthorizationOperatorClient {
	transport := c.transport.WithWait(time.Duration(waitMS) * time.Millisecond)
	return wire.NewAuthorizationOperatorClient(transport.WithContext(ctx))
}

// ListChangeRequestsContext lists the requests this program made that the
// service still holds.
func (c *Operator) ListChangeRequestsContext(ctx context.Context) (wire.ChangeRequestPage, error) {
	if err := ctx.Err(); err != nil {
		return wire.ChangeRequestPage{}, err
	}
	page, err := wire.NewAuthorizationOperatorClient(c.transport.WithContext(ctx)).ListChangeRequests()
	if err != nil {
		return wire.ChangeRequestPage{}, err
	}
	if page.Outcome != wire.PolicyPageOutcomePage && len(page.Requests) != 0 || len(page.Requests) > 64 {
		return wire.ChangeRequestPage{}, errors.New("rights: malformed change request page")
	}
	for _, request := range page.Requests {
		if err := validChangeState(request); err != nil {
			return wire.ChangeRequestPage{}, err
		}
	}
	return page, nil
}

// RequestSetRulesContext requests several permits for one app as one change
// and waits up to waitMS (0..30000) for the person's answer. An earlier
// service answers unknown_method; the caller reports that OpenAbstractions
// needs an update and sends nothing else.
func (c *Operator) RequestSetRulesContext(ctx context.Context, change wire.SetRulesChange, waitMS int64) (wire.SetRulesRequest, error) {
	if err := ctx.Err(); err != nil {
		return wire.SetRulesRequest{}, err
	}
	if waitMS < 0 || waitMS > 30000 || len(change.Rules) == 0 || len(change.Rules) > 64 || (change.ExpectedRevision != "" && !boundedOperatorString(change.ExpectedRevision, 128)) {
		return wire.SetRulesRequest{}, errors.New("rights: invalid set request")
	}
	result, err := c.changeRequestClient(ctx, waitMS).RequestSetRules(change, waitMS)
	if err != nil {
		return wire.SetRulesRequest{}, err
	}
	return result, validSetRequest(result)
}

// ListSetRulesRequestsContext lists the set requests this program made that
// the service still holds.
func (c *Operator) ListSetRulesRequestsContext(ctx context.Context) (wire.SetRulesRequestPage, error) {
	if err := ctx.Err(); err != nil {
		return wire.SetRulesRequestPage{}, err
	}
	page, err := wire.NewAuthorizationOperatorClient(c.transport.WithContext(ctx)).ListSetRulesRequests()
	if err != nil {
		return wire.SetRulesRequestPage{}, err
	}
	if page.Outcome != wire.PolicyPageOutcomePage && len(page.Requests) != 0 || len(page.Requests) > 64 {
		return wire.SetRulesRequestPage{}, errors.New("rights: malformed set request page")
	}
	for _, request := range page.Requests {
		if err := validSetRequest(request); err != nil {
			return wire.SetRulesRequestPage{}, err
		}
	}
	return page, nil
}

// validSetRequest checks that a held set request carries its set beside a
// state with no change.
func validSetRequest(s wire.SetRulesRequest) error {
	if s.State.Change != nil || (s.State.ID != "") != (s.Change != nil) {
		return errors.New("rights: malformed set request")
	}
	return validChangeState(s.State)
}

// validChangeState checks that a change comes only with a held request's id,
// and that every state only a held request has carries the id. A set request
// reads with no change.
func validChangeState(s wire.ChangeRequestState) error {
	held := s.ID != ""
	if held && !boundedOperatorString(s.ID, 128) || !held && s.Change != nil {
		return errors.New("rights: malformed change request")
	}
	switch s.Outcome {
	case wire.ChangeRequestOutcomeApplied, wire.ChangeRequestOutcomePending, wire.ChangeRequestOutcomeRefused, wire.ChangeRequestOutcomeExpired:
		if !held {
			return errors.New("rights: malformed change request")
		}
	case wire.ChangeRequestOutcomeUnknown, wire.ChangeRequestOutcomeForbidden:
		if held {
			return errors.New("rights: malformed change request")
		}
	}
	return nil
}
