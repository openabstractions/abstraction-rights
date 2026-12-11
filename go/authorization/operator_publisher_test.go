package authorization

import (
	"context"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// A publisher subject (rights RIGHTS-A8) a decision converted a path's rules
// to is listed, read, set and revoked through the operator client against
// the served policy.
func TestOperatorListsReadsSetsAndRevokesAPublisherRule(t *testing.T) {
	p, _ := policy(t)
	_, _, op, _ := liveOperator(t, p, func(context.Context, *identity.Peer) error { return nil })
	native := nativeSubject(t)
	publisher := wire.Subject{Account: native.Account, Program: "publisher:Example Software Ltd;Example Software Ltd;US;;/Example Chat;Chat.exe"}
	if !identity.ValidPublisherSubject(publisher.Program) {
		t.Fatal("fixture subject")
	}
	page, err := op.ListPolicyContext(context.Background(), "", 64)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := op.SetRuleContext(context.Background(), page.Revision, wire.PolicyRule{Subject: publisher, Action: action, Resource: "x", Permit: true})
	if err != nil || applied.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal(applied, err)
	}
	page, err = op.ListPolicyContext(context.Background(), "", 64)
	if err != nil || len(page.Rules) != 1 || page.Rules[0].Subject != publisher {
		t.Fatal("list", page, err)
	}
	read, err := op.ReadRuleContext(context.Background(), publisher, action, "x")
	if err != nil || read.Outcome != wire.RuleReadOutcomeFound || read.Record.Rule.Subject != publisher {
		t.Fatal("read", read, err)
	}
	revoked, err := op.RevokeRuleContext(context.Background(), page.Revision, publisher, action, "x")
	if err != nil || revoked.Outcome != wire.PolicyEditOutcomeApplied {
		t.Fatal("revoke", revoked, err)
	}
}
