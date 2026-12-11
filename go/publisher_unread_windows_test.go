//go:build oa_identitytest && windows

package rights

import (
	"context"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
)

// publisherPermitted installs the signed 1.0 build with the person's Allow,
// which its first proven call moves onto its publisher subject.
func publisherPermitted(t *testing.T) *publisherFixture {
	t.Helper()
	f := newPublisherFixture(t)
	install(t, f.app, f.builds["1.0"])
	if err := f.policy.Set(f.pathSubject(f.app), publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	if got := f.requireOnce(t, context.Background()); got != "permitted" {
		t.Fatalf("the allowed signed app: %s", got)
	}
	if rules := f.stateFile(t).Rules; len(rules) != 1 || rules[0].Subject.Program != publisherSubjectWant {
		t.Fatalf("the permit is not on the publisher: %+v", rules)
	}
	return f
}

// A signed app whose permit stands on its publisher and whose code check did
// not finish answers unavailable, never not_granted, and nothing is asked;
// the next call, whose check finishes, passes.
func TestAPublisherPermittedAppWhoseCheckDidNotFinishIsUnavailable(t *testing.T) {
	f := publisherPermitted(t)
	f.noQuestions(t)
	identity.IdentityTestFailCodeCheck(t, f.app, 1)
	if got := f.requireOnce(t, context.Background()); got != "unavailable" {
		t.Fatalf("a publisher-permitted app whose check did not finish: %s", got)
	}
	if got := f.requireOnce(t, context.Background()); got != "permitted" {
		t.Fatalf("the next checked call: %s", got)
	}
}

// A Block on the path still decides when the check did not finish.
func TestAPathBlockDecidesForAPublisherAppWhoseCheckDidNotFinish(t *testing.T) {
	f := publisherPermitted(t)
	if err := f.policy.Set(f.pathSubject(f.app), publisherAction, "chat", false); err != nil {
		t.Fatal(err)
	}
	f.noQuestions(t)
	identity.IdentityTestFailCodeCheck(t, f.app, 1)
	if got := f.requireOnce(t, context.Background()); got != "denied" {
		t.Fatalf("a Blocked path whose check did not finish: %s", got)
	}
}

// A signed app with no rule at all whose check did not finish is
// unavailable; its next call is not_granted, the answer that lets the caller
// ask the person.
func TestAnAppWithNoRuleWhoseCheckDidNotFinishIsAskableNextCall(t *testing.T) {
	f := newPublisherFixture(t)
	install(t, f.app, f.builds["1.0"])
	f.noQuestions(t)
	identity.IdentityTestFailCodeCheck(t, f.app, 1)
	if got := f.requireOnce(t, context.Background()); got != "unavailable" {
		t.Fatalf("an app with no rule whose check did not finish: %s", got)
	}
	if got := f.requireOnce(t, context.Background()); got != "not_granted" {
		t.Fatalf("the next checked call of an app with no rule: %s", got)
	}
}
