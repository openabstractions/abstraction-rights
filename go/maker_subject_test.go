package rights

import (
	"context"
	"strings"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// A maker is never a rights subject. The operator edit path, the one the Panel
// and the API write through, refuses a rule keyed on a maker: or dev-maker:
// value in any case and writes nothing; no lookup by a maker decides anything;
// and a maker never matches a rule written for the publisher it names.
func TestMakerNeverARuleSubject(t *testing.T) {
	f := newMetaFixture(t)
	publisher := testPublisherSubject(t, identity.Publisher{Organization: "Example Ltd", CommonName: "Example Ltd", Country: "US", Product: "Example Chat",
		OriginalName: "Chat.exe"})
	made, _ := identity.ParsePublisherSubject(publisher)
	maker, ok := made.Maker().String()
	if !ok {
		t.Fatal("the maker has no spelling")
	}
	permit := true
	if err := f.p.Set(wire.Subject{Account: f.appA.Account, Program: publisher}, decisionAction, "output:image", true); err != nil {
		t.Fatalf("the publisher's own rule: %v", err)
	}
	for _, program := range []string{maker, strings.ToUpper(maker[:6]) + maker[6:], "dev-maker:Example", "DEV-MAKER:Example"} {
		subject := wire.Subject{Account: f.appA.Account, Program: program}
		before := f.revision(t)
		rules := []wire.PolicyRule{{Subject: subject, Action: decisionAction, Resource: "output:image", Permit: true}}
		edit, err := f.p.ChangeRulesContext(context.Background(), before, rules, RuleEdit{Permit: &permit, By: f.panel}, func() error { return nil })
		if edit.Outcome == wire.PolicyEditOutcomeApplied || f.revision(t) != before {
			t.Fatalf("a rule for %q was written: %+v %v", program, edit, err)
		}
		if err := f.p.Set(subject, decisionAction, "output:image", true); err == nil {
			t.Fatalf("Set wrote a rule for %q", program)
		}
		if _, err := NormalizeDecisionSubject(subject); err == nil {
			t.Fatalf("%q normalizes as a subject", program)
		}
		if validStoredSubject(subject) {
			t.Fatalf("%q is a valid stored subject", program)
		}
		if d := f.p.Decide(subject, decisionAction, "output:image"); d.Outcome == wire.DecisionOutcomePermitted {
			t.Fatalf("%q matched the publisher's rule: %+v", program, d)
		}
	}
}
