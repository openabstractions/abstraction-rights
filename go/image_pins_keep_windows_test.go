//go:build oa_identitytest && windows

package rights

import (
	"context"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// A new unsigned image keeps every rule of its path when the host's
// NewImageKeepsRules says yes (a developer machine), and writes one audit
// line for the carry. Without it the permits leave and the Block stays, as
// today.
func TestNewImageKeepsRulesOnDeveloperMachine(t *testing.T) {
	t.Run("developer", func(t *testing.T) { repinCase(t, true) })
	t.Run("release", func(t *testing.T) { repinCase(t, false) })
}

func repinCase(t *testing.T, developer bool) {
	f := newPublisherFixture(t)
	f.restart(t)
	path := f.pathSubject(f.app)
	asked := 0
	f.policy.NewImageKeepsRules = func(program string) bool {
		asked++
		return developer && program == path.Program
	}
	install(t, f.app, f.builds["unsigned"])
	var causes []string
	f.policy.BeforeRemoval = func(ctx context.Context, removed []wire.PolicyRule) {
		causes = append(causes, AuditCause(ctx))
	}
	runtime := wire.Subject{Account: path.Account, Program: `C:\Program Files\OpenAbstractions\tools\openabstractions.exe`}
	rules := []wire.PolicyRule{{Subject: path, Action: publisherAction, Resource: "borrow", Permit: true}}
	if _, err := f.policy.EnsureRules(context.Background(), rules, RuleEdit{By: runtime, Why: "installation"}, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	if err := f.policy.Set(path, publisherAction, "blocked", false); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "borrow"); got != "permitted" {
		t.Fatalf("first image: %s", got)
	}
	stop()
	if asked != 0 {
		t.Fatalf("the first pin asked the gate %d times", asked)
	}
	before := len(f.stateFile(t).Rules)

	second := appBuild(t, "unsigned-2")
	install(t, f.app, second)
	peer, stop = connect(t, f.app)
	defer stop()
	want := "not_granted"
	if developer {
		want = "permitted"
	}
	for _, resource := range []string{"borrow", "chat"} {
		if got := f.require(t, peer, resource); got != want {
			t.Fatalf("%s after a new image: %s, want %s", resource, got, want)
		}
	}
	if got := f.require(t, peer, "blocked"); got != "denied" {
		t.Fatalf("the Block after a new image: %s", got)
	}
	if pin, ok := f.pinOf(t); !ok || pin.Image != buildHash(second) {
		t.Fatalf("re-pin %+v %v", pin, ok)
	}
	if asked != 1 {
		t.Fatalf("the gate was asked %d times for one re-pin", asked)
	}
	// The host clears the receipts of what an image revocation removed, and
	// only of that: the removal names its cause.
	if developer && len(causes) != 0 || !developer && (len(causes) != 1 || causes[0] != AuditCauseImage) {
		t.Fatalf("removal causes %v", causes)
	}
	after := len(f.stateFile(t).Rules)
	if developer && after != before || !developer && after != 1 {
		t.Fatalf("rules %d -> %d", before, after)
	}
	log, err := VerifyAuditLog(AuditPathFor(f.state))
	if err != nil {
		t.Fatal(err)
	}
	carries := 0
	for _, e := range log.Entries {
		if e.Cause == AuditCauseDeveloperMachine {
			carries++
			if e.Kind != "image_pin" || e.Change != "changed" || len(e.Before) == 0 || len(e.After) == 0 {
				t.Fatalf("carry audit line %+v", e)
			}
		}
	}
	if developer && carries != 1 || !developer && carries != 0 {
		t.Fatalf("%d carry audit lines", carries)
	}
	if err := AuditMatchesState(AuditPathFor(f.state), f.state); err != nil {
		t.Fatal(err)
	}
}
