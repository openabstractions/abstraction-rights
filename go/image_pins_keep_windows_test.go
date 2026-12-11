//go:build oa_identitytest && windows

package rights

import (
	"context"
	"testing"

	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// A new unsigned image at a pinned path asks and keeps every permit and Block
// stored and switched off; Don't allow then removes the permits with one
// removal under the image cause and pins the new image.
func TestNewUnsignedImageAsksThenDenyDropsPermitsAndKeepsBlocks(t *testing.T) {
	f := newPublisherFixture(t)
	f.restart(t)
	path := f.pathSubject(f.app)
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

	second := appBuild(t, "unsigned-2")
	install(t, f.app, second)
	peer, stop = connect(t, f.app)
	defer stop()
	for _, resource := range []string{"borrow", "chat"} {
		if got := f.require(t, peer, resource); got != "not_granted" {
			t.Fatalf("%s after a new image: %s", resource, got)
		}
	}
	if got := f.require(t, peer, "blocked"); got != "denied" {
		t.Fatalf("the Block after a new image: %s", got)
	}
	if pin, ok := f.pinOf(t); !ok || pin.Image != buildHash(f.builds["unsigned"]) {
		t.Fatalf("Ask moved the pin: %+v %v", pin, ok)
	}
	if after := len(f.stateFile(t).Rules); after != 3 || len(causes) != 0 {
		t.Fatalf("Ask changed rules or removed receipts: %d %v", after, causes)
	}
	if changed, err := f.policy.ResolveChangedProgram(context.Background(), path, buildHash(f.builds["unsigned"]), buildHash(second), false); err != nil || !changed {
		t.Fatalf("Don't allow = %v, %v", changed, err)
	}
	for _, resource := range []string{"borrow", "chat"} {
		if got := f.require(t, peer, resource); got != "not_granted" {
			t.Fatalf("%s after Don't allow: %s", resource, got)
		}
	}
	if got := f.require(t, peer, "blocked"); got != "denied" {
		t.Fatalf("the Block after Don't allow: %s", got)
	}
	if pin, ok := f.pinOf(t); !ok || pin.Image != buildHash(second) {
		t.Fatalf("re-pin %+v %v", pin, ok)
	}
	// The host clears the receipts of what an image revocation removed, and
	// only of that: the removal names its cause.
	if len(causes) != 1 || causes[0] != AuditCauseImage {
		t.Fatalf("removal causes %v", causes)
	}
	if after := len(f.stateFile(t).Rules); after != 1 {
		t.Fatalf("rules after Don't allow: %d", after)
	}
	if err := AuditMatchesState(AuditPathFor(f.state), f.state); err != nil {
		t.Fatal(err)
	}
}
