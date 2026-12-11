//go:build oa_identitytest && windows

package rights

import (
	"context"
	"testing"

	"github.com/openabstractions/abstraction-identity/go/trustedpath"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

const retainedMessageAction = "abstraction.facade/application.message"

// retainedFixture is a publisher fixture whose policy also knows the message
// action, with the app pinned to its first unsigned image by a live call.
func retainedFixture(t *testing.T) (*publisherFixture, wire.Subject, []byte) {
	t.Helper()
	f := newPublisherFixture(t)
	policy, err := LoadDecisionPolicy(f.state, []string{publisherAction, retainedMessageAction})
	if err != nil {
		t.Fatal(err)
	}
	policy.OwnPublisher = f.policy.OwnPublisher
	f.policy = policy
	first := f.builds["unsigned"]
	install(t, f.app, first)
	path := f.pathSubject(f.app)
	for _, rule := range []struct {
		action, resource string
		permit           bool
	}{{publisherAction, "chat", true}, {retainedMessageAction, "app:B", true}, {retainedMessageAction, "app:Blocked", false}} {
		if err := f.policy.Set(path, rule.action, rule.resource, rule.permit); err != nil {
			t.Fatal(err)
		}
	}
	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("first image: %s", got)
	}
	stop()
	if pin, ok := f.pinOf(t); !ok || pin.Image != buildHash(first) {
		t.Fatalf("pin %+v %v, want the first image", pin, ok)
	}
	f.policy.AskChangedProgram = func(context.Context, wire.Subject, string, AppImage) bool {
		t.Fatal("a kept message's decision asked the person")
		return false
	}
	return f, path, first
}

func (f *publisherFixture) retained(path wire.Subject, receiver string, image []byte) wire.DecisionOutcome {
	decision, err := f.policy.DecideRetainedMessageContext(context.Background(), path, receiver, buildHash(image), int64(len(image)))
	if (err != nil) != (decision.Outcome == wire.DecisionOutcomeUnavailable) {
		panic("a kept message's decision is unavailable exactly when its sender's image waits")
	}
	return decision.Outcome
}

func machineOwnedApp(t *testing.T, app string) {
	t.Helper()
	saved := appTrustedExecutable
	appTrustedExecutable = func(program string, owners trustedpath.Owners) error {
		if samePathName(program, app) {
			return nil
		}
		return saved(program, owners)
	}
	t.Cleanup(func() { appTrustedExecutable = saved })
}

// A kept message whose sender's image at its path changed to one AppContinues
// accepts decides by the path's permits, through a chain of updates and a
// rollback, and the decision moves no pin.
func TestRetainedDecisionFollowsAcceptedContinuation(t *testing.T) {
	f, path, first := retainedFixture(t)
	machineOwnedApp(t, f.app)
	second, third := appBuild(t, "unsigned-retained-2"), appBuild(t, "unsigned-retained-3")
	for _, image := range [][]byte{second, third} {
		install(t, f.app, image)
		if got := f.retained(path, "app:B", image); got != wire.DecisionOutcomePermitted {
			t.Fatalf("an accepted update's kept message: %s", got)
		}
		if got := f.retained(path, "app:Blocked", image); got != wire.DecisionOutcomeDenied {
			t.Fatalf("an accepted update escaped the Block: %s", got)
		}
		if pin, ok := f.pinOf(t); !ok || pin.Image != buildHash(first) {
			t.Fatalf("a kept message's decision moved the pin: %+v", pin)
		}
	}
	// A live call of the third image moves the pin; the first image back at
	// the path is a rollback the same rule accepts.
	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("third image live: %s", got)
	}
	stop()
	if pin, ok := f.pinOf(t); !ok || pin.Image != buildHash(third) {
		t.Fatalf("pin after the live call: %+v", pin)
	}
	install(t, f.app, first)
	if got := f.retained(path, "app:B", first); got != wire.DecisionOutcomePermitted {
		t.Fatalf("a rollback's kept message: %s", got)
	}
	if pin, ok := f.pinOf(t); !ok || pin.Image != buildHash(third) {
		t.Fatalf("a rollback's kept decision moved the pin: %+v", pin)
	}
}

// When only the image stands between a kept message and its permit, the
// message waits: Unavailable. A Block still refuses and a missing permit
// still answers not granted. A live caller with the changed image is decided
// as before.
func TestRetainedImageOnlyMismatchWaits(t *testing.T) {
	f, path, first := retainedFixture(t)
	second := appBuild(t, "unsigned-retained-wait")
	// The file changed and nothing accepted it: an unaccepted program.
	install(t, f.app, second)
	for receiver, want := range map[string]wire.DecisionOutcome{
		"app:B":       wire.DecisionOutcomeUnavailable,
		"app:Blocked": wire.DecisionOutcomeDenied,
		"app:None":    wire.DecisionOutcomeNotGranted,
	} {
		if got := f.retained(path, receiver, second); got != want {
			t.Fatalf("kept message to %s with an unaccepted image: %s, want %s", receiver, got, want)
		}
	}
	// A live caller of an image the pin does not name keeps its permits off.
	f.policy.AskChangedProgram = func(context.Context, wire.Subject, string, AppImage) bool { return true }
	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "not_granted" {
		t.Fatalf("a live caller with a changed image: %s", got)
	}
	stop()
	// The pin moved before the reading: a live call of an accepted image
	// moves it while the reading still names the first image.
	machineOwnedApp(t, f.app)
	peer, stop = connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("an accepted image's live call: %s", got)
	}
	stop()
	if pin, ok := f.pinOf(t); !ok || pin.Image != buildHash(second) {
		t.Fatalf("pin after the accepted live call: %+v", pin)
	}
	if got := f.retained(path, "app:B", first); got != wire.DecisionOutcomeUnavailable {
		t.Fatalf("a reading older than the pin: %s", got)
	}
	if got := f.retained(path, "app:B", second); got != wire.DecisionOutcomePermitted {
		t.Fatalf("a fresh reading after the pin moved: %s", got)
	}
}
