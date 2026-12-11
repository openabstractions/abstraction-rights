//go:build oa_identitytest && windows

package rights

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/openabstractions/abstraction-identity/go/trustedpath"
)

// A decision that moves an image pin returns while an OnChange function
// waits for a lock the deciding caller holds: the change is reported apart
// from the decision. The report still runs once the caller lets go, and a
// revoke afterwards ends the permit at once.
func TestDecisionMovingAPinNeverRunsOnChangeOnItsCaller(t *testing.T) {
	f := newPublisherFixture(t)
	f.restart(t)
	install(t, f.app, f.builds["unsigned"])
	path := f.pathSubject(f.app)
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	peer, stop := connect(t, f.app)
	if got := f.require(t, peer, "chat"); got != "permitted" {
		t.Fatalf("first image: %s", got)
	}
	stop()
	saved := appTrustedExecutable
	appTrustedExecutable = func(program string, owners trustedpath.Owners) error {
		if samePathName(program, f.app) {
			return nil
		}
		return saved(program, owners)
	}
	t.Cleanup(func() { appTrustedExecutable = saved })

	var admission sync.Mutex
	reported := make(chan struct{}, 16)
	remove := f.policy.OnChange(func() {
		admission.Lock()
		admission.Unlock()
		reported <- struct{}{}
	})
	defer remove()

	second := appBuild(t, "unsigned-admin-only-2")
	install(t, f.app, second)
	peer, stop = connect(t, f.app)
	defer stop()
	decided := make(chan string, 1)
	admission.Lock()
	go func() { decided <- f.require(t, peer, "chat") }()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	select {
	case got := <-decided:
		if got != "permitted" {
			t.Fatalf("the moved image's decision: %s", got)
		}
	case <-ctx.Done():
		t.Fatal("the decision ran an OnChange function on its own caller and waits for the caller's lock")
	}
	// The pin is written by its flight after the decision.
	f.policy.waitPinFlights()
	if pin, ok := f.pinOf(t); !ok || pin.Image != buildHash(second) {
		t.Fatalf("the pin did not move: %+v %v", pin, ok)
	}
	admission.Unlock()
	select {
	case <-reported:
	case <-ctx.Done():
		t.Fatal("the pin move was never reported")
	}
	if err := f.policy.Set(path, publisherAction, "chat", false); err != nil {
		t.Fatal(err)
	}
	if got := f.require(t, peer, "chat"); got == "permitted" {
		t.Fatal("a revoked permit stayed in force")
	}
}

// A state from before pins (0.9.0: a path permit, no pin) after the app was
// updated: the first proven connection pins the image inside its decision,
// and the decision returns while an OnChange function waits for a lock the
// deciding caller holds.
func TestFirstPinFromOlderStateNeverRunsOnChangeOnItsCaller(t *testing.T) {
	f := newPublisherFixture(t)
	install(t, f.app, f.builds["unsigned"])
	path := f.pathSubject(f.app)
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	f.restart(t)
	install(t, f.app, appBuild(t, "unsigned-updated"))
	var admission sync.Mutex
	remove := f.policy.OnChange(func() {
		admission.Lock()
		admission.Unlock()
	})
	defer remove()
	peer, stop := connect(t, f.app)
	defer stop()
	decided := make(chan string, 1)
	admission.Lock()
	go func() { decided <- f.require(t, peer, "chat") }()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	select {
	case got := <-decided:
		if got != "permitted" {
			t.Fatalf("the updated program's first connection: %s", got)
		}
	case <-ctx.Done():
		t.Fatal("the first pin ran an OnChange function on its own caller")
	}
	admission.Unlock()
	if _, ok := f.pinOf(t); !ok {
		t.Fatal("the first proven connection did not pin")
	}
}
