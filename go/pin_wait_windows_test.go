//go:build oa_identitytest && windows

package rights

import (
	"context"
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/openabstractions/abstraction-identity/callwait"
	"github.com/openabstractions/abstraction-rights/go/service/enforce"
)

// pinWaitFixture is an allowed, unpinned app in a runtime that has saved
// nothing yet, so its first call waits for its pin.
func pinWaitFixture(t *testing.T) *publisherFixture {
	f, builds := foreignCodeFixture(t)
	f.allowUnpinned(t, builds["1.0"])
	f.restart(t)
	return f
}

// A caller with five seconds and a pin save of one second: the call waits
// and is decided.
func TestPinWaitTakesTheCallersTimeout(t *testing.T) {
	f := pinWaitFixture(t)
	entered, release := holdHook(t, &imagePinSaveHook)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	answered := f.answerAsync(t, ctx)
	waitEvent(t, entered, "the pin save")
	time.AfterFunc(pinSaveSpan, release)
	if got := waitEvent(t, answered, "the call"); got != "permitted" {
		t.Fatalf("a caller with time for its pin: %s", got)
	}
}

// A caller with 200 ms and a pin save that outlasts it: the call answers
// unavailable, never permitted, and the save goes on.
func TestPinWaitEndsAtTheCallersTimeout(t *testing.T) {
	f := pinWaitFixture(t)
	entered, release := holdHook(t, &imagePinSaveHook)
	peer, stop := connect(t, f.app)
	defer stop()
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	answered := make(chan error, 1)
	go func() { answered <- f.policy.Require(ctx, peer, publisherAction, "chat") }()
	waitEvent(t, entered, "the pin save")
	if err := waitEvent(t, answered, "the call"); err == nil {
		t.Fatal("a caller whose time ended during its pin save was permitted")
	} else if d := (*enforce.DecisionError)(nil); errors.As(err, &d) && d.Outcome != "unavailable" {
		t.Fatalf("a caller whose time ended during its pin save: %s", d.Outcome)
	}
	release()
	f.policy.waitPinFlights()
	if pins := f.stateFile(t).ImagePins; len(pins) != 1 {
		t.Fatalf("the save did not go on: %+v", pins)
	}
}

// hangUpCall is a received call whose caller hangs up when hangUp runs.
type hangUpCall struct{ ctx context.Context }

func (c hangUpCall) WaitContext() context.Context { return c.ctx }

// A caller with no deadline waits for its pin until it hangs up.
func TestPinWaitEndsWhenTheCallerHangsUp(t *testing.T) {
	f := pinWaitFixture(t)
	entered, release := holdHook(t, &imagePinSaveHook)
	defer release()
	life, hangUp := context.WithCancel(context.Background())
	defer hangUp()
	ctx := context.WithValue(context.Background(), callwait.Key{}, callwait.Lifetime(hangUpCall{life}))
	peer, stop := connect(t, f.app)
	defer stop()
	answered := make(chan error, 1)
	go func() { answered <- f.policy.Require(ctx, peer, publisherAction, "chat") }()
	waitEvent(t, entered, "the pin save")
	hangUp()
	if err := waitEvent(t, answered, "the call"); err == nil {
		t.Fatal("a caller that hung up was permitted")
	}
}

// A caller with no deadline, which waits for a pin until it hangs up, while a
// writer holds the state file: the pin check's state read keeps its own
// budget and the call answers.
func TestStateReadKeepsItsBudgetDuringAPinWait(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	install(t, f.app, builds["other"])
	name, err := windows.UTF16PtrFromString(f.state)
	if err != nil {
		t.Fatal(err)
	}
	held, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(held)
	f.policy.held.drop()
	// A received call with no deadline that never hangs up.
	ctx := context.WithValue(context.Background(), callwait.Key{}, callwait.Lifetime(hangUpCall{t.Context()}))
	peer, stop := connect(t, f.app)
	defer stop()
	answered := make(chan error, 1)
	go func() { answered <- f.policy.Require(ctx, peer, publisherAction, "chat") }()
	bound, cancel := context.WithTimeout(t.Context(), 20*DecisionReadBudget)
	defer cancel()
	select {
	case err := <-answered:
		if err == nil {
			t.Fatal("another signer's image decided with the pin unread")
		}
	case <-bound.Done():
		t.Fatal("the state read waited past its own budget for the held file")
	}
}

// placeCall is a received call that counts the waits run without its place.
type placeCall struct {
	hangUpCall
	unplaced chan struct{}
}

func (c placeCall) WaitUnplaced(ctx context.Context, wait func() error) error {
	c.unplaced <- struct{}{}
	return wait()
}

// A call waiting for its pin gives back its place for the wait and is
// decided when the save ends.
func TestPinWaitHoldsNoPlace(t *testing.T) {
	f := pinWaitFixture(t)
	entered, release := holdHook(t, &imagePinSaveHook)
	defer release()
	call := placeCall{hangUpCall{t.Context()}, make(chan struct{}, 1)}
	ctx, leave := callerUntilTestEnd(t)
	defer leave()
	ctx = context.WithValue(ctx, callwait.Key{}, call)
	answered := f.answerAsync(t, ctx)
	waitEvent(t, entered, "the pin save")
	waitEvent(t, call.unplaced, "the wait without its place")
	release()
	if got := waitEvent(t, answered, "the call"); got != "permitted" {
		t.Fatalf("a call that waited without its place: %s", got)
	}
}

// pinSaveSpan is how long the held pin save lasts in the caller-timeout
// test: a fifth of the caller's five seconds, so the call has room to wait.
const pinSaveSpan = time.Second
