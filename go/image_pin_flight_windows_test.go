//go:build oa_identitytest && windows

package rights

import (
	"context"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// holdHook sets *hook to wait until release is closed; entered receives
// once per run. The hook is cleared when the test ends.
func holdHook(t *testing.T, hook *func()) (entered chan struct{}, release func()) {
	t.Helper()
	entered, gate := make(chan struct{}, 8), make(chan struct{})
	*hook = func() {
		entered <- struct{}{}
		<-gate
	}
	once := sync.OnceFunc(func() { close(gate) })
	t.Cleanup(func() {
		once()
		*hook = nil
	})
	return entered, once
}

// waitEvent waits for ch for half the test's remaining time, so a wait
// that never ends fails the test with its own message.
func waitEvent[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	limit := t.Context()
	if deadline, ok := t.Deadline(); ok {
		var cancel context.CancelFunc
		limit, cancel = context.WithTimeout(limit, time.Until(deadline)/2)
		defer cancel()
	}
	select {
	case v := <-ch:
		return v
	case <-limit.Done():
		t.Fatalf("%s did not happen", what)
	}
	var zero T
	return zero
}

// callerUntilTestEnd is a caller context ended by the test's own deadline.
func callerUntilTestEnd(t *testing.T) (context.Context, context.CancelFunc) {
	deadline, ok := t.Deadline()
	if !ok {
		return context.WithCancel(t.Context())
	}
	return context.WithDeadline(t.Context(), deadline)
}

// eventHook sets *hook to signal the returned channel, cleared when the test
// ends.
func eventHook(t *testing.T, hook *func()) <-chan struct{} {
	ch := make(chan struct{}, 8)
	*hook = func() { ch <- struct{}{} }
	t.Cleanup(func() { *hook = nil })
	return ch
}

// answerAsync runs one call of the app and returns its outcome on a channel.
func (f *publisherFixture) answerAsync(t *testing.T, ctx context.Context) <-chan string {
	answered := make(chan string, 1)
	go func() { answered <- f.requireOnce(t, ctx) }()
	return answered
}

// A pin save shorter than the caller's time: the first call waits for it and
// passes, with one pin.
func TestFirstCallWaitsForItsPinWithinItsTime(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowUnpinned(t, builds["1.0"])
	entered, release := holdHook(t, &imagePinSaveHook)
	ctx, leave := callerUntilTestEnd(t)
	defer leave()
	answered := f.answerAsync(t, ctx)
	waitEvent(t, entered, "the pin save")
	release()
	if got := waitEvent(t, answered, "the call's answer"); got != "permitted" {
		t.Fatalf("the first call: %s", got)
	}
	// The flights a decision started end before the state is read.
	f.policy.waitPinFlights()
	if pins := f.stateFile(t).ImagePins; len(pins) != 1 || pins[0].Image != buildHash(builds["1.0"]) {
		t.Fatalf("the pin: %+v", pins)
	}
}

// Before this runtime's first save, the first call's pin save outlasts the
// caller's time: the call answers
// unavailable and the save goes on to its end, pinning the image that call
// observed even when the file changed after it left. The next call finds
// the pin and passes without saving again.
func TestPinSaveOutlivesItsCaller(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowUnpinned(t, builds["1.0"])
	log := f.restart(t)
	entered, release := holdHook(t, &imagePinSaveHook)
	ctx, leave := callerUntilTestEnd(t)
	answered := f.answerAsync(t, ctx)
	waitEvent(t, entered, "the pin save")
	// The caller's time ends while its pin is being saved.
	leave()
	if got := waitEvent(t, answered, "the call's answer within its time"); got != "unavailable" {
		t.Fatalf("the first call whose time ended during its pin save: %s", got)
	}
	// Another file comes to the path before the save writes.
	install(t, f.app, builds["1.1"])
	release()
	f.policy.waitPinFlights()
	if pins := f.stateFile(t).ImagePins; len(pins) != 1 || pins[0].Image != buildHash(builds["1.0"]) {
		t.Fatalf("the pin after its caller left: %+v", pins)
	}
	if !strings.Contains(log.String(), "still being saved") {
		t.Fatalf("no line says the pin is still being saved:\n%s", log)
	}
	install(t, f.app, builds["1.0"])
	imagePinSaveHook = func() { t.Error("the next call saved the pin again") }
	if got := f.requireOnce(t, t.Context()); got != "permitted" {
		t.Fatalf("the next call: %s", got)
	}
}

// Two first calls of one path share one save, and both pass. The flight key
// compares paths as the pin does.
func TestTwoCallersShareOnePinSave(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	path := f.allowUnpinned(t, builds["1.0"])
	other := wire.Subject{Account: path.Account, Program: strings.ToUpper(path.Program)}
	if !identity.SamePathName(other.Program, path.Program) || pinFlightName("pin", other) != pinFlightName("pin", path) {
		t.Fatalf("two spellings of one path have two flights: %q %q", pinFlightName("pin", path), pinFlightName("pin", other))
	}
	var saves atomic.Int32
	joined := eventHook(t, &pinFlightJoinHook)
	entered, release := holdHook(t, &imagePinSaveHook)
	hold := imagePinSaveHook
	imagePinSaveHook = func() {
		saves.Add(1)
		hold()
	}
	ctx, leave := callerUntilTestEnd(t)
	defer leave()
	first := f.answerAsync(t, ctx)
	waitEvent(t, entered, "the pin save")
	second := f.answerAsync(t, ctx)
	// The second caller joins the running flight; it never starts a save.
	waitEvent(t, joined, "the second caller's join")
	release()
	for _, answered := range []<-chan string{first, second} {
		if got := waitEvent(t, answered, "a call's answer"); got != "permitted" {
			t.Fatalf("a first call: %s", got)
		}
	}
	if n := saves.Load(); n != 1 {
		t.Fatalf("%d pin saves ran", n)
	}
}

// A caller with another image arriving during the flight never passes on the
// flight's image; the second image's next process asks. Its image is never
// pinned.
func TestASecondImageWaitsForThePinAndAsks(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowUnpinned(t, builds["1.0"])
	asked := make(chan string, 2)
	f.policy.AskChangedProgram = func(_ context.Context, _ wire.Subject, pinned string, _ AppImage) bool {
		asked <- pinned
		return false
	}
	entered, release := holdHook(t, &imagePinSaveHook)
	ctx, leave := callerUntilTestEnd(t)
	defer leave()
	first := f.answerAsync(t, ctx)
	waitEvent(t, entered, "the pin save")
	// The first image still runs; its file moves aside, as an updater does.
	if err := os.Rename(f.app, f.app+".old"); err != nil {
		t.Fatal(err)
	}
	install(t, f.app, builds["other"])
	// Another image waits for the flight and is then decided against the
	// written pin.
	waiting := eventHook(t, &pinFlightJoinHook)
	second := f.answerAsync(t, ctx)
	waitEvent(t, waiting, "the second call's wait for the pin")
	release()
	if got := waitEvent(t, first, "the first call"); got != "permitted" {
		t.Fatalf("the first image: %s", got)
	}
	if got := waitEvent(t, second, "the second call"); got == "permitted" {
		t.Fatal("another image passed on the first image's pin")
	}
	f.policy.waitPinFlights()
	// That process started before the pin was written and decides with
	// the permits off; the next process of the second image asks.
	if got := f.requireOnce(t, ctx); got == "permitted" {
		t.Fatal("another image passed on the first image's pin")
	}
	if pinned := waitEvent(t, asked, "the question"); pinned != buildHash(builds["1.0"]) {
		t.Fatalf("the question names pin %s", pinned)
	}
	if pins := f.stateFile(t).ImagePins; len(pins) != 1 || pins[0].Image != buildHash(builds["1.0"]) {
		t.Fatalf("the pin: %+v", pins)
	}
}

// The audit refuses the pin's edit: the call is unavailable, the permits
// stay off and the log names the cause. The next call saves again.
func TestFailedPinSaveKeepsPermitsOff(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowUnpinned(t, builds["1.0"])
	log := f.restart(t)
	fail := &atomic.Bool{}
	fail.Store(true)
	f.policy.Audit = failingAudit{AuditLog: f.policy.Audit, fail: fail}
	if got := f.requireOnce(t, t.Context()); got != "unavailable" {
		t.Fatalf("a refused pin save: %s", got)
	}
	if pins := f.stateFile(t).ImagePins; len(pins) != 0 {
		t.Fatalf("a refused save wrote a pin: %+v", pins)
	}
	if !strings.Contains(log.String(), "the disk is full") {
		t.Fatalf("the log does not name the cause:\n%s", log)
	}
	fail.Store(false)
	if got := f.requireOnce(t, t.Context()); got != "permitted" {
		t.Fatalf("the next call: %s", got)
	}
}

// A slowed signer repair never delays a decision: it returns holds at once,
// and the record is written afterwards.
func TestSignerRepairNeverDelaysADecision(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	f.legacySignerRecord(t, "")
	f.noQuestions(t)
	entered, release := holdHook(t, &signerRepairHook)
	if got := f.requireOnce(t, t.Context()); got != "permitted" {
		t.Fatalf("the pinned image while its repair waits: %s", got)
	}
	waitEvent(t, entered, "the signer repair")
	if record := f.signerRecord(t); record.Maker != "" {
		t.Fatalf("the repair wrote before it was released: %+v", record)
	}
	release()
	f.policy.waitPinFlights()
	if record := f.signerRecord(t); record.Maker == "" {
		t.Fatalf("the repair was not written: %+v", record)
	}
}

// Close cancels a pin save still waiting for its lock, with nothing written,
// and waits for one that writes, which writes all its records; the next
// start reads them.
func TestCloseEndsARunningPinSave(t *testing.T) {
	t.Run("waiting", func(t *testing.T) {
		f, builds := foreignCodeFixture(t)
		f.allowUnpinned(t, builds["1.0"])
		entered, release := holdHook(t, &imagePinSaveHook)
		cancelled := eventHook(t, &pinFlightCloseHook)
		ctx, leave := callerUntilTestEnd(t)
		defer leave()
		answered := f.answerAsync(t, ctx)
		waitEvent(t, entered, "the pin save")
		closed := make(chan struct{})
		go func() {
			f.policy.Close()
			close(closed)
		}()
		// Close cancels the save's lock wait; the held hook then returns
		// into a cancelled save.
		waitEvent(t, cancelled, "Close's cancel")
		release()
		waitEvent(t, closed, "Close")
		waitEvent(t, answered, "the call's answer")
		if pins := f.stateFile(t).ImagePins; len(pins) != 0 {
			t.Fatalf("a cancelled save wrote a pin: %+v", pins)
		}
		if _, err := os.Stat(f.policy.imageSignersPath()); err == nil {
			t.Fatal("a cancelled save wrote its signer record")
		}
		f.restart(t)
		if got := f.requireOnce(t, t.Context()); got != "permitted" {
			t.Fatalf("the next start: %s", got)
		}
	})
	t.Run("writing", func(t *testing.T) {
		f, builds := foreignCodeFixture(t)
		f.allowUnpinned(t, builds["1.0"])
		entered, release := holdHook(t, &imagePinWriteHook)
		cancelled := eventHook(t, &pinFlightCloseHook)
		ctx, leave := callerUntilTestEnd(t)
		defer leave()
		answered := f.answerAsync(t, ctx)
		waitEvent(t, entered, "the pin write")
		closed := make(chan struct{})
		go func() {
			f.policy.Close()
			close(closed)
		}()
		waitEvent(t, cancelled, "Close's cancel")
		select {
		case <-closed:
			t.Fatal("Close returned while a save was writing")
		default:
		}
		release()
		waitEvent(t, closed, "Close")
		waitEvent(t, answered, "the call's answer")
		pins := f.stateFile(t).ImagePins
		if len(pins) != 1 || pins[0].Image != buildHash(builds["1.0"]) {
			t.Fatalf("the pin written through Close: %+v", pins)
		}
		if record := f.signerRecord(t); record.Image != pins[0].Image {
			t.Fatalf("the signer record %+v does not match the pin %+v", record, pins[0])
		}
		// The next start reads the state, its audit and integrity record.
		f.restart(t)
		imagePinSaveHook = func() { t.Error("the next start saved the pin again") }
		t.Cleanup(func() { imagePinSaveHook = nil })
		if got := f.requireOnce(t, t.Context()); got != "permitted" {
			t.Fatalf("the next start: %s", got)
		}
	})
}

// Two calls of an updated image arrive while the update's pin is saved: one
// save runs, and the joined caller decides on the saved pin and passes.
func TestTwoCallersShareOneUpdatePinSave(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	f.noQuestions(t)
	install(t, f.app, builds["1.1"])
	var saves atomic.Int32
	joined := eventHook(t, &pinFlightJoinHook)
	entered, release := holdHook(t, &imagePinSaveHook)
	hold := imagePinSaveHook
	imagePinSaveHook = func() {
		saves.Add(1)
		hold()
	}
	ctx, leave := callerUntilTestEnd(t)
	defer leave()
	first := f.answerAsync(t, ctx)
	waitEvent(t, entered, "the update's pin save")
	second := f.answerAsync(t, ctx)
	waitEvent(t, joined, "the second caller's join")
	release()
	for _, answered := range []<-chan string{first, second} {
		if got := waitEvent(t, answered, "a call's answer"); got != "permitted" {
			t.Fatalf("a call of the update: %s", got)
		}
	}
	if n := saves.Load(); n != 1 {
		t.Fatalf("%d pin saves ran", n)
	}
	f.policy.waitPinFlights()
	if pins := f.stateFile(t).ImagePins; len(pins) != 1 || pins[0].Image != buildHash(builds["1.1"]) {
		t.Fatalf("the update's pin: %+v", pins)
	}
}

// A durable pin of another image drops the image a failed flight kept: a
// caller with the pinned image holds and nothing asks.
func TestKeptValueDropsWhenAnotherPinIsSaved(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	path := f.allowUnpinned(t, builds["1.0"])
	fail := &atomic.Bool{}
	fail.Store(true)
	f.policy.Audit = failingAudit{AuditLog: f.policy.Audit, fail: fail}
	f.requireOnce(t, t.Context())
	f.policy.waitPinFlights()
	fail.Store(false)
	install(t, f.app, builds["1.1"])
	observed, ok := observeProgram(f.app)
	if !ok {
		t.Fatal("the new image was not observed")
	}
	if got := f.policy.saveImagePin(t.Context(), path, observed, false, imagePin{}, f.policy.saveDecidedChange); got != imagePinSaved {
		t.Fatalf("another writer's pin: %v", got)
	}
	f.noQuestions(t)
	if got := f.requireOnce(t, t.Context()); got != "permitted" {
		t.Fatalf("the pinned image after the kept one: %s", got)
	}
}

// A decision without a bound peer starts no pin flight.
func TestObservedPeerStartsNoFlight(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	path := f.allowUnpinned(t, builds["1.0"])
	imagePinSaveHook = func() { t.Error("a decision without a bound peer started a pin save") }
	t.Cleanup(func() { imagePinSaveHook = nil })
	f.policy.DecideContext(t.Context(), path, publisherAction, "chat")
	f.policy.waitPinFlights()
}

// After a failed first pin save, a new image at the path is pinned as the
// path's first pin and passes, with no question.
func TestAnotherImageAfterAFailedFirstPinIsPinned(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowUnpinned(t, builds["1.0"])
	fail := &atomic.Bool{}
	fail.Store(true)
	f.policy.Audit = failingAudit{AuditLog: f.policy.Audit, fail: fail}
	f.requireOnce(t, t.Context())
	f.policy.waitPinFlights()
	fail.Store(false)
	install(t, f.app, builds["1.1"])
	f.noQuestions(t)
	if got := f.requireOnce(t, t.Context()); got != "permitted" {
		t.Fatalf("the same maker's next image after the failed save: %s", got)
	}
	if pin := f.pin(t); pin.Image != buildHash(builds["1.1"]) {
		t.Fatalf("the next image was not pinned: %+v", pin)
	}
}

// While a first pin is being written, a decision with no proven connection,
// after the file changed, never takes the path as unpinned: it waits for the
// pin within its own time and is unavailable when that time ends.
func TestADecisionOutsideTheFlightWaitsForThePin(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	path := f.allowUnpinned(t, builds["1.0"])
	entered, release := holdHook(t, &imagePinSaveHook)
	defer release()
	ctx, leave := callerUntilTestEnd(t)
	defer leave()
	answered := f.answerAsync(t, ctx)
	waitEvent(t, entered, "the pin save")
	if err := os.Rename(f.app, f.app+".old"); err != nil {
		t.Fatal(err)
	}
	install(t, f.app, builds["other"])
	waiting := eventHook(t, &pinFlightJoinHook)
	short, cancel := context.WithCancel(t.Context())
	outside := make(chan wire.DecisionOutcome, 1)
	go func() { outside <- f.policy.DecideContext(short, path, publisherAction, "chat").Outcome }()
	waitEvent(t, waiting, "the outside decision's wait for the pin")
	cancel()
	if got := waitEvent(t, outside, "the outside decision"); got == wire.DecisionOutcomePermitted {
		t.Fatal("a decision during the first pin's save took the path as unpinned")
	}
	release()
	if got := waitEvent(t, answered, "the first call"); got != "permitted" {
		t.Fatalf("the first call after its pin was written: %s", got)
	}
}
