//go:build oa_identitytest && windows

package rights

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/openabstractions/abstraction-identity/go/budget"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
	"github.com/openabstractions/abstraction-rights/go/service/enforce"
)

// failingAudit refuses every edit while fail is set, as a full disk or a
// locked audit file does.
type failingAudit struct {
	AuditLog
	fail *atomic.Bool
}

func (a failingAudit) Append(ctx context.Context, head *AuditHead, state string, changes []AuditChange) (AuditHead, error) {
	if a.fail.Load() {
		return AuditHead{}, errors.New("the disk is full")
	}
	return a.AuditLog.Append(ctx, head, state, changes)
}

// allowUnpinned installs build at the app's place and writes the person's
// Allow for its path, with no pin yet: the first connection pins it.
func (f *publisherFixture) allowUnpinned(t *testing.T, build []byte) wire.Subject {
	t.Helper()
	install(t, f.app, build)
	path := f.pathSubject(f.app)
	if err := f.policy.Set(path, publisherAction, "chat", true); err != nil {
		t.Fatal(err)
	}
	f.policy.AskChangedProgram = func(context.Context, wire.Subject, string, AppImage) bool {
		t.Error("a pin that was not saved asked a question")
		return false
	}
	return path
}

func (f *publisherFixture) requireOnce(t *testing.T, ctx context.Context) string {
	t.Helper()
	peer, stop := connect(t, f.app)
	defer stop()
	err := f.policy.Require(ctx, peer, publisherAction, "chat")
	if err == nil {
		return "permitted"
	}
	var d *enforce.DecisionError
	if !errors.As(err, &d) {
		t.Fatalf("decision: %v", err)
	}
	return d.Outcome
}

// The state cannot be saved: the path's first pin is not written, the check
// is unavailable and asks nothing. The next call saves the pin and decides
// with the permits, and an image of another signer then asks.
func TestUnsavedFirstPinLeavesPathPermitsOff(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowUnpinned(t, builds["1.0"])
	fail := &atomic.Bool{}
	fail.Store(true)
	f.policy.Audit = failingAudit{AuditLog: f.policy.Audit, fail: fail}
	if got := f.requireOnce(t, context.Background()); got != "unavailable" {
		t.Fatalf("an unsaved first pin: %s", got)
	}
	if pins := f.stateFile(t).ImagePins; len(pins) != 0 {
		t.Fatalf("a pin was written: %+v", pins)
	}
	fail.Store(false)
	if got := f.requireOnce(t, context.Background()); got != "permitted" {
		t.Fatalf("the next call with the state saved: %s", got)
	}
	if pins := f.stateFile(t).ImagePins; len(pins) != 1 || pins[0].Image != buildHash(builds["1.0"]) {
		t.Fatalf("the first pin: %+v", pins)
	}
	f.policy.AskChangedProgram = nil
	install(t, f.app, builds["other"])
	if got := f.requireOnce(t, context.Background()); got == "permitted" {
		t.Fatal("another signer's image kept the Allow")
	}
}

// The signer record cannot be saved: no pin is written without its signer,
// and the check is unavailable until the record can be saved.
func TestSignerRecordFailureLeavesPermitsOff(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	path := f.allowUnpinned(t, builds["1.0"])
	f.restart(t)
	// A folder in the record's place refuses every save of the record.
	if err := os.Mkdir(f.policy.imageSignersPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := f.requireOnce(t, context.Background()); got != "unavailable" {
		t.Fatalf("an unsaved signer record: %s", got)
	}
	if pins := f.stateFile(t).ImagePins; len(pins) != 0 {
		t.Fatalf("a pin was written without its signer: %+v", pins)
	}
	if err := os.Remove(f.policy.imageSignersPath()); err != nil {
		t.Fatal(err)
	}
	if got := f.requireOnce(t, context.Background()); got != "permitted" {
		t.Fatalf("the next call with the record saved: %s", got)
	}
	if signer := f.policy.signerOfPin(t.Context(), imagePin{Account: path.Account, Program: path.Program, Image: buildHash(builds["1.0"])}); signer == "" {
		t.Fatal("the pin stands without its signer")
	}
}

// A lost signer record is recorded again at the next check of the pinned
// image there, with no question: the next update of the same signer then
// continues.
func TestLostSignerRecordIsRecordedAgain(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	if err := os.Remove(f.policy.imageSignersPath()); err != nil {
		t.Fatal(err)
	}
	f.policy.AskChangedProgram = func(context.Context, wire.Subject, string, AppImage) bool {
		t.Error("the repair asked a question")
		return false
	}
	// The repair needs the maker read from the connection's proven code; a
	// connection whose code proof was not read under load repairs nothing,
	// and the next check of the pinned image repairs it.
	var data []byte
	for {
		if got := f.requireOnce(t, context.Background()); got != "permitted" {
			t.Fatalf("the pinned image with its signer record lost: %s", got)
		}
		// The repair is written after the decision.
		f.policy.waitPinFlights()
		var err error
		if data, err = os.ReadFile(f.policy.imageSignersPath()); err == nil {
			break
		}
		if t.Context().Err() != nil {
			t.Fatalf("the signer record was not recorded again: %v", err)
		}
		t.Logf("no repair at this check: %v", err)
	}
	var record imageSignerFile
	if err := json.Unmarshal(data, &record); err != nil || len(record.Signers) != 1 || record.Signers[0].Image != buildHash(builds["1.0"]) {
		t.Fatalf("the recorded signer: %s %v", data, err)
	}
	install(t, f.app, builds["1.1"])
	if got := f.requireOnce(t, context.Background()); got != "permitted" {
		t.Fatalf("the same signer's update after the repair: %s", got)
	}
}

// Inside its own deferred change the check is unavailable and pins nothing;
// it never waits on its own change. After the change reports, the next
// check saves the pin and decides with the permits.
func TestDeferredFirstPinPreparesThenDecides(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowUnpinned(t, builds["1.0"])
	deferred, report := f.policy.DeferOnChange(context.Background())
	if got := f.requireOnce(t, deferred); got != "unavailable" {
		t.Fatalf("a first pin inside its own deferred change: %s", got)
	}
	if pins := f.stateFile(t).ImagePins; len(pins) != 0 {
		t.Fatalf("a pin was written inside the deferred change: %+v", pins)
	}
	if err := report(); err != nil {
		t.Fatal(err)
	}
	if got := f.requireOnce(t, context.Background()); got != "permitted" {
		t.Fatalf("the check after the change reported: %s", got)
	}
	// The pin is written by its flight after the decision.
	f.policy.waitPinFlights()
	if pins := f.stateFile(t).ImagePins; len(pins) != 1 {
		t.Fatalf("the first pin: %+v", pins)
	}
}

// A writer holding the state while the pin check reads it leaves the image
// uncompared: the check is unavailable even when the rules' own read, after
// the writer let go, succeeds.
func TestUnreadPinCheckLeavesPermitsOff(t *testing.T) {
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
	var released atomic.Bool
	release := func() {
		if released.CompareAndSwap(false, true) {
			windows.CloseHandle(held)
		}
	}
	defer release()
	var readErr error
	imagePinReadHook = func(err error) {
		readErr = err
		release()
	}
	defer func() { imagePinReadHook = nil }()
	f.policy.held.drop()
	// The caller's own time bounds the pin check's wait for the writer.
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	if got := f.requireOnce(t, ctx); got == "permitted" {
		t.Fatalf("another signer's image decided by the path's permits with the pin unread (read error %v)", readErr)
	}
	if readErr == nil {
		t.Fatal("the writer did not hold the pin check's read")
	}
}

// A caller without a deadline keeps the decision step's half second: a
// writer that holds the state file after a change cannot make the pin check
// wait forever (review of e882b04caf).
func TestPinCheckWithoutCallerDeadlineKeepsTheStepBound(t *testing.T) {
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
	// As serve's decision step does for a caller with no deadline.
	step, cancel := budget.Within(context.Background(), 0, 500*time.Millisecond)
	defer cancel()
	peer, stop := connect(t, f.app)
	defer stop()
	answered := make(chan error, 1)
	go func() { answered <- f.policy.Require(step, peer, publisherAction, "chat") }()
	select {
	case err := <-answered:
		if err == nil {
			t.Fatal("another signer's image decided by the path's permits with the pin unread")
		}
	case <-time.After(pinStepGuard):
		windows.CloseHandle(held)
		t.Fatal("the pin check of a caller without a deadline waited past its step for the held state file")
	}
}

// pinStepGuard bounds the wait for a pin check whose step is 500 ms; twenty
// steps is the margin before the test calls it hung.
const pinStepGuard = 10 * time.Second
