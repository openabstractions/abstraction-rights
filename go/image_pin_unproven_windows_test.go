//go:build oa_identitytest && windows

package rights

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
	wire "github.com/openabstractions/abstraction-rights/go/abstraction/rights/api"
)

// An update whose code check could not be performed, as when a scanner holds
// the new file: the call is unavailable, nothing is saved and nobody is
// asked. The next call, whose check succeeds, moves the pin and
// passes.
func TestAnUpdateWhoseCodeCheckFailsAsksNothing(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	install(t, f.app, builds["1.1"])
	f.noQuestions(t)
	identity.IdentityTestFailCodeCheck(t, f.app, 1)
	if got := f.requireOnce(t, t.Context()); got != "unavailable" {
		t.Fatalf("a call whose code check could not be performed: %s", got)
	}
	if pin := f.pin(t); pin.Image != buildHash(builds["1.0"]) {
		t.Fatalf("an unchecked image moved the pin: %+v", pin)
	}
	if got := f.requireOnce(t, t.Context()); got != "permitted" {
		t.Fatalf("the next checked call: %s", got)
	}
	if pin := f.pin(t); pin.Image != buildHash(builds["1.1"]) {
		t.Fatalf("the checked update did not move the pin: %+v", pin)
	}
}

// A first call whose code check could not be performed pins nothing and asks
// nothing; the next call pins and passes.
func TestAFirstCallWhoseCodeCheckFailsPinsNothing(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowUnpinned(t, builds["1.0"])
	f.noQuestions(t)
	identity.IdentityTestFailCodeCheck(t, f.app, 1)
	if got := f.requireOnce(t, t.Context()); got != "unavailable" {
		t.Fatalf("a call whose code check could not be performed: %s", got)
	}
	f.policy.waitPinFlights()
	if pins := f.stateFile(t).ImagePins; len(pins) != 0 {
		t.Fatalf("an unchecked image was pinned: %+v", pins)
	}
	if got := f.requireOnce(t, t.Context()); got != "permitted" {
		t.Fatalf("the next checked call: %s", got)
	}
}

// A check that finished and found another signer still turns the permits
// off and asks.
func TestACheckedImageOfAnotherSignerStillAsks(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	install(t, f.app, builds["other"])
	asked := make(chan string, 1)
	f.policy.AskChangedProgram = func(_ context.Context, _ wire.Subject, pinned string, _ AppImage) bool {
		asked <- pinned
		return false
	}
	if got := f.requireOnce(t, t.Context()); got == "permitted" {
		t.Fatal("another signer's image passed")
	}
	if pinned := waitEvent(t, asked, "the question"); pinned != buildHash(builds["1.0"]) {
		t.Fatalf("the question names pin %s", pinned)
	}
}

// unprovenImage answers unavailable only for the closed list of passing
// causes: a signature check that did not finish, a file another writer
// holds, a file that changed while it was read. Every other reading that
// could not be used keeps the permits off.
func TestUnprovenImageAnswers(t *testing.T) {
	var logged strings.Builder
	p := &DecisionPolicy{Logger: slog.New(slog.NewTextHandler(&logged, nil))}
	s := wire.Subject{Account: "account", Program: `C:\Apps\Chat.exe`}
	read := programImage{digest: "ab", size: 1}
	for _, tc := range []struct {
		name     string
		observer *identity.Peer
		observed imageObservation
		want     imagePinState
	}{
		{"peer code check did not finish", &identity.Peer{}, imageObservation{image: read, unavailable: true, unchecked: true}, imagePinUnsaved},
		{"file signature check did not finish", nil, imageObservation{image: read, unavailable: true}, imagePinUnsaved},
		{"file held by another writer", nil, imageObservation{busy: true}, imagePinUnsaved},
		{"file changed while read", nil, imageObservation{busy: true}, imagePinUnsaved},
		{"no image path", &identity.Peer{}, imageObservation{}, imagePinMovedOff},
		{"no image record", &identity.Peer{}, imageObservation{}, imagePinMovedOff},
		{"file gone or not local", nil, imageObservation{}, imagePinMovedOff},
	} {
		if got := p.unprovenImage(s, tc.observer, tc.observed); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	if !strings.Contains(logged.String(), "image could not be read; its permits are off for this call") {
		t.Errorf("a reading that turns the permits off is not logged:\n%s", logged.String())
	}
}

// The bytes are the pinned image and only the signature check did not
// finish: the pin holds and the call passes, with no question.
func TestAnUnchangedImageWhoseCodeCheckFailsHolds(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	f.noQuestions(t)
	identity.IdentityTestFailCodeCheck(t, f.app, 1)
	if got := f.requireOnce(t, t.Context()); got != "permitted" {
		t.Fatalf("the pinned image whose signature check did not finish: %s", got)
	}
}

// A Block on the path decides before a reading that could not be performed.
func TestBlockDecidesBeforeUnreadImage(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	if err := f.policy.Set(f.pathSubject(f.app), publisherAction, "chat", false); err != nil {
		t.Fatal(err)
	}
	install(t, f.app, builds["1.1"])
	f.noQuestions(t)
	identity.IdentityTestFailCodeCheck(t, f.app, 1)
	if got := f.requireOnce(t, t.Context()); got != "denied" {
		t.Fatalf("a Blocked action with an unread image: %s", got)
	}
}

// An operator settle at start whose signature reading fails changes nothing
// and asks nothing; the program's next check moves the pin of its
// same-signer update and passes.
func TestOperatorSettleUnreadThenNextCheck(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	install(t, f.app, builds["1.1"])
	f.noQuestions(t)
	saved := verifyHeldImage
	verifyHeldImage = func(*os.File, *identity.Options) (identity.Code, identity.Proof, error) {
		return identity.Code{}, identity.ProofNone, errors.New("the file is held by a scanner")
	}
	settled, err := f.policy.SettleOwnProgramImage(t.Context(), f.pathSubject(f.app))
	verifyHeldImage = saved
	if err != nil || settled {
		t.Fatalf("an unread settle: settled=%v err=%v", settled, err)
	}
	if pin := f.pin(t); pin.Image != buildHash(builds["1.0"]) {
		t.Fatalf("an unread settle moved the pin: %+v", pin)
	}
	if got := f.requireOnce(t, t.Context()); got != "permitted" {
		t.Fatalf("the next check after an unread settle: %s", got)
	}
	if pin := f.pin(t); pin.Image != buildHash(builds["1.1"]) {
		t.Fatalf("the next check did not move the pin: %+v", pin)
	}
}

// A decision with no bound peer reads the file: the bytes are the pinned
// image and only the file's signature check did not finish, so the pin
// holds and the call passes, with no question.
func TestAnUnchangedFileWhoseSignatureCheckFailsHoldsWithoutAPeer(t *testing.T) {
	f, builds := foreignCodeFixture(t)
	f.allowForeignCode(t, builds["1.0"])
	f.noQuestions(t)
	saved := verifyHeldImage
	verifyHeldImage = func(*os.File, *identity.Options) (identity.Code, identity.Proof, error) {
		return identity.Code{}, identity.ProofNone, errors.New("the file is held by a scanner")
	}
	t.Cleanup(func() { verifyHeldImage = saved })
	if got := f.policy.Decide(f.pathSubject(f.app), publisherAction, "chat").Outcome; got != wire.DecisionOutcomePermitted {
		t.Fatalf("the pinned file whose signature check did not finish: %s", got)
	}
}
